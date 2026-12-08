package dnscheck

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"time"
)

// Minimaler DNS-Client (RFC 1035) für die Prüfungen: eine Frage, UDP mit TCP-Fallback, Namenskompression beim Lesen.

const (
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typeTXT   = 16
	typeOPT   = 41
	typeCAA   = 257
	classIN   = 1
)

type rr struct {
	Name string
	Type uint16
	Data []byte // rohe RDATA
	off  int    // Beginn der RDATA in msg (für komprimierte Namen)
	msg  []byte
}

type response struct {
	RCode     int
	AD        bool // Authenticated Data: der Resolver hat DNSSEC validiert
	AA        bool
	Answer    []rr
	Authority []rr
}

func encodeName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// buildQuery: RD für rekursive Resolver, AD+DO (EDNS0) um den DNSSEC-Status zu erfahren (RFC 6840 §5.7).
func buildQuery(id uint16, name string, qtype uint16, recursive bool) []byte {
	flags := uint16(0x0020) // AD
	if recursive {
		flags |= 0x0100
	}
	b := binary.BigEndian.AppendUint16(nil, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = append(b, 0, 1, 0, 0, 0, 0, 0, 1) // QD=1, AN=0, NS=0, AR=1
	b = append(b, encodeName(name)...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	// OPT: Wurzelname, UDP-Grösse 1232, DO-Bit
	return append(b, 0, 0, typeOPT, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0)
}

// readName liest einen (ggf. komprimierten) Namen ab off; liefert Namen und Offset hinter dem Namen.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end, jumps := -1, 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("Name abgeschnitten")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) || jumps > 20 {
				return "", 0, errors.New("ungültige Namenskompression")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			jumps++
		default:
			if off+1+l > len(msg) {
				return "", 0, errors.New("Label abgeschnitten")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

func parseResponse(msg []byte, id uint16) (*response, error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg) != id {
		return nil, errors.New("ungültige DNS-Antwort")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	r := &response{RCode: int(flags & 0xf), AD: flags&0x20 != 0, AA: flags&0x400 != 0}
	qd, an, ns := int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:])), int(binary.BigEndian.Uint16(msg[8:]))
	off := 12
	for range qd {
		_, o, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = o + 4
	}
	for i := range an + ns {
		name, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return nil, errors.New("Ressourceneintrag abgeschnitten")
		}
		typ := binary.BigEndian.Uint16(msg[o:])
		rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
		start := o + 10
		if start+rdlen > len(msg) {
			return nil, errors.New("RDATA abgeschnitten")
		}
		rec := rr{Name: name, Type: typ, Data: msg[start : start+rdlen], off: start, msg: msg}
		if i < an {
			r.Answer = append(r.Answer, rec)
		} else {
			r.Authority = append(r.Authority, rec)
		}
		off = start + rdlen
	}
	return r, nil
}

// query fragt server (host:port) per UDP und bei abgeschnittener Antwort (TC) per TCP.
func query(ctx context.Context, server, name string, qtype uint16, recursive bool) (*response, error) {
	id := uint16(rand.Uint32())
	q := buildQuery(id, name, qtype, recursive)
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 4 || binary.BigEndian.Uint16(buf[2:])&0x200 == 0 { // nicht abgeschnitten
		return parseResponse(buf[:n], id)
	}
	tc, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer tc.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = tc.SetDeadline(dl)
	}
	if _, err := tc.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(tc, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(tc, msg); err != nil {
		return nil, err
	}
	return parseResponse(msg, id)
}

// SystemResolver liefert den ersten Nameserver aus /etc/resolv.conf (Linux/Container).
func SystemResolver() (string, error) {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return "", fmt.Errorf("kein DNS-Server konfiguriert (Systemeinstellung „DNS-Server für ACME-Prüfungen“): %w", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			return net.JoinHostPort(f[1], "53"), nil
		}
	}
	return "", errors.New("kein nameserver in /etc/resolv.conf")
}
