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
	"runtime"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/netguard"
)

// Minimal DNS client (RFC 1035) for the checks: one question, UDP with TCP fallback, name compression when reading.

const (
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typeTXT   = 16
	typeAAAA  = 28
	typeOPT   = 41
	typeCAA   = 257
	classIN   = 1
)

type rr struct {
	Name string
	Type uint16
	Data []byte // rohe RDATA
	off  int    // start of the RDATA in msg (for compressed names)
	msg  []byte
}

type response struct {
	RCode     int
	AD        bool // Authenticated Data: the resolver validated DNSSEC
	AA        bool
	Answer    []rr
	Authority []rr
}

func encodeName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(name, ".")
	if len(trimmed) > 253 {
		return nil, errors.New("DNS name exceeds 253 bytes")
	}
	var b []byte
	for _, l := range strings.Split(trimmed, ".") {
		if l == "" {
			continue
		}
		if len(l) > 63 {
			return nil, errors.New("DNS label exceeds 63 bytes")
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0), nil
}

// buildQuery: RD for recursive resolvers, AD+DO (EDNS0) to learn the DNSSEC status (RFC 6840 §5.7).
func buildQuery(id uint16, name string, qtype uint16, recursive bool) ([]byte, error) {
	qname, err := encodeName(name)
	if err != nil {
		return nil, err
	}
	flags := uint16(0x0020) // AD
	if recursive {
		flags |= 0x0100
	}
	b := binary.BigEndian.AppendUint16(nil, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = append(b, 0, 1, 0, 0, 0, 0, 0, 1) // QD=1, AN=0, NS=0, AR=1
	b = append(b, qname...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	// OPT: root name, UDP size 1232, DO bit
	return append(b, 0, 0, typeOPT, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0), nil
}

// readName reads a (possibly compressed) name starting at off; returns the name and the offset after the name.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end, jumps := -1, 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("name truncated")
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
				return "", 0, errors.New("invalid name compression")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			jumps++
		case l&0xc0 != 0:
			return "", 0, errors.New("invalid DNS label type")
		default:
			if off+1+l > len(msg) {
				return "", 0, errors.New("DNS label truncated")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

func parseResponse(msg []byte, id uint16) (*response, error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg) != id {
		return nil, errors.New("invalid DNS response")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return nil, errors.New("invalid DNS response: expected QR=1")
	}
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
			return nil, errors.New("DNS resource record truncated")
		}
		typ := binary.BigEndian.Uint16(msg[o:])
		rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
		start := o + 10
		if start+rdlen > len(msg) {
			return nil, errors.New("DNS RDATA truncated")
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

// query asks the configured DNS server (allowing loopback stub resolvers like 127.0.0.53).
func query(ctx context.Context, server, name string, qtype uint16, recursive bool) (*response, error) {
	return queryWithGuard(ctx, server, name, qtype, recursive, false)
}

// queryWithGuard asks server (host:port) via UDP and, for a truncated answer (TC), via TCP,
// blocking metadata/multicast/link-local IPs and optionally blocking loopback for untrusted NS targets.
func queryWithGuard(ctx context.Context, server, name string, qtype uint16, recursive, blockLoopback bool) (*response, error) {
	id := uint16(rand.Uint32())
	q, err := buildQuery(id, name, qtype, recursive)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	d := net.Dialer{Control: netguard.Control(netguard.Options{BlockLoopback: blockLoopback})}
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
	if n < 4 || binary.BigEndian.Uint16(buf[2:])&0x200 == 0 { // not truncated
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

// SystemResolver returns the first name server from /etc/resolv.conf (or a public validating resolver on Windows).
func SystemResolver() (string, error) {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		if runtime.GOOS == "windows" {
			// Windows has no /etc/resolv.conf; fall back to Quad9 validating resolver when no custom resolver is set.
			return "9.9.9.9:53", nil
		}
		return "", fmt.Errorf("no DNS server configured (system setting \"DNS server for ACME checks\"): %w", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			return net.JoinHostPort(f[1], "53"), nil
		}
	}
	return "", errors.New("no nameserver in /etc/resolv.conf")
}
