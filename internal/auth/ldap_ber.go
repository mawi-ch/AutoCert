package auth

import (
	"encoding/asn1"
)

// berTLV kodiert ein BER-Element mit korrekter Längenkodierung (auch für Längen > 127).
func berTLV(tag byte, content []byte) []byte {
	n := len(content)
	var hdr []byte
	switch {
	case n < 0x80:
		hdr = []byte{tag, byte(n)}
	case n <= 0xff:
		hdr = []byte{tag, 0x81, byte(n)}
	case n <= 0xffff:
		hdr = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	default:
		hdr = []byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(hdr, content...)
}

// buildLDAPSimpleBindPacket kodiert einen RFC-4511 LDAPv3 BindRequest in ASN.1 BER.
func buildLDAPSimpleBindPacket(msgID int, bindDN, password string) []byte {
	idBytes, _ := asn1.Marshal(msgID)
	verBytes, _ := asn1.Marshal(3)
	dn := berTLV(0x04, []byte(bindDN))
	pw := berTLV(0x80, []byte(password)) // [0] simple authentication
	body := append(append(append([]byte{}, verBytes...), dn...), pw...)
	bindApp := berTLV(0x60, body) // [APPLICATION 0] BindRequest
	return berTLV(0x30, append(idBytes, bindApp...))
}

// ldapMessageLen liefert die Gesamtlänge der ersten LDAPMessage im Puffer; ok=false, wenn sie noch unvollständig ist.
func ldapMessageLen(buf []byte) (int, bool) {
	if len(buf) < 2 || buf[0] != 0x30 {
		return 0, false
	}
	l := int(buf[1])
	hdr := 2
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 3 || len(buf) < 2+nb {
			return 0, false
		}
		l = 0
		for _, b := range buf[2 : 2+nb] {
			l = l<<8 | int(b)
		}
		hdr = 2 + nb
	}
	if len(buf) < hdr+l {
		return 0, false
	}
	return hdr + l, true
}

// isLDAPBindSuccess parst die LDAPMessage strikt (SEQUENCE{ messageID, [APPLICATION 1] BindResponse{ resultCode … } })
// und akzeptiert nur resultCode 0 mit der erwarteten messageID.
func isLDAPBindSuccess(packet []byte, wantMsgID int) bool {
	var msg asn1.RawValue
	if rest, err := asn1.Unmarshal(packet, &msg); err != nil || len(rest) > 0 || msg.Tag != asn1.TagSequence || !msg.IsCompound {
		return false
	}
	var id int
	rest, err := asn1.Unmarshal(msg.Bytes, &id)
	if err != nil || id != wantMsgID {
		return false
	}
	var resp asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &resp); err != nil || resp.Class != asn1.ClassApplication || resp.Tag != 1 || !resp.IsCompound {
		return false
	}
	var code asn1.RawValue
	if _, err := asn1.Unmarshal(resp.Bytes, &code); err != nil || code.Tag != asn1.TagEnum || len(code.Bytes) != 1 {
		return false
	}
	return code.Bytes[0] == 0
}
