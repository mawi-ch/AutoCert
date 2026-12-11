package auth

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"strings"
)

// berTLV encodes a BER element with correct length encoding (also for lengths > 127).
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

// buildLDAPSimpleBindPacket encodes an RFC 4511 LDAPv3 BindRequest in ASN.1 BER.
func buildLDAPSimpleBindPacket(msgID int, bindDN, password string) []byte {
	idBytes, _ := asn1.Marshal(msgID)
	verBytes, _ := asn1.Marshal(3)
	dn := berTLV(0x04, []byte(bindDN))
	pw := berTLV(0x80, []byte(password)) // [0] simple authentication
	body := append(append(append([]byte{}, verBytes...), dn...), pw...)
	bindApp := berTLV(0x60, body) // [APPLICATION 0] BindRequest
	return berTLV(0x30, append(idBytes, bindApp...))
}

func buildLDAPSearchPacket(msgID int, baseDN string, scope int, filter []byte, attrs []string) []byte {
	idBytes, _ := asn1.Marshal(msgID)
	sizeLimit, _ := asn1.Marshal(2)
	timeLimit, _ := asn1.Marshal(3)
	var attrContent []byte
	for _, a := range attrs {
		attrContent = append(attrContent, berTLV(0x04, []byte(a))...)
	}
	var body []byte
	body = append(body, berTLV(0x04, []byte(baseDN))...)
	body = append(body, berTLV(0x0a, []byte{byte(scope)})...)
	body = append(body, berTLV(0x0a, []byte{0})...) // neverDerefAliases
	body = append(body, sizeLimit...)
	body = append(body, timeLimit...)
	body = append(body, 0x01, 0x01, 0x00) // typesOnly=false
	body = append(body, filter...)
	body = append(body, berTLV(0x30, attrContent)...)
	searchApp := berTLV(0x63, body) // [APPLICATION 3] SearchRequest
	return berTLV(0x30, append(idBytes, searchApp...))
}

func ldapFilterEquality(attr, val string) []byte {
	return berTLV(0xa3, append(berTLV(0x04, []byte(attr)), berTLV(0x04, []byte(val))...))
}

func ldapFilterOR(clauses ...[]byte) []byte {
	var b []byte
	for _, c := range clauses {
		b = append(b, c...)
	}
	return berTLV(0xa1, b)
}

func ldapFilterPresent(attr string) []byte {
	return berTLV(0x87, []byte(attr))
}

func parseLDAPSearchMessage(packet []byte, wantMsgID int, attrs map[string][][]byte) (done bool, ok bool, isEntry bool) {
	var msg asn1.RawValue
	if rest, err := asn1.Unmarshal(packet, &msg); err != nil || len(rest) > 0 || msg.Tag != asn1.TagSequence || !msg.IsCompound {
		return false, false, false
	}
	var id int
	rest, err := asn1.Unmarshal(msg.Bytes, &id)
	if err != nil || id != wantMsgID {
		return false, false, false
	}
	var op asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &op); err != nil || op.Class != asn1.ClassApplication || !op.IsCompound {
		return false, false, false
	}
	switch op.Tag {
	case 5: // SearchResultDone
		var code asn1.RawValue
		if _, err := asn1.Unmarshal(op.Bytes, &code); err == nil && code.Tag == asn1.TagEnum && len(code.Bytes) == 1 && code.Bytes[0] == 0 {
			return true, true, false
		}
		return true, false, false
	case 4: // SearchResultEntry
		var objName []byte
		attrSeqBytes, err := asn1.Unmarshal(op.Bytes, &objName)
		if err != nil {
			return false, false, false
		}
		var attrList asn1.RawValue
		if _, err := asn1.Unmarshal(attrSeqBytes, &attrList); err != nil || attrList.Tag != asn1.TagSequence {
			return false, false, false
		}
		cur := attrList.Bytes
		for len(cur) > 0 {
			var pa asn1.RawValue
			var err error
			cur, err = asn1.Unmarshal(cur, &pa)
			if err != nil || pa.Tag != asn1.TagSequence {
				break
			}
			var attrType []byte
			valSetBytes, err := asn1.Unmarshal(pa.Bytes, &attrType)
			if err != nil {
				continue
			}
			var vals asn1.RawValue
			if _, err := asn1.Unmarshal(valSetBytes, &vals); err != nil {
				continue
			}
			key := strings.ToLower(string(attrType))
			vc := vals.Bytes
			for len(vc) > 0 {
				var v []byte
				var vErr error
				vc, vErr = asn1.Unmarshal(vc, &v)
				if vErr != nil {
					break
				}
				attrs[key] = append(attrs[key], v)
			}
		}
		return false, true, true
	}
	return false, false, false
}

func formatWindowsSID(raw []byte) string {
	if len(raw) < 8 {
		return ""
	}
	rev := raw[0]
	subCount := int(raw[1])
	if len(raw) != 8+4*subCount {
		return ""
	}
	var authVal uint64
	for i := 2; i < 8; i++ {
		authVal = (authVal << 8) | uint64(raw[i])
	}
	var b strings.Builder
	fmt.Fprintf(&b, "S-%d-%d", rev, authVal)
	for i := 0; i < subCount; i++ {
		sub := binary.LittleEndian.Uint32(raw[8+4*i : 12+4*i])
		fmt.Fprintf(&b, "-%d", sub)
	}
	return b.String()
}

// ldapMessageLen returns the total length of the first LDAPMessage in the buffer; ok=false if it is still incomplete.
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

// isLDAPBindSuccess parses the LDAPMessage strictly (SEQUENCE{ messageID, [APPLICATION 1] BindResponse{ resultCode … } })
// and only accepts resultCode 0 with the expected messageID.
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
