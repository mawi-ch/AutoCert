package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"

	"github.com/mawi-ch/AutoCert/internal/store"
)

var (
	// szOID_NTDS_CA_SECURITY_EXT (Microsoft KB5014754 Strong Certificate Mapping)
	oidNTDSCASecurityExt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}
	oidNTDSObjectSID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2, 1}
	// szOID_NT_PRINCIPAL_NAME (Microsoft Kerberos UPN otherName)
	oidNTPrincipalName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidSubjectAltName  = asn1.ObjectIdentifier{2, 5, 29, 17}
	// Microsoft Encrypting File System (EFS) EKU
	oidMicrosoftEFS = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 4}
	// Microsoft SmartCard Logon EKU
	oidSmartCardLogon = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
)

// BuildNTSecurityExtension creates the X.509 extension 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT)
// per Microsoft KB5014754 for strong certificate mapping in Active Directory:
// SEQUENCE { [0] IMPLICIT OtherName { OID 1.3.6.1.4.1.311.25.2.1, [0] EXPLICIT OCTET STRING <SID> } }.
func BuildNTSecurityExtension(sidString string) (pkix.Extension, error) {
	sid := strings.TrimSpace(sidString)
	if !strings.HasPrefix(sid, "S-1-") {
		return pkix.Extension{}, i18n.New("msg.pki.windows_sid_invalid")
	}
	otherNameSeq, err := asn1.Marshal(struct {
		TypeID asn1.ObjectIdentifier
		Value  []byte `asn1:"explicit,tag:0"`
	}{
		TypeID: oidNTDSObjectSID,
		Value:  []byte(sid),
	})
	if err != nil {
		return pkix.Extension{}, err
	}
	var rawOtherName asn1.RawValue
	if _, err := asn1.Unmarshal(otherNameSeq, &rawOtherName); err != nil {
		return pkix.Extension{}, err
	}
	outer := struct {
		OtherName asn1.RawValue
	}{
		OtherName: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      rawOtherName.Bytes,
		},
	}
	extVal, err := asn1.Marshal(outer)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{
		Id:       oidNTDSCASecurityExt,
		Critical: false,
		Value:    extVal,
	}, nil
}

// SignADTemplateCSR signs an incoming PKCS#10 CSR (e.g. from Windows CEP/CES or a GPO task)
// with an Active Directory compatible template (ad_computer, ad_user, ad_domain_controller).
func (e *Engine) SignADTemplateCSR(
	scope store.AccessScope,
	issuingCAID, templateName, csrDEROrPEM, objectSID, upn string,
	validityDays int,
) (*store.Certificate, []byte, error) {
	return e.SignADTemplateCSRStrict(scope, issuingCAID, templateName, csrDEROrPEM, objectSID, upn, "", validityDays, false)
}

// SignADTemplateCSRStrict signs an incoming PKCS#10 CSR; when strictIdentity is true,
// all subject/SAN fields from the CSR are ignored and replaced strictly with the authenticated AD identity.
func (e *Engine) SignADTemplateCSRStrict(
	scope store.AccessScope,
	issuingCAID, templateName, csrDEROrPEM, objectSID, upn, mail string,
	validityDays int,
	strictIdentity bool,
) (*store.Certificate, []byte, error) {
	ca, err := e.repo.GetCA(scope, issuingCAID)
	if err != nil {
		return nil, nil, err
	}
	caSigner, caCert, err := e.OpenSubCASigner(ca)
	if err != nil {
		return nil, nil, err
	}

	var csrBytes []byte
	if strings.Contains(csrDEROrPEM, "-----BEGIN") {
		blk, _ := pem.Decode([]byte(csrDEROrPEM))
		if blk == nil {
			return nil, nil, i18n.New("msg.pki.csr_pem_invalid")
		}
		csrBytes = blk.Bytes
	} else {
		csrBytes = []byte(csrDEROrPEM)
	}
	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("PKCS#10 CSR invalid: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("CSR signature invalid: %w", err)
	}
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, nil, errors.New("RSA CSR public key must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return nil, nil, errors.New("ECDSA CSR public key must be at least 256 bits (P-256)")
		}
	case ed25519.PublicKey:
		// Allowed
	default:
		return nil, nil, errors.New("unsupported CSR public key algorithm")
	}

	now := time.Now().UTC()
	if !caCert.NotAfter.After(now) || caCert.NotBefore.After(now) {
		return nil, nil, i18n.New("msg.pki.ca_expired")
	}
	if validityDays <= 0 {
		validityDays = 365
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := computeSubjectKeyID(csr.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.AddDate(0, 0, validityDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, nil, i18n.New("msg.pki.ca_expired")
	}

	var ekus []x509.ExtKeyUsage
	var unknownEKUs []asn1.ObjectIdentifier
	switch strings.ToLower(strings.TrimSpace(templateName)) {
	case "ad_domain_controller", "autocert-domaincontroller":
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		unknownEKUs = append(unknownEKUs, oidPKInitKDC, oidSmartCardLogon)
	case "ad_user", "autocert-user":
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection}
		unknownEKUs = append(unknownEKUs, oidMicrosoftEFS)
	case "", "ad_computer", "autocert-computer":
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	default:
		return nil, nil, fmt.Errorf("unknown AD certificate template: %q", templateName)
	}

	var extraExts []pkix.Extension
	if strings.TrimSpace(objectSID) != "" {
		sidExt, sErr := BuildNTSecurityExtension(objectSID)
		if sErr != nil {
			return nil, nil, sErr
		}
		extraExts = append(extraExts, sidExt)
	}

	upnTrimmed := strings.TrimSpace(upn)
	mailTrimmed := strings.TrimSpace(mail)
	subject := csr.Subject
	dnsNames := csr.DNSNames
	emailAddrs := csr.EmailAddresses
	ipAddrs := csr.IPAddresses
	if strictIdentity {
		// Prevent ESC1 impersonation: discard CSR-supplied Subject and SANs for non-provisioner AD users.
		subject = pkix.Name{CommonName: upnTrimmed}
		dnsNames = nil
		ipAddrs = nil
		emailAddrs = nil
		if mailTrimmed != "" {
			emailAddrs = []string{mailTrimmed}
		} else if strings.Contains(upnTrimmed, "@") {
			emailAddrs = []string{upnTrimmed}
		}
	}

	cn := subject.CommonName
	if cn == "" && len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	if cn == "" && upnTrimmed != "" {
		cn = upnTrimmed
	}

	crlURLs, ocspURLs, aiaURLs := ResolveRevocationURLs(e.getCRLBaseURL(), ca)

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             now.Add(-2 * time.Minute),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        caCert.SubjectKeyId,
		KeyUsage:              leafKeyUsage(csr.PublicKey),
		ExtKeyUsage:           ekus,
		UnknownExtKeyUsage:    unknownEKUs,
		ExtraExtensions:       extraExts,
		CRLDistributionPoints: crlURLs,
		OCSPServer:            ocspURLs,
		IssuingCertificateURL: aiaURLs,
	}
	if upnTrimmed != "" {
		sanExt, sErr := buildADSANExtension(upnTrimmed, dnsNames, emailAddrs, ipAddrs)
		if sErr != nil {
			return nil, nil, sErr
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, sanExt)
	} else {
		tmpl.DNSNames = dnsNames
		tmpl.EmailAddresses = emailAddrs
		tmpl.IPAddresses = ipAddrs
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caSigner)
	if err != nil {
		return nil, nil, err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	sha256Sum := sha256.Sum256(der)
	sha1Sum := sha1.Sum(der)

	rec := &store.Certificate{
		ID:               store.NewUUID(),
		TenantID:         ca.TenantID,
		IssuingCAID:      ca.ID,
		Name:             fmt.Sprintf("AD (%s): %s", templateName, cn),
		SourceType:       "ad_autoenroll",
		Profile:          templateName,
		CommonName:       cn,
		SANDNS:           nonNilStrings(dnsNames),
		SANIPs:           []string{},
		KeyAlgorithm:     "CSR",
		RenewBeforeDays:  30,
		SerialNumber:     strings.ToUpper(hex.EncodeToString(serial.Bytes())),
		ThumbprintSHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		ThumbprintSHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		CertPEM:          certPEM,
		ChainPEM:         ca.ChainPEM,
		Status:           "issued",
		NotBefore:        tmpl.NotBefore,
		NotAfter:         tmpl.NotAfter,
	}
	if rec.SANDNS == nil {
		rec.SANDNS = []string{}
	}
	if err := e.repo.SaveCertificate(scope, rec); err != nil {
		return nil, nil, err
	}
	return rec, der, nil
}

func buildADSANExtension(upn string, dnsNames, emails []string, ips []net.IP) (pkix.Extension, error) {
	var rawNames []asn1.RawValue
	if upn != "" {
		upnSeq, err := asn1.Marshal(struct {
			TypeID asn1.ObjectIdentifier
			Value  string `asn1:"explicit,tag:0,utf8"`
		}{
			TypeID: oidNTPrincipalName,
			Value:  upn,
		})
		if err != nil {
			return pkix.Extension{}, err
		}
		var unwrapped asn1.RawValue
		if _, err := asn1.Unmarshal(upnSeq, &unwrapped); err != nil {
			return pkix.Extension{}, err
		}
		rawNames = append(rawNames, asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      unwrapped.Bytes,
		})
	}
	for _, em := range emails {
		em = strings.TrimSpace(em)
		if em != "" {
			rawNames = append(rawNames, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte(em)})
		}
	}
	for _, d := range dnsNames {
		d = strings.TrimSpace(d)
		if d != "" {
			rawNames = append(rawNames, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(d)})
		}
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			rawNames = append(rawNames, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: ip4})
		} else if ip16 := ip.To16(); ip16 != nil {
			rawNames = append(rawNames, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: ip16})
		}
	}
	val, err := asn1.Marshal(rawNames)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: oidSubjectAltName, Value: val}, nil
}
