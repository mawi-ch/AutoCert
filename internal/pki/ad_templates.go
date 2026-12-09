package pki

import (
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
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"

	"github.com/mawi-ch/AutoCert/internal/store"
)

var (
	// szOID_NTDS_CA_SECURITY_EXT (Microsoft KB5014754 Strong Certificate Mapping)
	oidNTDSCASecurityExt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}
	oidNTDSObjectSID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2, 1}
	// Microsoft Encrypting File System (EFS) EKU
	oidMicrosoftEFS = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 4}
	// Microsoft SmartCard Logon EKU
	oidSmartCardLogon = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
)

// BuildNTSecurityExtension creates the X.509 extension 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT)
// per Microsoft KB5014754 for strong certificate mapping in Active Directory.
func BuildNTSecurityExtension(sidString string) (pkix.Extension, error) {
	sid := strings.TrimSpace(sidString)
	if !strings.HasPrefix(sid, "S-1-") {
		return pkix.Extension{}, i18n.New("msg.pki.windows_sid_invalid")
	}
	sidOctet, err := asn1.Marshal([]byte(sid))
	if err != nil {
		return pkix.Extension{}, err
	}
	inner := struct {
		TypeID asn1.ObjectIdentifier
		Value  asn1.RawValue `asn1:"tag:0,explicit"`
	}{
		TypeID: oidNTDSObjectSID,
		Value:  asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sidOctet},
	}
	innerBytes, err := asn1.Marshal(inner)
	if err != nil {
		return pkix.Extension{}, err
	}
	outer := struct {
		OtherName asn1.RawValue `asn1:"tag:0,explicit"`
	}{
		OtherName: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: innerBytes},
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
	if rk, ok := csr.PublicKey.(*rsa.PublicKey); ok && rk.N.BitLen() < 2048 {
		return nil, nil, errors.New("RSA CSR public key must be at least 2048 bits")
	}

	if validityDays <= 0 {
		validityDays = 365
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	notAfter := now.AddDate(0, 0, validityDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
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
		if sidExt, sErr := BuildNTSecurityExtension(objectSID); sErr == nil {
			extraExts = append(extraExts, sidExt)
		}
	}

	cn := csr.Subject.CommonName
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0]
	}
	if cn == "" && upn != "" {
		cn = upn
	}
	emails := csr.EmailAddresses
	if strings.Contains(upn, "@") && len(emails) == 0 {
		emails = []string{upn}
	}

	crlURLs, ocspURLs, aiaURLs := ResolveRevocationURLs(e.getCRLBaseURL(), ca)

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		EmailAddresses:        emails,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             now.Add(-2 * time.Minute),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              leafKeyUsage(csr.PublicKey),
		ExtKeyUsage:           ekus,
		UnknownExtKeyUsage:    unknownEKUs,
		ExtraExtensions:       extraExts,
		CRLDistributionPoints: crlURLs,
		OCSPServer:            ocspURLs,
		IssuingCertificateURL: aiaURLs,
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
		SANDNS:           csr.DNSNames,
		SANIPs:           []string{},
		KeyAlgorithm:     "CSR",
		RenewBeforeDays:  30,
		SerialNumber:     strings.ToUpper(hex.EncodeToString(serial.Bytes())),
		ThumbprintSHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		ThumbprintSHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		CertPEM:          certPEM,
		ChainPEM:         ca.CertPEM + "\n" + ca.ChainPEM,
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
