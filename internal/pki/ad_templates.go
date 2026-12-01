package pki

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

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

// BuildNTSecurityExtension erzeugt die X.509-Erweiterung 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT)
// gemäss Microsoft KB5014754 für Strong Certificate Mapping in Active Directory.
func BuildNTSecurityExtension(sidString string) (pkix.Extension, error) {
	sid := strings.TrimSpace(sidString)
	if !strings.HasPrefix(sid, "S-1-") {
		return pkix.Extension{}, errors.New("ungültige Windows SID (erwartet S-1-...)")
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

// SignADTemplateCSR signiert ein eingehendes PKCS#10 CSR (z. B. von Windows CEP/CES oder GPO-Task)
// mit einer Active-Directory-kompatiblen Vorlage (ad_computer, ad_user, ad_domain_controller).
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
			return nil, nil, errors.New("ungültiger CSR-PEM-Block")
		}
		csrBytes = blk.Bytes
	} else {
		csrBytes = []byte(csrDEROrPEM)
	}
	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("PKCS#10 CSR ungültig: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("CSR-Signatur ungültig: %w", err)
	}

	if validityDays <= 0 {
		validityDays = 365
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now().UTC()
	notAfter := now.AddDate(0, 0, validityDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}

	ekus := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	var unknownEKUs []asn1.ObjectIdentifier
	switch strings.ToLower(templateName) {
	case "ad_domain_controller", "autocert-domaincontroller":
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		unknownEKUs = append(unknownEKUs, oidPKInitKDC, oidSmartCardLogon)
	case "ad_user", "autocert-user":
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection}
		unknownEKUs = append(unknownEKUs, oidMicrosoftEFS)
	default: // ad_computer / AutoCert-Computer
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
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

	crlURL := fmt.Sprintf("%s/crl/%s.crl", e.publicCRLBaseURL, ca.Slug)
	ocspURL := fmt.Sprintf("%s/ocsp/%s", e.publicCRLBaseURL, ca.Slug)

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		EmailAddresses:        emails,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             now.Add(-2 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           ekus,
		UnknownExtKeyUsage:    unknownEKUs,
		ExtraExtensions:       extraExts,
		CRLDistributionPoints: []string{crlURL},
		OCSPServer:            []string{ocspURL},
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
