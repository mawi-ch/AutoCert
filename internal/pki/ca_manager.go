package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Microsoft KDC / smart card Kerberos authentication OID for domain controller LDAPS/Kerberos certificates
var oidPKInitKDC = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}

// Engine manages the entire internal PKI (own root CA + issuing sub-CA as well as external AD CS/CSR sub-CAs).
type Engine struct {
	mu               sync.RWMutex
	repo             *store.Repository
	vault            *acrypto.EnvelopeVault
	publicCRLBaseURL string
}

func NewEngine(repo *store.Repository, vault *acrypto.EnvelopeVault, publicCRLBaseURL string) *Engine {
	return &Engine{
		repo:             repo,
		vault:            vault,
		publicCRLBaseURL: strings.TrimSpace(publicCRLBaseURL),
	}
}

func (e *Engine) SetPublicCRLBaseURL(raw string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.publicCRLBaseURL = strings.TrimSpace(raw)
}

func (e *Engine) getCRLBaseURL() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.publicCRLBaseURL
}

// PublicCRLBaseURL returns the configured comma-separated CRL/OCSP/AIA base URLs.
func (e *Engine) PublicCRLBaseURL() string {
	return e.getCRLBaseURL()
}

// ResolveRevocationURLs returns CDP, OCSP and AIA URLs for certificates issued by ca.
// The CA's own URLs replace, per list, the default from the (comma-separated) base URLs.
func ResolveRevocationURLs(baseCSV string, ca *store.CertificateAuthority) (crlURLs, ocspURLs, aiaURLs []string) {
	if ca == nil || ca.Slug == "" {
		return nil, nil, nil
	}
	var defCRL, defOCSP, defAIA []string
	seen := make(map[string]bool)
	for _, raw := range strings.FieldsFunc(baseCSV, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
		base := strings.TrimRight(strings.TrimSpace(raw), "/")
		if base == "" || seen[base] {
			continue
		}
		seen[base] = true
		defCRL = append(defCRL, fmt.Sprintf("%s/crl/%s.crl", base, ca.Slug))
		defOCSP = append(defOCSP, fmt.Sprintf("%s/ocsp/%s", base, ca.Slug))
		defAIA = append(defAIA, fmt.Sprintf("%s/ca/%s.crt", base, ca.Slug))
	}
	pick := func(custom, def []string) []string {
		if len(custom) > 0 {
			return custom
		}
		return def
	}
	return pick(ca.CustomCRLURLs, defCRL), pick(ca.CustomOCSPURLs, defOCSP), pick(ca.CustomAIAURLs, defAIA)
}

// CASubjectOptions extends root and sub-CA certificates with optional subject, purpose, constraint and CRL fields.
type CASubjectOptions struct {
	Country             string
	OrgUnit             string
	Locality            string
	CustomCRLURLs       []string
	Purpose             string
	ExcludedDomains     []string
	PermittedIPRanges   []string
	ExcludedIPRanges    []string
	PermittedEmails     []string
	MaxLeafValidityDays int
}

func buildCASubject(commonName, org string, opts CASubjectOptions) pkix.Name {
	subj := pkix.Name{CommonName: commonName}
	if strings.TrimSpace(org) != "" {
		subj.Organization = []string{strings.TrimSpace(org)}
	}
	if strings.TrimSpace(opts.OrgUnit) != "" {
		subj.OrganizationalUnit = []string{strings.TrimSpace(opts.OrgUnit)}
	}
	if strings.TrimSpace(opts.Country) != "" {
		subj.Country = []string{strings.ToUpper(strings.TrimSpace(opts.Country))}
	}
	if strings.TrimSpace(opts.Locality) != "" {
		subj.Locality = []string{strings.TrimSpace(opts.Locality)}
	}
	return subj
}

// CreateRootCA creates a new own root CA and seals its private key with an Argon2id passphrase + tenant DEK.
// In regular operation this key stays locked (status: locked_offline).
func (e *Engine) CreateRootCA(scope store.AccessScope, tenantID, slug, commonName, org, keyAlg, rootPassphrase string, validityYears int) (*store.CertificateAuthority, error) {
	return e.CreateRootCAWithOptions(scope, tenantID, slug, commonName, org, keyAlg, rootPassphrase, validityYears, CASubjectOptions{})
}

// CreateRootCAWithOptions creates a root CA including optional subject fields (C, OU, L).
func (e *Engine) CreateRootCAWithOptions(scope store.AccessScope, tenantID, slug, commonName, org, keyAlg, rootPassphrase string, validityYears int, opts CASubjectOptions) (*store.CertificateAuthority, error) {
	tenant, err := e.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}
	if validityYears <= 0 {
		validityYears = 15
	}
	priv, keyPEM, err := GenerateKeyPair(keyAlg)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(keyPEM)

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	notAfter := now.AddDate(validityYears, 0, 0)

	ski, err := computeSubjectKeyID(priv.Public())
	if err != nil {
		return nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               buildCASubject(commonName, org, opts),
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          ski,
	}
	if strings.EqualFold(strings.TrimSpace(keyAlg), "RSA-4096") {
		tmpl.SignatureAlgorithm = x509.SHA384WithRSA
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, err
	}
	rootCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	rootCRLURLs, _, _ := ResolveRevocationURLs(e.getCRLBaseURL(), &store.CertificateAuthority{Slug: slug, CustomCRLURLs: opts.CustomCRLURLs})
	rootCRLDER, err := buildRootCRLDER(rootCert, priv, 1, nil, rootCRLURLs)
	if err != nil {
		return nil, err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	caID := store.NewUUID()
	sealedRoot, err := e.vault.SealRootCAKey(tenantID, tenant.WrappedDEK, caID, keyPEM, rootPassphrase)
	if err != nil {
		return nil, err
	}

	ca := &store.CertificateAuthority{
		ID:               caID,
		TenantID:         tenantID,
		Slug:             slug,
		CommonName:       commonName,
		CAType:           "root",
		KeyAlgorithm:     keyAlg,
		Status:           "locked_offline",
		CertPEM:          certPEM,
		ChainPEM:         certPEM,
		PrivateKeySealed: sealedRoot,
		RootCRLDER:       rootCRLDER,
		CRLNumber:        1,
		CRLValidityHours: 8760,
		NotBefore:        now,
		NotAfter:         notAfter,
		CreatedAt:        time.Now().UTC(),
	}
	if err := e.repo.SaveCA(scope, ca); err != nil {
		return nil, err
	}
	return ca, nil
}

// CreateIssuingSubCAFromRoot briefly unlocks the own root CA in RAM with the passphrase,
// signs an issuing sub-CA (including RFC 5280 HTTP CDP & OCSP URLs and optional name constraints)
// and discards the root private key from memory again immediately afterwards.
func (e *Engine) CreateIssuingSubCAFromRoot(scope store.AccessScope, tenantID, rootCAID, rootPassphrase, slug, commonName, org, keyAlg string, validityYears int, permittedDomains []string) (*store.CertificateAuthority, error) {
	return e.CreateIssuingSubCAWithOptions(scope, tenantID, rootCAID, rootPassphrase, slug, commonName, org, keyAlg, validityYears, permittedDomains, CASubjectOptions{})
}

func (e *Engine) CreateIssuingSubCAWithOptions(scope store.AccessScope, tenantID, rootCAID, rootPassphrase, slug, commonName, org, keyAlg string, validityYears int, permittedDomains []string, opts CASubjectOptions) (*store.CertificateAuthority, error) {
	tenant, err := e.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}
	rootCA, err := e.repo.GetCA(scope, rootCAID)
	if err != nil || rootCA.CAType != "root" {
		return nil, i18n.New("msg.pki.root_ca_not_found")
	}

	rootKeyPEM, err := e.vault.OpenRootCAKey(tenantID, tenant.WrappedDEK, rootCA.ID, rootCA.PrivateKeySealed, rootPassphrase)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(rootKeyPEM)

	rootSigner, err := ParsePrivateKeyPEM(rootKeyPEM)
	if err != nil {
		return nil, err
	}
	rootCert, err := ParseCertPEM(rootCA.CertPEM)
	if err != nil {
		return nil, err
	}

	rootCheckNow := time.Now().UTC()
	if !rootCert.NotAfter.After(rootCheckNow) || rootCert.NotBefore.After(rootCheckNow) {
		return nil, i18n.New("msg.pki.ca_expired")
	}

	if validityYears <= 0 {
		validityYears = 5
	}
	subPriv, subKeyPEM, err := GenerateKeyPair(keyAlg)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(subKeyPEM)

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	notAfter := now.AddDate(validityYears, 0, 0)
	if notAfter.After(rootCert.NotAfter) {
		notAfter = rootCert.NotAfter
	}
	ski, err := computeSubjectKeyID(subPriv.Public())
	if err != nil {
		return nil, err
	}

	// The revocation/AIA information in the sub-CA certificate comes from the root. OCSP only with the root's own URLs:
	// the built-in responder cannot sign for the passphrase-protected root.
	crlURLs, _, aiaURLs := ResolveRevocationURLs(e.getCRLBaseURL(), rootCA)
	permIPs, err := parseIPNets(opts.PermittedIPRanges)
	if err != nil {
		return nil, err
	}
	exclIPs, err := parseIPNets(opts.ExcludedIPRanges)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               buildCASubject(commonName, org, opts),
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        rootCert.SubjectKeyId,
		CRLDistributionPoints: crlURLs,
		OCSPServer:            rootCA.CustomOCSPURLs,
		IssuingCertificateURL: aiaURLs,
	}
	if strings.EqualFold(strings.TrimSpace(rootCA.KeyAlgorithm), "RSA-4096") {
		tmpl.SignatureAlgorithm = x509.SHA384WithRSA
	}
	switch strings.ToLower(strings.TrimSpace(opts.Purpose)) {
	case "tls_server":
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case "tls_client_ad":
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		tmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oidPKInitKDC, oidSmartCardLogon}
	case "code_signing":
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	if len(permittedDomains) > 0 || len(opts.ExcludedDomains) > 0 || len(permIPs) > 0 || len(exclIPs) > 0 || len(opts.PermittedEmails) > 0 {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = permittedDomains
		tmpl.ExcludedDNSDomains = opts.ExcludedDomains
		tmpl.PermittedIPRanges = permIPs
		tmpl.ExcludedIPRanges = exclIPs
		tmpl.PermittedEmailAddresses = opts.PermittedEmails
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, subPriv.Public(), rootSigner)
	if err != nil {
		return nil, err
	}
	subCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	subID := store.NewUUID()
	sealedSubKey, err := e.vault.SealTenantSecret(tenantID, tenant.WrappedDEK, "subca_key", subID, subKeyPEM)
	if err != nil {
		return nil, err
	}

	subCA := &store.CertificateAuthority{
		ID:                         subID,
		TenantID:                   tenantID,
		ParentCAID:                 rootCA.ID,
		Slug:                       slug,
		CommonName:                 commonName,
		CAType:                     "issuing_subca",
		KeyAlgorithm:               keyAlg,
		Status:                     "active",
		CertPEM:                    subCertPEM,
		ChainPEM:                   subCertPEM + rootCA.CertPEM,
		PrivateKeySealed:           sealedSubKey,
		CRLNumber:                  1,
		CRLValidityHours:           24,
		CustomCRLURLs:              opts.CustomCRLURLs,
		NameConstraintsDNS:         permittedDomains,
		NameConstraintsExcludedDNS: opts.ExcludedDomains,
		NameConstraintsIPs:         opts.PermittedIPRanges,
		NameConstraintsExcludedIPs: opts.ExcludedIPRanges,
		NameConstraintsEmails:      opts.PermittedEmails,
		Purpose:                    strings.ToLower(strings.TrimSpace(opts.Purpose)),
		MaxLeafValidityDays:        opts.MaxLeafValidityDays,
		NotBefore:                  now,
		NotAfter:                   notAfter,
		CreatedAt:                  time.Now().UTC(),
	}
	if err := e.repo.SaveCA(scope, subCA); err != nil {
		return nil, err
	}
	_, _ = e.rebuildAndStoreRootCRL(scope, rootCA, rootCert, rootSigner)
	return subCA, nil
}

// CreateExternalSubCACSR creates a sub-CA private key in the vault and returns an X.509 CSR
// to be signed by an existing enterprise root CA (e.g. Microsoft AD CS or an offline root CA).
func (e *Engine) CreateExternalSubCACSR(scope store.AccessScope, tenantID, slug, commonName, org, keyAlg string) (*store.CertificateAuthority, error) {
	return e.CreateExternalSubCACSRWithOptions(scope, tenantID, slug, commonName, org, keyAlg, CASubjectOptions{})
}

func (e *Engine) CreateExternalSubCACSRWithOptions(scope store.AccessScope, tenantID, slug, commonName, org, keyAlg string, opts CASubjectOptions) (*store.CertificateAuthority, error) {
	tenant, err := e.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}
	priv, keyPEM, err := GenerateKeyPair(keyAlg)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(keyPEM)

	csrTmpl := &x509.CertificateRequest{
		Subject: buildCASubject(commonName, org, opts),
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, priv)
	if err != nil {
		return nil, err
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	caID := store.NewUUID()
	sealedKey, err := e.vault.SealTenantSecret(tenantID, tenant.WrappedDEK, "subca_key", caID, keyPEM)
	if err != nil {
		return nil, err
	}

	ca := &store.CertificateAuthority{
		ID:               caID,
		TenantID:         tenantID,
		Slug:             slug,
		CommonName:       commonName,
		CAType:           "external_csr_subca",
		KeyAlgorithm:     keyAlg,
		Status:           "pending_csr",
		CSRPEM:           csrPEM,
		PrivateKeySealed: sealedKey,
		CRLNumber:        1,
		CRLValidityHours: 24,
		CustomCRLURLs:    opts.CustomCRLURLs,
		CreatedAt:        time.Now().UTC(),
	}
	if err := e.repo.SaveCA(scope, ca); err != nil {
		return nil, err
	}
	return ca, nil
}

// ActivateExternalSubCA imports the sub-CA certificate signed by the external root CA / AD CS.
func (e *Engine) ActivateExternalSubCA(scope store.AccessScope, caID, certPEM, chainPEM string) (*store.CertificateAuthority, error) {
	ca, err := e.repo.GetCA(scope, caID)
	if err != nil {
		return nil, err
	}
	if ca.CAType != "external_csr_subca" {
		return nil, i18n.New("msg.pki.external_subca_required")
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid sub-CA certificate: %w", err)
	}
	if !cert.IsCA || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
		return nil, i18n.New("msg.pki.imported_not_ca")
	}
	if cert.NotAfter.Before(time.Now().UTC()) {
		return nil, i18n.New("msg.pki.ca_expired")
	}
	tenant, err := e.repo.GetTenant(scope, ca.TenantID)
	if err != nil {
		return nil, err
	}
	keyPEM, err := e.vault.OpenTenantSecret(ca.TenantID, tenant.WrappedDEK, "subca_key", ca.ID, ca.PrivateKeySealed)
	if err != nil {
		return nil, fmt.Errorf("sub-CA private key could not be decrypted: %w", err)
	}
	defer acrypto.ZeroBytes(keyPEM)
	signer, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return nil, i18n.New("msg.pki.key_cert_mismatch")
	}
	ca.CertPEM = certPEM
	if chainPEM != "" {
		ca.ChainPEM = chainPEM
	} else {
		ca.ChainPEM = certPEM
	}
	ca.NotBefore = cert.NotBefore
	ca.NotAfter = cert.NotAfter
	ca.Status = "active"
	if err := e.repo.SaveCA(scope, ca); err != nil {
		return nil, err
	}
	return ca, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	if eq, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return eq.Equal(b)
	}
	return false
}

type IssueCertOptions struct {
	Name            string
	Profile         string
	CommonName      string
	SANDNS          []string
	SANIPs          []string
	SANEmails       []string
	SubjectOrg      string
	SubjectOU       string
	SubjectCountry  string
	SubjectLocality string
	Owner           string
	Notes           string
	KeyAlgorithm    string
	ValidityDays    int
}

// IssueCertificate issues an internal end-entity certificate (with a new key pair in the vault) via an active issuing sub-CA.
func (e *Engine) IssueCertificate(scope store.AccessScope, tenantID, subCAID, name, profile, commonName string, sanDNS, sanIPs []string, keyAlg string, validityDays int) (*store.Certificate, error) {
	return e.IssueCertificateWithOptions(scope, tenantID, subCAID, IssueCertOptions{
		Name:         name,
		Profile:      profile,
		CommonName:   commonName,
		SANDNS:       sanDNS,
		SANIPs:       sanIPs,
		KeyAlgorithm: keyAlg,
		ValidityDays: validityDays,
	})
}

func (e *Engine) IssueCertificateWithOptions(scope store.AccessScope, tenantID, subCAID string, opts IssueCertOptions) (*store.Certificate, error) {
	tenant, err := e.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}
	priv, keyPEM, err := GenerateKeyPair(opts.KeyAlgorithm)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(keyPEM)

	var parsedIPs []net.IP
	for _, rawIP := range opts.SANIPs {
		if ip := net.ParseIP(strings.TrimSpace(rawIP)); ip != nil {
			parsedIPs = append(parsedIPs, ip)
		}
	}

	certDER, subCA, err := e.signEndEntityWithOptions(scope, tenant, subCAID, opts.Profile, opts.CommonName, opts.SANDNS, parsedIPs, opts, priv.Public(), opts.ValidityDays)
	if err != nil {
		return nil, err
	}
	parsedCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	certID := store.NewUUID()
	sealedPriv, err := e.vault.SealTenantSecret(tenantID, tenant.WrappedDEK, "cert_key", certID, keyPEM)
	if err != nil {
		return nil, err
	}

	sha256Sum := sha256.Sum256(certDER)
	sha1Sum := sha1.Sum(certDER)
	now := time.Now().UTC()

	record := &store.Certificate{
		ID:               certID,
		TenantID:         tenantID,
		Name:             opts.Name,
		SourceType:       "internal_ca",
		IssuingCAID:      subCA.ID,
		Profile:          opts.Profile,
		CommonName:       opts.CommonName,
		SANDNS:           opts.SANDNS,
		SANIPs:           opts.SANIPs,
		SANEmails:        opts.SANEmails,
		SubjectOrg:       opts.SubjectOrg,
		SubjectOU:        opts.SubjectOU,
		SubjectCountry:   opts.SubjectCountry,
		SubjectLocality:  opts.SubjectLocality,
		Owner:            opts.Owner,
		Notes:            opts.Notes,
		KeyAlgorithm:     opts.KeyAlgorithm,
		RenewBeforeDays:  14,
		SerialNumber:     strings.ToUpper(hex.EncodeToString(parsedCert.SerialNumber.Bytes())),
		ThumbprintSHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		ThumbprintSHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		CertPEM:          certPEM,
		ChainPEM:         subCA.ChainPEM,
		PrivateKeySealed: sealedPriv,
		Status:           "issued",
		NotBefore:        parsedCert.NotBefore,
		NotAfter:         parsedCert.NotAfter,
		LastRenewedAt:    &now,
	}
	if err := e.repo.SaveCertificate(scope, record); err != nil {
		return nil, err
	}
	return record, nil
}

// SignACMECSR signs a CSR validated by the internal ACME server (e.g. from Synology, win-acme, certbot).
func (e *Engine) SignACMECSR(tenantID, subCAID string, csr *x509.CertificateRequest, validityDays int) (*store.Certificate, error) {
	sysScope := store.AccessScope{TenantID: tenantID, IsSuperAdmin: true, Actor: "internal-acme"}
	tenant, err := e.repo.GetTenant(sysScope, tenantID)
	if err != nil {
		return nil, err
	}
	if err := ValidateCSRPublicKey(csr); err != nil {
		return nil, err
	}
	cn := csr.Subject.CommonName
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0]
	}

	certDER, subCA, err := e.signEndEntity(sysScope, tenant, subCAID, "tls_server", cn, csr.DNSNames, csr.IPAddresses, csr.PublicKey, validityDays)
	if err != nil {
		return nil, err
	}
	parsedCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	sha256Sum := sha256.Sum256(certDER)
	sha1Sum := sha1.Sum(certDER)
	now := time.Now().UTC()

	var ipStrs []string
	for _, ip := range parsedCert.IPAddresses {
		ipStrs = append(ipStrs, ip.String())
	}

	record := &store.Certificate{
		ID:               store.NewUUID(),
		TenantID:         tenantID,
		Name:             "acme-" + cn,
		SourceType:       "internal_ca",
		IssuingCAID:      subCA.ID,
		Profile:          "tls_server",
		CommonName:       cn,
		SANDNS:           nonNilStrings(parsedCert.DNSNames),
		SANIPs:           ipStrs,
		KeyAlgorithm:     KeyAlgorithmOf(parsedCert.PublicKey),
		RenewBeforeDays:  14,
		SerialNumber:     strings.ToUpper(hex.EncodeToString(parsedCert.SerialNumber.Bytes())),
		ThumbprintSHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		ThumbprintSHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		CertPEM:          certPEM,
		ChainPEM:         subCA.ChainPEM,
		Status:           "issued",
		NotBefore:        parsedCert.NotBefore,
		NotAfter:         parsedCert.NotAfter,
		LastRenewedAt:    &now,
	}
	if err := e.repo.SaveCertificate(sysScope, record); err != nil {
		return nil, err
	}
	return record, nil
}

// SignExternalCSR signs a user-supplied PKCS#10 CSR PEM via an active issuing sub-CA and stores the issued leaf certificate.
func (e *Engine) SignExternalCSR(scope store.AccessScope, tenantID, subCAID, name, profile, csrPEM, owner, notes string, validityDays int) (*store.Certificate, error) {
	tenant, err := e.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil {
		return nil, i18n.New("msg.pki.csr_pem_invalid")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid CSR: %w", err)
	}
	if err := ValidateCSRPublicKey(csr); err != nil {
		return nil, err
	}
	cn := strings.TrimSpace(csr.Subject.CommonName)
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0]
	}
	if strings.TrimSpace(name) == "" {
		name = cn
	}
	opts := IssueCertOptions{
		Name:            strings.TrimSpace(name),
		Profile:         profile,
		CommonName:      cn,
		SANDNS:          csr.DNSNames,
		SANEmails:       csr.EmailAddresses,
		SubjectOrg:      firstOrEmpty(csr.Subject.Organization),
		SubjectOU:       firstOrEmpty(csr.Subject.OrganizationalUnit),
		SubjectCountry:  firstOrEmpty(csr.Subject.Country),
		SubjectLocality: firstOrEmpty(csr.Subject.Locality),
		Owner:           strings.TrimSpace(owner),
		Notes:           strings.TrimSpace(notes),
		ValidityDays:    validityDays,
	}
	certDER, subCA, err := e.signEndEntityWithOptions(scope, tenant, subCAID, profile, cn, csr.DNSNames, csr.IPAddresses, opts, csr.PublicKey, validityDays)
	if err != nil {
		return nil, err
	}
	parsedCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	sha256Sum := sha256.Sum256(certDER)
	sha1Sum := sha1.Sum(certDER)
	now := time.Now().UTC()
	var ipStrs []string
	for _, ip := range parsedCert.IPAddresses {
		ipStrs = append(ipStrs, ip.String())
	}
	record := &store.Certificate{
		ID:               store.NewUUID(),
		TenantID:         tenantID,
		Name:             opts.Name,
		SourceType:       "internal_ca",
		IssuingCAID:      subCA.ID,
		Profile:          profile,
		CommonName:       cn,
		SANDNS:           nonNilStrings(parsedCert.DNSNames),
		SANIPs:           ipStrs,
		SANEmails:        parsedCert.EmailAddresses,
		SubjectOrg:       opts.SubjectOrg,
		SubjectOU:        opts.SubjectOU,
		SubjectCountry:   opts.SubjectCountry,
		SubjectLocality:  opts.SubjectLocality,
		Owner:            opts.Owner,
		Notes:            opts.Notes,
		KeyAlgorithm:     KeyAlgorithmOf(parsedCert.PublicKey),
		RenewBeforeDays:  14,
		SerialNumber:     strings.ToUpper(hex.EncodeToString(parsedCert.SerialNumber.Bytes())),
		ThumbprintSHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		ThumbprintSHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		CertPEM:          certPEM,
		ChainPEM:         subCA.ChainPEM,
		Status:           "issued",
		NotBefore:        parsedCert.NotBefore,
		NotAfter:         parsedCert.NotAfter,
		LastRenewedAt:    &now,
	}
	if err := e.repo.SaveCertificate(scope, record); err != nil {
		return nil, err
	}
	return record, nil
}

// RevokeSubCA unlocks the parent root CA using rootPassphrase, marks the issuing sub-CA as revoked
// and rebuilds & persists the root CA's CRL containing the revoked sub-CA certificate.
func (e *Engine) RevokeSubCA(scope store.AccessScope, subCAID, rootPassphrase string, reason int) (*store.CertificateAuthority, error) {
	if !((reason >= 0 && reason <= 6) || reason == 9 || reason == 10) {
		return nil, i18n.New("msg.pki.crl_reason_invalid", reason)
	}
	subCA, err := e.repo.GetCA(scope, subCAID)
	if err != nil {
		return nil, err
	}
	if subCA.CAType != "issuing_subca" || subCA.ParentCAID == "" {
		return nil, i18n.New("msg.pki.subca_not_own_issuing")
	}
	rootCA, err := e.repo.GetCA(scope, subCA.ParentCAID)
	if err != nil {
		return nil, i18n.New("msg.pki.root_ca_not_found")
	}
	tenant, err := e.repo.GetTenant(scope, rootCA.TenantID)
	if err != nil {
		return nil, err
	}
	rootKeyPEM, err := e.vault.OpenRootCAKey(tenant.ID, tenant.WrappedDEK, rootCA.ID, rootCA.PrivateKeySealed, rootPassphrase)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(rootKeyPEM)

	rootSigner, err := ParsePrivateKeyPEM(rootKeyPEM)
	if err != nil {
		return nil, err
	}
	rootCert, err := ParseCertPEM(rootCA.CertPEM)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	if subCA.Status != "revoked" {
		subCA.Status = "revoked"
		subCA.RevokedAt = &now
		subCA.RevocationReason = reason
		if err := e.repo.SaveCA(scope, subCA); err != nil {
			return nil, err
		}
	}

	if _, rErr := e.rebuildAndStoreRootCRL(scope, rootCA, rootCert, rootSigner); rErr != nil {
		return nil, rErr
	}
	return subCA, nil
}

// RefreshRootCRL unlocks a root CA briefly in RAM to re-sign its 1-year CA CRL with an incremented CRLNumber.
func (e *Engine) RefreshRootCRL(scope store.AccessScope, rootCAID, rootPassphrase string) (*store.CertificateAuthority, error) {
	rootCA, err := e.repo.GetCA(scope, rootCAID)
	if err != nil || rootCA.CAType != "root" {
		return nil, i18n.New("msg.pki.root_ca_not_found")
	}
	tenant, err := e.repo.GetTenant(scope, rootCA.TenantID)
	if err != nil {
		return nil, err
	}
	rootKeyPEM, err := e.vault.OpenRootCAKey(tenant.ID, tenant.WrappedDEK, rootCA.ID, rootCA.PrivateKeySealed, rootPassphrase)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(rootKeyPEM)

	rootSigner, err := ParsePrivateKeyPEM(rootKeyPEM)
	if err != nil {
		return nil, err
	}
	rootCert, err := ParseCertPEM(rootCA.CertPEM)
	if err != nil {
		return nil, err
	}
	return e.rebuildAndStoreRootCRL(scope, rootCA, rootCert, rootSigner)
}

func (e *Engine) rebuildAndStoreRootCRL(scope store.AccessScope, rootCA *store.CertificateAuthority, rootCert *x509.Certificate, rootSigner crypto.Signer) (*store.CertificateAuthority, error) {
	var revokedSubs []*store.CertificateAuthority
	for _, existing := range e.repo.ListCAs(scope) {
		if existing.ParentCAID == rootCA.ID && existing.Status == "revoked" {
			revokedSubs = append(revokedSubs, existing)
		}
	}
	nextRootCRLNum := rootCA.CRLNumber + 1
	rootCRLURLs, _, _ := ResolveRevocationURLs(e.getCRLBaseURL(), rootCA)
	rootCRLDER, err := buildRootCRLDER(rootCert, rootSigner, nextRootCRLNum, revokedSubs, rootCRLURLs)
	if err != nil {
		return nil, err
	}
	rootCA.CRLNumber = nextRootCRLNum
	rootCA.RootCRLDER = rootCRLDER
	if err := e.repo.SaveCA(scope, rootCA); err != nil {
		return nil, err
	}
	return rootCA, nil
}

// RevokeCertificate revokes an issued certificate per RFC 5280.
func (e *Engine) RevokeCertificate(scope store.AccessScope, certID string, reason int) (*store.Certificate, error) {
	if !((reason >= 0 && reason <= 6) || reason == 9 || reason == 10) {
		return nil, i18n.New("msg.pki.crl_reason_invalid", reason)
	}
	cert, err := e.repo.GetCertificate(scope, certID)
	if err != nil {
		return nil, err
	}
	if cert.Status == "revoked" && cert.RevokedAt != nil {
		if cert.RevocationReason == 0 && reason > 0 {
			cert.RevocationReason = reason
			if err := e.repo.SaveCertificate(scope, cert); err != nil {
				return nil, err
			}
		}
		return cert, nil
	}
	now := time.Now().UTC()
	cert.Status = "revoked"
	cert.RevokedAt = &now
	cert.RevocationReason = reason
	if err := e.repo.SaveCertificate(scope, cert); err != nil {
		return nil, err
	}
	e.repo.RecordCertEvent(cert.TenantID, cert.ID, "revoked", map[string]string{"reason": strconv.Itoa(reason), "by": scope.Actor})
	return cert, nil
}

// OpenSubCASigner decrypts the signing key of an active issuing sub-CA in memory.
func (e *Engine) OpenSubCASigner(subCA *store.CertificateAuthority) (crypto.Signer, *x509.Certificate, error) {
	if subCA.CAType == "root" || subCA.Status != "active" {
		return nil, nil, i18n.New("msg.pki.only_active_subca_signs")
	}
	tenant, err := e.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, subCA.TenantID)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := e.vault.OpenTenantSecret(subCA.TenantID, tenant.WrappedDEK, "subca_key", subCA.ID, subCA.PrivateKeySealed)
	if err != nil {
		return nil, nil, err
	}
	defer acrypto.ZeroBytes(keyPEM)

	signer, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, nil, err
	}
	caCert, err := ParseCertPEM(subCA.CertPEM)
	if err != nil {
		return nil, nil, err
	}
	return signer, caCert, nil
}

// IssueDelegatedOCSPResponder creates or rotates an RFC 6960 delegated OCSP responder certificate
// signed by the active sub-CA (with id-kp-OCSPSigning EKU and id-pkix-ocsp-nocheck).
func (e *Engine) IssueDelegatedOCSPResponder(scope store.AccessScope, caID string, validityDays int) (*store.CertificateAuthority, error) {
	ca, err := e.repo.GetCA(scope, caID)
	if err != nil {
		return nil, err
	}
	signer, caCert, err := e.OpenSubCASigner(ca)
	if err != nil {
		return nil, err
	}
	if validityDays <= 0 {
		validityDays = 90
	}
	if validityDays < 7 {
		validityDays = 7
	}
	if validityDays > 365 {
		validityDays = 365
	}
	tenant, err := e.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, ca.TenantID)
	if err != nil {
		return nil, err
	}

	ocspSigner, ocspKeyPEM, err := GenerateKeyPair("ECDSA-P256")
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(ocspKeyPEM)

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := computeSubjectKeyID(ocspSigner.Public())
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	notAfter := now.AddDate(0, 0, validityDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   caCert.Subject.CommonName + " OCSP Responder",
			Organization: caCert.Subject.Organization,
		},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        caCert.SubjectKeyId,
		ExtraExtensions: []pkix.Extension{{
			// id-pkix-ocsp-nocheck (RFC 6960 §4.2.2.2.1): ASN.1 NULL value, non-critical.
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5},
			Critical: false,
			Value:    []byte{0x05, 0x00},
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, ocspSigner.Public(), signer)
	if err != nil {
		return nil, err
	}
	sealedKey, err := e.vault.SealTenantSecret(ca.TenantID, tenant.WrappedDEK, "ocsp_responder_key", ca.ID, ocspKeyPEM)
	if err != nil {
		return nil, err
	}
	ca.OCSPResponderCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	ca.OCSPResponderKeySealed = sealedKey
	ca.OCSPResponderNotAfter = &notAfter
	if err := e.repo.SaveCA(scope, ca); err != nil {
		return nil, err
	}
	return ca, nil
}

// OpenDelegatedOCSPSigner returns the active, unexpired delegated OCSP responder signer and cert if configured.
func (e *Engine) OpenDelegatedOCSPSigner(ca *store.CertificateAuthority) (crypto.Signer, *x509.Certificate, bool) {
	if ca == nil || ca.CAType == "root" || ca.Status != "active" ||
		ca.OCSPResponderCertPEM == "" || ca.OCSPResponderKeySealed == nil {
		return nil, nil, false
	}
	ocspCert, err := ParseCertPEM(ca.OCSPResponderCertPEM)
	if err != nil || time.Now().UTC().After(ocspCert.NotAfter) {
		return nil, nil, false
	}
	tenant, err := e.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, ca.TenantID)
	if err != nil {
		return nil, nil, false
	}
	keyPEM, err := e.vault.OpenTenantSecret(ca.TenantID, tenant.WrappedDEK, "ocsp_responder_key", ca.ID, ca.OCSPResponderKeySealed)
	if err != nil {
		return nil, nil, false
	}
	defer acrypto.ZeroBytes(keyPEM)
	signer, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, nil, false
	}
	return signer, ocspCert, true
}

func (e *Engine) signEndEntity(scope store.AccessScope, tenant *store.Tenant, subCAID, profile, cn string, sanDNS []string, sanIPs []net.IP, pub crypto.PublicKey, validityDays int) ([]byte, *store.CertificateAuthority, error) {
	return e.signEndEntityWithOptions(scope, tenant, subCAID, profile, cn, sanDNS, sanIPs, IssueCertOptions{}, pub, validityDays)
}

func (e *Engine) signEndEntityWithOptions(scope store.AccessScope, tenant *store.Tenant, subCAID, profile, cn string, sanDNS []string, sanIPs []net.IP, opts IssueCertOptions, pub crypto.PublicKey, validityDays int) ([]byte, *store.CertificateAuthority, error) {
	subCA, err := e.repo.GetCA(scope, subCAID)
	if err != nil {
		return nil, nil, err
	}
	signer, caCert, err := e.OpenSubCASigner(subCA)
	if err != nil {
		return nil, nil, err
	}
	checkNow := time.Now().UTC()
	if !caCert.NotAfter.After(checkNow) || caCert.NotBefore.After(checkNow) {
		return nil, nil, i18n.New("msg.pki.ca_expired")
	}
	if validityDays <= 0 {
		validityDays = 90
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := computeSubjectKeyID(pub)
	if err != nil {
		return nil, nil, err
	}

	// Code signing and client certificates identify a publisher or user, not a DNS host or IP.
	if len(sanDNS) == 0 && len(sanIPs) == 0 && len(opts.SANEmails) == 0 && cn != "" &&
		profile != "code_signing" && profile != "tls_client" && !strings.ContainsAny(cn, "@ \t\r\n") {
		if ip := net.ParseIP(cn); ip != nil {
			sanIPs = []net.IP{ip}
		} else {
			sanDNS = []string{cn}
		}
	}

	now := checkNow.Add(-2 * time.Minute)
	notAfter := now.AddDate(0, 0, validityDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, nil, i18n.New("msg.pki.ca_expired")
	}

	crlURLs, ocspURLs, aiaURLs := ResolveRevocationURLs(e.getCRLBaseURL(), subCA)

	subj := pkix.Name{CommonName: cn}
	if strings.TrimSpace(opts.SubjectOrg) != "" {
		subj.Organization = []string{strings.TrimSpace(opts.SubjectOrg)}
	}
	if strings.TrimSpace(opts.SubjectOU) != "" {
		subj.OrganizationalUnit = []string{strings.TrimSpace(opts.SubjectOU)}
	}
	if strings.TrimSpace(opts.SubjectCountry) != "" {
		subj.Country = []string{strings.ToUpper(strings.TrimSpace(opts.SubjectCountry))}
	}
	if strings.TrimSpace(opts.SubjectLocality) != "" {
		subj.Locality = []string{strings.TrimSpace(opts.SubjectLocality)}
	}

	var emails []string
	for _, em := range opts.SANEmails {
		em = strings.TrimSpace(em)
		if em != "" {
			emails = append(emails, em)
		}
	}

	if err := validateLeafAgainstSubCA(subCA, caCert, profile, sanDNS, sanIPs, emails, validityDays); err != nil {
		return nil, nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subj,
		DNSNames:              sanDNS,
		IPAddresses:           sanIPs,
		EmailAddresses:        emails,
		NotBefore:             now,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        caCert.SubjectKeyId,
		CRLDistributionPoints: crlURLs,
		OCSPServer:            ocspURLs,
		IssuingCertificateURL: aiaURLs,
		KeyUsage:              leafKeyUsage(pub),
	}

	switch profile {
	case "code_signing":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	case "tls_client":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "tls_server_client":
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	case "domain_controller":
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		tmpl.ExtraExtensions = []pkix.Extension{}
		tmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oidPKInitKDC}
	case "nps_radius":
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case "exchange_mail":
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	default: // tls_server
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, signer)
	if err != nil {
		return nil, nil, err
	}
	return der, subCA, nil
}

// GenerateKeyPair creates an RSA-4096, ECDSA-P256 or ECDSA-P384 key pair.
func GenerateKeyPair(alg string) (crypto.Signer, []byte, error) {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "RSA-4096":
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	case "RSA-2048":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	case "ECDSA-P384":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	case "ED25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	default: // ECDSA-P256
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
}

// KeyAlgorithmOf names the algorithm of a public key like GenerateKeyPair (e.g. for client CSRs).
func KeyAlgorithmOf(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "")
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unknown"
}

func ParsePrivateKeyPEM(keyPEM []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, i18n.New("msg.pki.key_pem_invalid")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, i18n.New("msg.pki.key_format_unknown")
}

func ParseCertPEM(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, i18n.New("msg.pki.cert_pem_invalid")
	}
	return x509.ParseCertificate(block.Bytes)
}

// randomSerial returns a positive serial number from [1, 2^159-1]: never 0 and at most 20 octets (RFC 5280 §4.1.2.2).
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 159), big.NewInt(1))
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

// leafKeyUsage: KeyEncipherment only for RSA keys (RSA key transport); ECDSA only signs (RFC 5480 §3).
func leafKeyUsage(pub crypto.PublicKey) x509.KeyUsage {
	if _, ok := pub.(*rsa.PublicKey); ok {
		return x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	}
	return x509.KeyUsageDigitalSignature
}

// computeSubjectKeyID implements RFC 5280 §4.2.1.2 Method 1 (SHA-1 of the subjectPublicKey BIT STRING).
func computeSubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spkiBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spkiBytes, &spki); err != nil {
		return nil, err
	}
	sum := sha1.Sum(spki.PublicKey.RightAlign())
	return sum[:], nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// BuildIDPExtension encodes an RFC 5280 §5.2.5 critical IssuingDistributionPoint CRL extension.
func BuildIDPExtension(urls []string, onlyUserCerts, onlyCACerts bool) (pkix.Extension, error) {
	var body []byte
	if len(urls) > 0 {
		var gnBytes []byte
		for _, u := range urls {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			uriRaw, err := asn1.Marshal(asn1.RawValue{
				Class: asn1.ClassContextSpecific,
				Tag:   6,
				Bytes: []byte(u),
			})
			if err != nil {
				return pkix.Extension{}, err
			}
			gnBytes = append(gnBytes, uriRaw...)
		}
		if len(gnBytes) > 0 {
			fullNameDER, err := asn1.Marshal(asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: true,
				Bytes:      gnBytes,
			})
			if err != nil {
				return pkix.Extension{}, err
			}
			dpDER, err := asn1.Marshal(asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: true,
				Bytes:      fullNameDER,
			})
			if err != nil {
				return pkix.Extension{}, err
			}
			body = append(body, dpDER...)
		}
	}
	if onlyUserCerts {
		bDER, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassContextSpecific,
			Tag:   1,
			Bytes: []byte{0xFF},
		})
		if err != nil {
			return pkix.Extension{}, err
		}
		body = append(body, bDER...)
	}
	if onlyCACerts {
		bDER, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassContextSpecific,
			Tag:   2,
			Bytes: []byte{0xFF},
		})
		if err != nil {
			return pkix.Extension{}, err
		}
		body = append(body, bDER...)
	}
	seqDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      body,
	})
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 28},
		Critical: true,
		Value:    seqDER,
	}, nil
}

func buildRootCRLDER(rootCert *x509.Certificate, rootSigner crypto.Signer, crlNum int64, revokedSubCAs []*store.CertificateAuthority, crlURLs []string) ([]byte, error) {
	now := time.Now().UTC().Add(-1 * time.Minute)
	next := now.AddDate(1, 0, 0)
	if next.After(rootCert.NotAfter) {
		next = rootCert.NotAfter
	}
	var entries []x509.RevocationListEntry
	for _, sub := range revokedSubCAs {
		subCert, err := ParseCertPEM(sub.CertPEM)
		if err != nil || subCert.SerialNumber == nil {
			continue
		}
		revAt := now
		if sub.RevokedAt != nil {
			revAt = sub.RevokedAt.UTC()
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   subCert.SerialNumber,
			RevocationTime: revAt,
			ReasonCode:     sub.RevocationReason,
		})
	}
	var extra []pkix.Extension
	if idp, err := BuildIDPExtension(crlURLs, false, true); err == nil {
		extra = append(extra, idp)
	}
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(crlNum),
		ThisUpdate:                now,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
		ExtraExtensions:           extra,
	}, rootCert, rootSigner)
}

// ValidateCSRPublicKey checks CSR proof-of-possession signature and key strength (rejects SHA-1 and weak/oversized RSA).
func ValidateCSRPublicKey(csr *x509.CertificateRequest) error {
	if csr == nil {
		return errors.New("CSR is nil")
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("invalid CSR signature: %w", err)
	}
	switch csr.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return errors.New("SHA-1 CSR signatures are not allowed")
	}
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 || k.N.BitLen() > 8192 || k.E < 3 || k.E%2 == 0 {
			return errors.New("RSA CSR public key must be 2048..8192 bits with odd exponent >= 3")
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return errors.New("ECDSA CSR public key must be at least 256 bits (P-256)")
		}
	case ed25519.PublicKey:
		// Allowed
	default:
		return errors.New("unsupported CSR public key algorithm")
	}
	return nil
}

func parseIPNets(cidrs []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP CIDR %q: %w", s, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func firstOrEmpty(s []string) string {
	if len(s) > 0 {
		return strings.TrimSpace(s[0])
	}
	return ""
}

// validateLeafAgainstSubCA enforces Sub-CA purpose (EKU restriction), max leaf validity, and X.509 Name Constraints prior to signing.
func validateLeafAgainstSubCA(subCA *store.CertificateAuthority, caCert *x509.Certificate, profile string, sanDNS []string, sanIPs []net.IP, sanEmails []string, validityDays int) error {
	purpose := strings.ToLower(strings.TrimSpace(subCA.Purpose))
	switch purpose {
	case "tls_server":
		switch profile {
		case "", "tls_server", "tls_server_client", "nps_radius", "exchange_mail":
		default:
			return i18n.New("msg.pki.subca_purpose_mismatch", profile, purpose)
		}
	case "tls_client_ad":
		switch profile {
		case "tls_client", "tls_server_client", "domain_controller", "ad_computer", "ad_user", "ad_domain_controller", "autocert-computer", "autocert-user", "autocert-domaincontroller":
		default:
			return i18n.New("msg.pki.subca_purpose_mismatch", profile, purpose)
		}
	case "code_signing":
		if profile != "code_signing" {
			return i18n.New("msg.pki.subca_purpose_mismatch", profile, purpose)
		}
	}
	if subCA.MaxLeafValidityDays > 0 && validityDays > subCA.MaxLeafValidityDays {
		return i18n.New("msg.pki.subca_max_validity_exceeded", validityDays, subCA.MaxLeafValidityDays)
	}
	if caCert == nil {
		return nil
	}
	for _, dns := range sanDNS {
		if len(caCert.ExcludedDNSDomains) > 0 && matchesAnyDNSConstraint(dns, caCert.ExcludedDNSDomains) {
			return i18n.New("msg.pki.subca_name_constraint_denied", dns)
		}
		if len(caCert.PermittedDNSDomains) > 0 && !matchesAnyDNSConstraint(dns, caCert.PermittedDNSDomains) {
			return i18n.New("msg.pki.subca_name_constraint_denied", dns)
		}
	}
	for _, ip := range sanIPs {
		for _, ex := range caCert.ExcludedIPRanges {
			if ex != nil && ex.Contains(ip) {
				return i18n.New("msg.pki.subca_name_constraint_denied", ip.String())
			}
		}
		if len(caCert.PermittedIPRanges) > 0 {
			ok := false
			for _, perm := range caCert.PermittedIPRanges {
				if perm != nil && perm.Contains(ip) {
					ok = true
					break
				}
			}
			if !ok {
				return i18n.New("msg.pki.subca_name_constraint_denied", ip.String())
			}
		}
	}
	for _, em := range sanEmails {
		if len(caCert.PermittedEmailAddresses) > 0 && !matchesAnyEmailConstraint(em, caCert.PermittedEmailAddresses) {
			return i18n.New("msg.pki.subca_name_constraint_denied", em)
		}
	}
	return nil
}

func matchesAnyDNSConstraint(name string, constraints []string) bool {
	n := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), "."), "*.")
	if n == "" {
		return false
	}
	for _, c := range constraints {
		c = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c)), ".")
		if c == "" {
			continue
		}
		if strings.HasPrefix(c, ".") {
			if strings.HasSuffix(n, c) || n == strings.TrimPrefix(c, ".") {
				return true
			}
		} else if n == c || strings.HasSuffix(n, "."+c) {
			return true
		}
	}
	return false
}

func matchesAnyEmailConstraint(email string, constraints []string) bool {
	em := strings.ToLower(strings.TrimSpace(email))
	_, host, hasAt := strings.Cut(em, "@")
	for _, c := range constraints {
		c = strings.ToLower(strings.TrimSpace(c))
		if strings.Contains(c, "@") {
			if em == c {
				return true
			}
		} else if hasAt && (host == c || strings.HasSuffix(host, "."+strings.TrimPrefix(c, ".")) || strings.HasPrefix(c, ".") && strings.HasSuffix(host, c)) {
			return true
		}
	}
	return false
}
