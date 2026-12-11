package pki

import (
	"crypto"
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

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
	"software.sslmate.com/src/go-pkcs12"
)

// ExportPKCS12 creates a password-protected PKCS#12 (.pfx) archive including the certificate chain
// using modern AES-256-CBC / SHA-256 encryption with 100,000 PBKDF2 iterations.
func ExportPKCS12(certPEM, chainPEM, keyPEM, exportPassword string) ([]byte, error) {
	return ExportPKCS12WithOptions(certPEM, chainPEM, keyPEM, exportPassword, false)
}

// ExportPKCS12WithOptions creates a password-protected PKCS#12 (.pfx) archive, supporting optional legacy 3DES/SHA-1 encoding.
func ExportPKCS12WithOptions(certPEM, chainPEM, keyPEM, exportPassword string, legacy bool) ([]byte, error) {
	if len(exportPassword) < 12 {
		return nil, i18n.New("msg.pki.pfx_password_short")
	}
	leaf, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid certificate: %w", err)
	}
	signer, err := ParsePrivateKeyPEM([]byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}

	var caCerts []*x509.Certificate
	rest := []byte(chainPEM)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			if c, pErr := x509.ParseCertificate(blk.Bytes); pErr == nil && !c.Equal(leaf) {
				caCerts = append(caCerts, c)
			}
		}
	}

	enc := pkcs12.Modern.WithIterations(100000)
	if legacy {
		enc = pkcs12.LegacyDES
	}
	pfxBytes, err := enc.Encode(signer, leaf, caCerts, exportPassword)
	if err != nil {
		return nil, fmt.Errorf("PKCS#12 creation failed: %w", err)
	}
	return pfxBytes, nil
}

// ImportCertificate reads either an uploaded .pfx/.p12 archive OR PEM data (cert + chain + optional key),
// checks that the keys match cryptographically and stores the certificate in the tenant vault.
func (e *Engine) ImportCertificate(
	scope store.AccessScope,
	tenantID, name string,
	pfxBytes []byte,
	pfxPassword string,
	certPEM, chainPEM, keyPEM string,
) (*store.Certificate, error) {
	tenant, err := e.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}

	var (
		leaf      *x509.Certificate
		chainList []*x509.Certificate
		privPEM   []byte
	)

	if len(pfxBytes) > 0 {
		privKeyAny, parsedLeaf, parsedCACerts, pErr := pkcs12.DecodeChain(pfxBytes, pfxPassword)
		if pErr != nil {
			return nil, fmt.Errorf("PFX file could not be decrypted (check the password): %w", pErr)
		}
		leaf = parsedLeaf
		chainList = parsedCACerts
		derKey, mErr := x509.MarshalPKCS8PrivateKey(privKeyAny)
		if mErr != nil {
			return nil, fmt.Errorf("PFX key conversion failed: %w", mErr)
		}
		privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: derKey})
		certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
		var cb strings.Builder
		for _, ca := range chainList {
			cb.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
		}
		chainPEM = cb.String()
	} else {
		parsedLeaf, pErr := ParseCertPEM(certPEM)
		if pErr != nil {
			return nil, fmt.Errorf("invalid PEM certificate: %w", pErr)
		}
		leaf = parsedLeaf
		if strings.TrimSpace(keyPEM) != "" {
			signer, kErr := ParsePrivateKeyPEM([]byte(keyPEM))
			if kErr != nil {
				return nil, fmt.Errorf("invalid private key PEM: %w", kErr)
			}
			if !publicKeysMatch(leaf.PublicKey, signer.Public()) {
				return nil, i18n.New("msg.pki.key_cert_mismatch")
			}
			privPEM = []byte(keyPEM)
		}
	}
	defer acrypto.ZeroBytes(privPEM)

	certID := store.NewUUID()
	var sealedKey *acrypto.SealedBlob
	if len(privPEM) > 0 {
		sealedKey, err = e.vault.SealTenantSecret(tenantID, tenant.WrappedDEK, "cert_key", certID, privPEM)
		if err != nil {
			return nil, err
		}
	}

	sha256Sum := sha256.Sum256(leaf.Raw)
	sha1Sum := sha1.Sum(leaf.Raw)
	cn := leaf.Subject.CommonName
	if cn == "" && len(leaf.DNSNames) > 0 {
		cn = leaf.DNSNames[0]
	}

	var ipStrs []string
	for _, ip := range leaf.IPAddresses {
		ipStrs = append(ipStrs, ip.String())
	}

	status := "issued"
	if time.Now().After(leaf.NotAfter) {
		status = "expired"
	}

	rec := &store.Certificate{
		ID:               certID,
		TenantID:         tenantID,
		Name:             strings.TrimSpace(name),
		SourceType:       "imported",
		Profile:          "tls_server",
		CommonName:       cn,
		SANDNS:           leaf.DNSNames,
		SANIPs:           ipStrs,
		KeyAlgorithm:     leaf.PublicKeyAlgorithm.String(),
		RenewBeforeDays:  30,
		SerialNumber:     strings.ToUpper(hex.EncodeToString(leaf.SerialNumber.Bytes())),
		ThumbprintSHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		ThumbprintSHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		CertPEM:          certPEM,
		ChainPEM:         chainPEM,
		PrivateKeySealed: sealedKey,
		Status:           status,
		NotBefore:        leaf.NotBefore,
		NotAfter:         leaf.NotAfter,
	}
	if rec.SANDNS == nil {
		rec.SANDNS = []string{}
	}
	if err := e.repo.SaveCertificate(scope, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func publicKeysMatch(a, b crypto.PublicKey) bool {
	return publicKeysEqual(a, b)
}

// BuildPKCS7DegenerateDER builds an RFC 2315 degenerate PKCS#7 SignedData (.p7b) bundle containing leaf and chain certificates.
func BuildPKCS7DegenerateDER(certPEM, chainPEM string) ([]byte, error) {
	var rawCerts []byte
	for _, pemSrc := range []string{certPEM, chainPEM} {
		rest := []byte(pemSrc)
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type == "CERTIFICATE" {
				rawCerts = append(rawCerts, b.Bytes...)
			}
		}
	}
	if len(rawCerts) == 0 {
		return nil, errors.New("no certificates available for PKCS#7 bundle")
	}
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
	}
	type signedData struct {
		Version          int
		DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
		ContentInfo      contentInfo
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		SignerInfos      []int         `asn1:"set"`
	}
	type outerContentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     signedData `asn1:"explicit,tag:0"`
	}
	return asn1.Marshal(outerContentInfo{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, // signedData
		Content: signedData{
			Version:          1,
			DigestAlgorithms: []pkix.AlgorithmIdentifier{},
			ContentInfo:      contentInfo{ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}}, // data
			Certificates: asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: true,
				Bytes:      rawCerts,
			},
			SignerInfos: []int{},
		},
	})
}
