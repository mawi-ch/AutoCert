package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
	"software.sslmate.com/src/go-pkcs12"
)

// ExportPKCS12 erzeugt ein passwortgeschütztes PKCS#12 (.pfx) Archiv inkl. Zertifikatskette
// (kompatibel mit Windows Server, IIS, Exchange, NPS, FortiGate und Citrix NetScaler).
func ExportPKCS12(certPEM, chainPEM, keyPEM, exportPassword string) ([]byte, error) {
	if len(exportPassword) < 6 {
		return nil, errors.New("das PFX-Schutzpasswort muss mindestens 6 Zeichen lang sein")
	}
	leaf, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("ungültiges Zertifikat: %w", err)
	}
	signer, err := ParsePrivateKeyPEM([]byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("ungültiger Private Key: %w", err)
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

	pfxBytes, err := pkcs12.Modern.Encode(signer, leaf, caCerts, exportPassword)
	if err != nil {
		return nil, fmt.Errorf("PKCS#12-Erzeugung fehlgeschlagen: %w", err)
	}
	return pfxBytes, nil
}

// ImportCertificate liest entweder ein hochgeladenes .pfx/.p12-Archiv ODER PEM-Daten (Cert + Chain + optionaler Key)
// ein, prüft die kryptografische Schlüssel-Übereinstimmung und speichert das Zertifikat im Mandanten-Vault.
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
			return nil, fmt.Errorf("PFX-Datei konnte nicht entschlüsselt werden (Passwort prüfen): %w", pErr)
		}
		leaf = parsedLeaf
		chainList = parsedCACerts
		derKey, mErr := x509.MarshalPKCS8PrivateKey(privKeyAny)
		if mErr != nil {
			return nil, fmt.Errorf("PFX-Schlüsselkonvertierung fehlgeschlagen: %w", mErr)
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
			return nil, fmt.Errorf("ungültiges PEM-Zertifikat: %w", pErr)
		}
		leaf = parsedLeaf
		if strings.TrimSpace(keyPEM) != "" {
			signer, kErr := ParsePrivateKeyPEM([]byte(keyPEM))
			if kErr != nil {
				return nil, fmt.Errorf("ungültiger Private-Key-PEM: %w", kErr)
			}
			if !publicKeysMatch(leaf.PublicKey, signer.Public()) {
				return nil, errors.New("der hochgeladene Private Key passt kryptografisch NICHT zum Zertifikat")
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
	switch pubA := a.(type) {
	case *rsa.PublicKey:
		pubB, ok := b.(*rsa.PublicKey)
		return ok && pubA.Equal(pubB)
	case *ecdsa.PublicKey:
		pubB, ok := b.(*ecdsa.PublicKey)
		return ok && pubA.Equal(pubB)
	default:
		return false
	}
}
