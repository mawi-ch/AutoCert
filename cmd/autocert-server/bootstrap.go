package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func bootstrapInitialAdminAndTenant(cfg *config.ServerConfig, repo *store.Repository, auditLog *audit.Logger) error {
	super := store.AccessScope{IsSuperAdmin: true, Actor: "bootstrap"}
	if len(repo.ListTenants(super)) == 0 {
		if _, err := repo.CreateTenant(super, "default", "Standard-Mandant", cfg.BootstrapAdminEmail); err != nil {
			return err
		}
	}
	if _, err := repo.FindUserByUsername(cfg.BootstrapAdminUser); err != nil {
		pw := cfg.BootstrapAdminPassword
		generated := false
		if pw == "" {
			raw := make([]byte, 12)
			_, _ = rand.Read(raw)
			pw = "AC#" + hex.EncodeToString(raw)
			generated = true
		}
		hash, err := acrypto.HashPassword(pw)
		if err != nil {
			return err
		}
		u := &store.User{
			Username:           cfg.BootstrapAdminUser,
			Email:              cfg.BootstrapAdminEmail,
			AuthSource:         "local",
			PasswordHash:       hash,
			GlobalRole:         "GlobalSuperAdmin",
			MustChangePassword: true,
		}
		if err := repo.SaveUser(super, u); err != nil {
			return err
		}
		auditLog.Record("", "bootstrap", "127.0.0.1", "user.bootstrap_created", "user", u.ID, map[string]string{"username": u.Username})
		repo.SyncAudit()
		if generated {
			pwFile := filepath.Join(cfg.DataDir, "initial-admin-password.txt")
			content := "Benutzer: " + u.Username + "\nEinmal-Passwort: " + pw + "\nWird nach der ersten Passwortänderung gelöscht.\n"
			if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(pwFile, []byte(content), 0o600); err != nil {
				return err
			}
			log.Printf("========================================================================")
			log.Printf("INITIALER SUPER-ADMIN ERSTELLT: Benutzer=%q", u.Username)
			log.Printf("Einmal-Passwort liegt in %s (Rechte 0600) – nach dem ersten Login ändern und TOTP-MFA aktivieren.", pwFile)
			log.Printf("========================================================================")
		}
	}
	return nil
}

// ensureServerTLSCert erzeugt ein selbstsigniertes Serverzertifikat, wenn keines da ist oder das selbst erzeugte
// den Servernamen nicht enthält (z. B. nach Änderung der Server-Adresse). Eigene Zertifikate bleiben unangetastet.
func ensureServerTLSCert(certPath, keyPath, baseDomain string) error {
	if _, err := os.Stat(keyPath); err == nil {
		if raw, cErr := os.ReadFile(certPath); cErr == nil {
			if !bootstrapCertNeedsRenewal(raw, baseDomain) {
				return nil
			}
			log.Printf("[TLS] Selbst erzeugtes Serverzertifikat enthält %q nicht – wird neu erzeugt", baseDomain)
		}
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	// Zufällige Seriennummer: Browser lehnen gleiche Aussteller/Seriennummer bei neu erzeugtem Zertifikat ab.
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: baseDomain, Organization: []string{"AutoCert Bootstrap TLS"}},
		DNSNames:     []string{baseDomain, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// bootstrapCertNeedsRenewal: nur das von AutoCert selbst erzeugte Zertifikat (Organisation "AutoCert Bootstrap TLS")
// wird ersetzt, wenn ihm der Servername fehlt; alles andere gilt als vom Betreiber hinterlegt.
func bootstrapCertNeedsRenewal(certPEM []byte, baseDomain string) bool {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "AutoCert Bootstrap TLS" {
		return false
	}
	return baseDomain != "" && c.VerifyHostname(baseDomain) != nil
}
