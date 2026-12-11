package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func bootstrapInitialAdminAndTenant(cfg *config.ServerConfig, repo *store.Repository, auditLog *audit.Logger) error {
	super := store.AccessScope{IsSuperAdmin: true, Actor: "bootstrap"}
	if len(repo.ListTenants(super)) == 0 {
		if _, err := repo.CreateTenant(super, "default", "Default tenant", cfg.BootstrapAdminEmail); err != nil {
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
			content := "User: " + u.Username + "\nOne-time password: " + pw + "\nDeleted after the first password change.\n"
			if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(pwFile, []byte(content), 0o600); err != nil {
				return err
			}
			log.Printf("========================================================================")
			log.Printf("INITIAL SUPER ADMIN CREATED: user=%q", u.Username)
			log.Printf("one-time password stored in %s (mode 0600) – change it after the first login and enable TOTP MFA.", pwFile)
			log.Printf("========================================================================")
		}
	}
	return nil
}

// ensureServerTLSCert creates a self-signed server certificate if there is none or if the self-generated one
// does not contain the server name or is nearing expiry. Custom certificates stay untouched.
func ensureServerTLSCert(certPath, keyPath, baseDomain string) error {
	if _, err := os.Stat(keyPath); err == nil {
		if raw, cErr := os.ReadFile(certPath); cErr == nil {
			if !bootstrapCertNeedsRenewal(raw, baseDomain) {
				return nil
			}
			log.Printf("[TLS] self-generated server certificate requires renewal or lacks %q – regenerating", baseDomain)
		}
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	// Positive 159-bit serial number [1, 2^159-1]: never 0 and RFC 5280 compliant.
	limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 159), big.NewInt(1))
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return err
	}
	serial.Add(serial, big.NewInt(1))

	dnsNames := []string{"localhost"}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if base := baseDomain; base != "" {
		if ip := net.ParseIP(base); ip != nil {
			if !ip.IsLoopback() {
				ipAddrs = append(ipAddrs, ip)
			}
		} else if base != "localhost" {
			dnsNames = append([]string{base}, dnsNames...)
		}
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: baseDomain, Organization: []string{"AutoCert Bootstrap TLS"}},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddrs,
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.AddDate(0, 0, 365),
		KeyUsage:     x509.KeyUsageDigitalSignature,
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
	if err := writeBootstrapFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return writeBootstrapFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func writeBootstrapFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tls-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// tlsCertReloader loads the server TLS certificate/key on demand, supports zero-downtime replacement on disk,
// and triggers auto-renewal of self-generated bootstrap certificates without restarting listeners.
type tlsCertReloader struct {
	certPath    string
	keyPath     string
	baseDomain  string
	mu          sync.RWMutex
	cert        *tls.Certificate
	certModTime time.Time
	lastStat    time.Time
	lastRenew   time.Time
}

func newTLSCertReloader(certPath, keyPath, baseDomain string) (*tlsCertReloader, error) {
	r := &tlsCertReloader{certPath: certPath, keyPath: keyPath, baseDomain: baseDomain}
	if _, err := r.reloadLocked(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *tlsCertReloader) reloadLocked() (*tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return nil, err
	}
	if st, sErr := os.Stat(r.certPath); sErr == nil {
		r.certModTime = st.ModTime()
	}
	now := time.Now()
	r.cert = &pair
	r.lastStat = now
	r.lastRenew = now
	return r.cert, nil
}

func (r *tlsCertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()
	r.mu.RLock()
	if r.cert != nil && now.Sub(r.lastStat) < 60*time.Second {
		c := r.cert
		r.mu.RUnlock()
		return c, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && now.Sub(r.lastStat) < 60*time.Second {
		return r.cert, nil
	}
	r.lastStat = now
	if now.Sub(r.lastRenew) >= 12*time.Hour {
		r.lastRenew = now
		_ = ensureServerTLSCert(r.certPath, r.keyPath, r.baseDomain)
	}
	if st, err := os.Stat(r.certPath); err == nil && !st.ModTime().Equal(r.certModTime) {
		if pair, lErr := r.reloadLocked(); lErr == nil {
			return pair, nil
		}
	}
	if r.cert != nil {
		return r.cert, nil
	}
	return r.reloadLocked()
}

// bootstrapCertNeedsRenewal: only the certificate generated by AutoCert itself (organization "AutoCert Bootstrap TLS")
// is replaced when it lacks the server name or expires within 30 days; anything else is treated as operator-supplied.
func bootstrapCertNeedsRenewal(certPEM []byte, baseDomain string) bool {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "AutoCert Bootstrap TLS" {
		return false
	}
	if time.Until(c.NotAfter) < 30*24*time.Hour {
		return true
	}
	return baseDomain != "" && c.VerifyHostname(baseDomain) != nil
}
