package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Without an operator-supplied certificate the server creates its own: a long-lived bootstrap CA, name-constrained
// to the server names, issues the server certificate. Agents trust the CA (ca.crt, refreshed daily), so renewing the
// server certificate does not break them.

const (
	bootstrapOrg      = "AutoCert Bootstrap TLS"
	bootstrapCAFile   = "bootstrap-ca.crt"
	bootstrapCAKey    = "bootstrap-ca.key"
	bootstrapCAYears  = 20
	bootstrapLeafDays = 365
)

// ensureServerTLSCert creates the server certificate if there is none or if the self-generated one does not contain
// the server name or is nearing expiry. Operator-supplied certificates stay untouched.
func ensureServerTLSCert(certPath, keyPath, baseDomain string) error {
	dnsNames, ipAddrs := bootstrapNames(baseDomain)
	dir := filepath.Dir(certPath)
	if _, err := os.Stat(keyPath); err == nil {
		if raw, cErr := os.ReadFile(certPath); cErr == nil {
			if !bootstrapCertNeedsRenewal(raw, baseDomain) {
				if isBootstrapCert(raw) {
					// Certificates from before the bootstrap CA: create it now so agents learn it before the renewal.
					_, _, err := ensureBootstrapCA(dir, dnsNames, ipAddrs)
					return err
				}
				return nil
			}
			log.Printf("[TLS] self-generated server certificate requires renewal or lacks %q – regenerating", baseDomain)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ca, caKey, err := ensureBootstrapCA(dir, dnsNames, ipAddrs)
	if err != nil {
		return err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: baseDomain, Organization: []string{bootstrapOrg}},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddrs,
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.AddDate(0, 0, bootstrapLeafDays),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
	// Key first: a certificate that does not match its key would stop the listeners.
	if err := writeBootstrapFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return writeBootstrapFileAtomic(certPath, chain, 0o644)
}

// ensureBootstrapCA loads the bootstrap CA from dir or creates it when it is missing, unreadable, too close to expiry
// or does not permit the current server names.
func ensureBootstrapCA(dir string, dnsNames []string, ips []net.IP) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPath, keyPath := filepath.Join(dir, bootstrapCAFile), filepath.Join(dir, bootstrapCAKey)
	if ca, key, err := loadBootstrapCA(certPath, keyPath); err == nil && caPermits(ca, dnsNames, ips) &&
		ca.NotAfter.After(time.Now().AddDate(0, 0, 2*bootstrapLeafDays)) {
		return ca, key, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	var ipRanges []*net.IPNet
	for _, ip := range ips {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		ipRanges = append(ipRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:                randomSerial(),
		Subject:                     pkix.Name{CommonName: "AutoCert Bootstrap CA", Organization: []string{bootstrapOrg}},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.AddDate(bootstrapCAYears, 0, 0),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true, // RFC 5280 §4.2.1.10: the CA can only vouch for this server's names
		PermittedDNSDomains:         dnsNames,
		PermittedIPRanges:           ipRanges,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	if err := writeBootstrapFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, nil, err
	}
	if err := writeBootstrapFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, nil, err
	}
	log.Printf("[TLS] bootstrap CA created for %v %v", dnsNames, ips)
	return ca, key, nil
}

func loadBootstrapCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	cb, kb := firstPEM(certPEM), firstPEM(keyPEM)
	if cb == nil || kb == nil {
		return nil, nil, errors.New("bootstrap CA files are not PEM")
	}
	ca, err := x509.ParseCertificate(cb)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb)
	if err != nil {
		return nil, nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(ca.PublicKey) || !ca.IsCA {
		return nil, nil, errors.New("bootstrap CA key does not match")
	}
	return ca, key, nil
}

func caPermits(ca *x509.Certificate, dnsNames []string, ips []net.IP) bool {
	for _, n := range dnsNames {
		if !slices.Contains(ca.PermittedDNSDomains, n) {
			return false
		}
	}
	for _, ip := range ips {
		if !slices.ContainsFunc(ca.PermittedIPRanges, func(r *net.IPNet) bool { return r.Contains(ip) }) {
			return false
		}
	}
	return true
}

func bootstrapNames(baseDomain string) ([]string, []net.IP) {
	dnsNames := []string{"localhost"}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if ip := net.ParseIP(baseDomain); ip != nil {
		if !ip.IsLoopback() {
			ipAddrs = append(ipAddrs, ip)
		}
	} else if baseDomain != "" && baseDomain != "localhost" {
		dnsNames = append([]string{baseDomain}, dnsNames...)
	}
	return dnsNames, ipAddrs
}

// randomSerial is a positive 159-bit serial number [1, 2^159-1]: never 0 and RFC 5280 compliant.
func randomSerial() *big.Int {
	limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 159), big.NewInt(1))
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return serial.Add(serial, big.NewInt(1))
}

func firstPEM(raw []byte) []byte {
	if blk, _ := pem.Decode(raw); blk != nil {
		return blk.Bytes
	}
	return nil
}

// isBootstrapCert reports whether the first certificate of certPEM was generated by AutoCert itself.
func isBootstrapCert(certPEM []byte) bool {
	b := firstPEM(certPEM)
	if b == nil {
		return false
	}
	c, err := x509.ParseCertificate(b)
	return err == nil && len(c.Subject.Organization) == 1 && c.Subject.Organization[0] == bootstrapOrg
}
