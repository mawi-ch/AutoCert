package acmeclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/dnscheck"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

const (
	LetsEncryptProductionURL = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ZeroSSLProductionURL     = "https://acme.zerossl.com/v2/DV90"
	GoogleTrustProductionURL = "https://dv.acme-v02.api.pki.goog/directory"
)

// Manager führt ausgehende RFC-8555 ACME-Bestellungen und automatische Erneuerungen per DNS-01 durch.
type Manager struct {
	repo       *store.Repository
	vault      *acrypto.EnvelopeVault
	httpClient *http.Client
}

func NewManager(repo *store.Repository, vault *acrypto.EnvelopeVault) *Manager {
	return &Manager{
		repo:       repo,
		vault:      vault,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// ComputeDNS01KeyAuthDigest berechnet aus Challenge-Token und JWK-Thumbprint den RFC-8555 TXT-Wert:
// BASE64URL(SHA256(token + "." + jwkThumbprint))
func ComputeDNS01KeyAuthDigest(token string, accountPub *ecdsa.PublicKey) (txtValue string, keyAuth string, err error) {
	thumb, err := ComputeECDSAJWKThumbprint(accountPub)
	if err != nil {
		return "", "", err
	}
	keyAuth = token + "." + thumb
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:]), keyAuth, nil
}

// ComputeECDSAJWKThumbprint berechnet den kanonischen RFC-7638 JWK-Thumbprint eines P-256 Account-Keys.
func ComputeECDSAJWKThumbprint(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return "", errors.New("ACME Account-Key erfordert P-256")
	}
	xBytes := pad32(pub.X.Bytes())
	yBytes := pad32(pub.Y.Bytes())
	canonicalJWK := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(xBytes),
		base64.RawURLEncoding.EncodeToString(yBytes),
	)
	sum := sha256.Sum256([]byte(canonicalJWK))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// BuildEABJWS erstellt das RFC-8555 External Account Binding (HS256) Objekt für ZeroSSL, GTS, Sectigo, DigiCert & SwissSign.
func BuildEABJWS(eabKID string, eabHMAC []byte, accountPub *ecdsa.PublicKey, newAccountURL string) (map[string]string, error) {
	jwkMap := ecdsaPublicJWK(accountPub)
	jwkBytes, err := json.Marshal(jwkMap)
	if err != nil {
		return nil, err
	}
	protectedBytes, err := json.Marshal(map[string]string{
		"alg": "HS256",
		"kid": eabKID,
		"url": newAccountURL,
	})
	if err != nil {
		return nil, err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protectedBytes)
	payB64 := base64.RawURLEncoding.EncodeToString(jwkBytes)
	mac := hmac.New(sha256.New, eabHMAC)
	mac.Write([]byte(protB64 + "." + payB64))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return map[string]string{
		"protected": protB64,
		"payload":   payB64,
		"signature": sigB64,
	}, nil
}

// RequestOrRenewPublicCert führt den kompletten ausgehenden ACME DNS-01 Ablauf (inkl. CNAME-Delegation) aus.
func (m *Manager) RequestOrRenewPublicCert(ctx context.Context, scope store.AccessScope, tenantID, name, commonName string, sanDNS []string, keyAlg string, acmeAcc *store.ACMEAccount, dnsProv *store.DNSProvider) (*store.Certificate, error) {
	return m.order(ctx, scope, tenantID, name, commonName, sanDNS, keyAlg, acmeAcc, dnsProv, nil)
}

// RequestPublicCertForCSR bestellt für den CSR eines Clients (Public-ACME-Proxy): Der Schlüssel bleibt beim Client,
// AutoCert speichert nur das Zertifikat und erneuert es nicht selbst.
func (m *Manager) RequestPublicCertForCSR(ctx context.Context, scope store.AccessScope, tenantID, name string, csr *x509.CertificateRequest, acmeAcc *store.ACMEAccount, dnsProv *store.DNSProvider) (*store.Certificate, error) {
	cn := csr.Subject.CommonName
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0]
	}
	return m.order(ctx, scope, tenantID, name, cn, csr.DNSNames, "", acmeAcc, dnsProv, csr)
}

func (m *Manager) order(ctx context.Context, scope store.AccessScope, tenantID, name, commonName string, sanDNS []string, keyAlg string, acmeAcc *store.ACMEAccount, dnsProv *store.DNSProvider, clientCSR *x509.CertificateRequest) (*store.Certificate, error) {
	tenant, err := m.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}

	// 1. Account-Key & DNS-Credentials im RAM entschlüsseln
	accKeyPEM, err := m.vault.OpenTenantSecret(tenantID, tenant.WrappedDEK, "acme_acc_key", acmeAcc.ID, acmeAcc.AccountKeySealed)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(accKeyPEM)

	signerAny, err := pki.ParsePrivateKeyPEM(accKeyPEM)
	if err != nil {
		return nil, err
	}
	accPriv, ok := signerAny.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ACME-Account-Schlüssel muss ECDSA P-256 sein")
	}

	dnsCreds, err := m.vault.OpenTenantSecret(tenantID, tenant.WrappedDEK, "dns_creds", dnsProv.ID, dnsProv.CredentialsSealed)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(dnsCreds)

	solver, err := NewSolver(dnsProv.ProviderCode, dnsCreds)
	if err != nil {
		return nil, err
	}

	// 2. ACME Directory laden
	dir, err := m.fetchDirectory(ctx, acmeAcc.DirectoryURL)
	if err != nil {
		return nil, err
	}
	nonce, err := m.fetchNonce(ctx, dir.NewNonce)
	if err != nil {
		return nil, err
	}

	// CAA vorab prüfen: verbietet der DNS die CA, früh mit verständlicher Meldung abbrechen statt mit einem CA-Fehler.
	if srv, sErr := dnscheck.Server(m.repo.GetSystemSettings(store.SystemRuntimeSettings{}).ACMEDNSResolver); sErr == nil {
		if bad := dnscheck.Forbidden(ctx, srv, dir.caaIssuer(acmeAcc.DirectoryURL), uniqueDomains(commonName, sanDNS)); bad != nil {
			return nil, i18n.New("msg.dns.caa_forbidden", bad.Args["checked"], bad.Args["name"], dir.caaIssuer(acmeAcc.DirectoryURL))
		}
	}

	// 3. ACME Account registrieren/abrufen (inkl. EAB falls gesetzt)
	kidURL := acmeAcc.AccountURL
	if kidURL == "" {
		accPayload := map[string]any{
			"termsOfServiceAgreed": true,
			"contact":              []string{"mailto:" + acmeAcc.Email},
		}
		if acmeAcc.EABKID != "" && acmeAcc.EABHMACSealed != nil {
			eabSecret, eErr := m.vault.OpenTenantSecret(tenantID, tenant.WrappedDEK, "acme_eab_hmac", acmeAcc.ID, acmeAcc.EABHMACSealed)
			if eErr != nil {
				return nil, eErr
			}
			eabObj, bErr := BuildEABJWS(acmeAcc.EABKID, eabSecret, &accPriv.PublicKey, dir.NewAccount)
			acrypto.ZeroBytes(eabSecret)
			if bErr != nil {
				return nil, bErr
			}
			accPayload["externalAccountBinding"] = eabObj
		}
		_, loc, nextNonce, aErr := m.signedPost(ctx, dir.NewAccount, nonce, accPriv, "", accPayload)
		if aErr != nil {
			return nil, aErr
		}
		nonce = nextNonce
		kidURL = loc
	}

	// 4. Neue Order für FQDN / Wildcard anlegen
	allDomains := uniqueDomains(commonName, sanDNS)
	identifiers := make([]map[string]string, 0, len(allDomains))
	for _, d := range allDomains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": d})
	}
	orderBody, orderURL, nextNonce, err := m.signedPost(ctx, dir.NewOrder, nonce, accPriv, kidURL, map[string]any{
		"identifiers": identifiers,
	})
	if err != nil {
		return nil, err
	}
	nonce = nextNonce

	var orderResp struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	if err := json.Unmarshal(orderBody, &orderResp); err != nil {
		return nil, err
	}

	// 5. Alle DNS-01 Authorizations lösen (inkl. sicherer CNAME-Delegation!)
	type cleanupTask struct{ rec, val string }
	var cleanups []cleanupTask
	defer func() {
		for _, c := range cleanups {
			_ = solver.CleanUpTXT(context.Background(), c.rec, c.val)
		}
	}()

	for _, authzURL := range orderResp.Authorizations {
		authzRaw, _, nNonce, aErr := m.signedPost(ctx, authzURL, nonce, accPriv, kidURL, nil)
		if aErr != nil {
			return nil, aErr
		}
		nonce = nNonce

		var authz struct {
			Status     string `json:"status"`
			Identifier struct {
				Value string `json:"value"`
			} `json:"identifier"`
			Challenges []struct {
				Type  string `json:"type"`
				URL   string `json:"url"`
				Token string `json:"token"`
			} `json:"challenges"`
		}
		if err := json.Unmarshal(authzRaw, &authz); err != nil {
			return nil, err
		}
		if authz.Status == "valid" {
			continue
		}

		var challURL, challToken string
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				challURL = ch.URL
				challToken = ch.Token
				break
			}
		}
		if challURL == "" {
			return nil, fmt.Errorf("CA bietet keine dns-01 Challenge für %s an", authz.Identifier.Value)
		}

		txtVal, _, err := ComputeDNS01KeyAuthDigest(challToken, &accPriv.PublicKey)
		if err != nil {
			return nil, err
		}
		effectiveRecord := ResolveChallengeRecordName(authz.Identifier.Value, dnsProv.ChallengeAliasDomain)
		if err := solver.PresentTXT(ctx, effectiveRecord, txtVal); err != nil {
			return nil, fmt.Errorf("DNS-01 TXT setzen fehlgeschlagen (%s): %w", effectiveRecord, err)
		}
		cleanups = append(cleanups, cleanupTask{rec: effectiveRecord, val: txtVal})

		propTimeout := time.Duration(dnsProv.PropagationTimeoutSeconds) * time.Second
		if propTimeout <= 0 {
			propTimeout = 60 * time.Second
		}
		_ = WaitForDNSPropagation(ctx, effectiveRecord, txtVal, propTimeout)

		_, _, nNonce, err = m.signedPost(ctx, challURL, nonce, accPriv, kidURL, map[string]any{})
		if err != nil {
			return nil, err
		}
		nonce = nNonce
	}

	// RFC 8555 §7.5.1: Die CA prüft asynchron – erst finalisieren, wenn die Order "ready" ist.
	for i := 0; orderResp.Status != "ready"; i++ {
		if orderResp.Status == "invalid" {
			return nil, errors.New("ACME-Order ungültig: die CA konnte die DNS-01-Challenge nicht bestätigen (TXT-Eintrag, CNAME-Delegation, Propagation prüfen)")
		}
		if i >= 30 {
			return nil, fmt.Errorf("ACME-Order nach 60 s noch nicht bereit (Status %s)", orderResp.Status)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		pollRaw, _, nNonce, pErr := m.signedPost(ctx, orderURL, nonce, accPriv, kidURL, nil)
		if pErr != nil {
			return nil, pErr
		}
		nonce = nNonce
		if err := json.Unmarshal(pollRaw, &orderResp); err != nil {
			return nil, err
		}
	}

	// 6. CSR des Clients übernehmen oder Schlüsselpaar & CSR erzeugen, dann Order finalisieren
	var certKeyPEM, csrDER []byte
	if clientCSR != nil {
		csrDER = clientCSR.Raw
	} else {
		certPriv, keyPEM, kErr := pki.GenerateKeyPair(keyAlg)
		if kErr != nil {
			return nil, kErr
		}
		certKeyPEM = keyPEM
		defer acrypto.ZeroBytes(certKeyPEM)
		if csrDER, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: commonName},
			DNSNames: allDomains,
		}, certPriv); err != nil {
			return nil, err
		}
	}

	finRaw, _, nextNonce, err := m.signedPost(ctx, orderResp.Finalize, nonce, accPriv, kidURL, map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	})
	if err != nil {
		return nil, err
	}
	nonce = nextNonce
	_ = json.Unmarshal(finRaw, &orderResp)

	// Auf Ausstellung warten falls Status noch processing ist
	for i := 0; i < 15 && orderResp.Certificate == ""; i++ {
		time.Sleep(2 * time.Second)
		pollRaw, _, nNonce, pErr := m.signedPost(ctx, orderURL, nonce, accPriv, kidURL, nil)
		if pErr != nil {
			return nil, pErr
		}
		nonce = nNonce
		_ = json.Unmarshal(pollRaw, &orderResp)
	}
	if orderResp.Certificate == "" {
		return nil, errors.New("ACME-Order lieferte keine Zertifikats-URL")
	}

	fullPEMBytes, _, _, err := m.signedPost(ctx, orderResp.Certificate, nonce, accPriv, kidURL, nil)
	if err != nil {
		return nil, err
	}

	leafPEM, chainPEM, leafX509, err := splitPEMBundle(fullPEMBytes)
	if err != nil {
		return nil, err
	}

	certID := store.NewUUID()
	var sealedKey *acrypto.SealedBlob
	if certKeyPEM != nil {
		if sealedKey, err = m.vault.SealTenantSecret(tenantID, tenant.WrappedDEK, "cert_key", certID, certKeyPEM); err != nil {
			return nil, err
		}
	}
	if keyAlg == "" {
		keyAlg = pki.KeyAlgorithmOf(leafX509.PublicKey)
	}
	sha256Sum := sha256.Sum256(leafX509.Raw)
	sha1Sum := sha1.Sum(leafX509.Raw)
	now := time.Now().UTC()

	record := &store.Certificate{
		ID:               certID,
		TenantID:         tenantID,
		Name:             name,
		SourceType:       "public_acme",
		ACMEAccountID:    acmeAcc.ID,
		DNSProviderID:    dnsProv.ID,
		Profile:          "tls_server",
		CommonName:       commonName,
		SANDNS:           allDomains,
		KeyAlgorithm:     keyAlg,
		RenewBeforeDays:  30,
		SerialNumber:     strings.ToUpper(hex.EncodeToString(leafX509.SerialNumber.Bytes())),
		ThumbprintSHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		ThumbprintSHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		CertPEM:          leafPEM,
		ChainPEM:         chainPEM,
		PrivateKeySealed: sealedKey,
		Status:           "issued",
		NotBefore:        leafX509.NotBefore,
		NotAfter:         leafX509.NotAfter,
		LastRenewedAt:    &now,
	}
	if err := m.repo.SaveCertificate(scope, record); err != nil {
		return nil, err
	}
	return record, nil
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	Meta       struct {
		CAAIdentities []string `json:"caaIdentities"`
	} `json:"meta"`
}

// caaIssuer: die CAA-Kennung aus dem Verzeichnis (RFC 8555 §7.1.1), sonst aus der bekannten Liste.
func (d *acmeDirectory) caaIssuer(dirURL string) string {
	if len(d.Meta.CAAIdentities) > 0 {
		return strings.ToLower(d.Meta.CAAIdentities[0])
	}
	return dnscheck.IssuerForDirectory(dirURL)
}

// CAAIssuer lädt das Verzeichnis und liefert die CAA-Kennung der CA ("" = unbekannt).
func (m *Manager) CAAIssuer(ctx context.Context, dirURL string) string {
	dir, err := m.fetchDirectory(ctx, dirURL)
	if err != nil {
		return dnscheck.IssuerForDirectory(dirURL)
	}
	return dir.caaIssuer(dirURL)
}

func (m *Manager) fetchDirectory(ctx context.Context, dirURL string) (*acmeDirectory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var d acmeDirectory
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (m *Manager) fetchNonce(ctx context.Context, nonceURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, nonceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	return resp.Header.Get("Replay-Nonce"), nil
}

func (m *Manager) signedPost(ctx context.Context, targetURL, nonce string, priv *ecdsa.PrivateKey, kid string, payload any) ([]byte, string, string, error) {
	hdr := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   targetURL,
	}
	if kid != "" {
		hdr["kid"] = kid
	} else {
		hdr["jwk"] = ecdsaPublicJWK(&priv.PublicKey)
	}
	protBytes, _ := json.Marshal(hdr)
	protB64 := base64.RawURLEncoding.EncodeToString(protBytes)

	payB64 := ""
	if payload != nil {
		payBytes, err := json.Marshal(payload)
		if err != nil {
			return nil, "", "", err
		}
		payB64 = base64.RawURLEncoding.EncodeToString(payBytes)
	}

	digest := sha256.Sum256([]byte(protB64 + "." + payB64))
	rInt, sInt, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, "", "", err
	}
	rawSig := append(pad32(rInt.Bytes()), pad32(sInt.Bytes())...)
	jwsBody, _ := json.Marshal(map[string]string{
		"protected": protB64,
		"payload":   payB64,
		"signature": base64.RawURLEncoding.EncodeToString(rawSig),
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(jwsBody))
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	nextNonce := resp.Header.Get("Replay-Nonce")
	if resp.StatusCode >= 400 {
		return nil, "", nextNonce, fmt.Errorf("ACME Fehler HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, resp.Header.Get("Location"), nextNonce, nil
}

func ecdsaPublicJWK(pub *ecdsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(pad32(pub.X.Bytes())),
		"y":   base64.RawURLEncoding.EncodeToString(pad32(pub.Y.Bytes())),
	}
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func uniqueDomains(cn string, sans []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, d := range append([]string{cn}, sans...) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func splitPEMBundle(bundle []byte) (leafPEM string, chainPEM string, leaf *x509.Certificate, err error) {
	rest := bundle
	var blocks []*pem.Block
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			blocks = append(blocks, b)
		}
	}
	if len(blocks) == 0 {
		return "", "", nil, errors.New("kein Zertifikat im ACME-Bundle enthalten")
	}
	leaf, err = x509.ParseCertificate(blocks[0].Bytes)
	if err != nil {
		return "", "", nil, err
	}
	leafPEM = string(pem.EncodeToMemory(blocks[0]))
	var chainBuf strings.Builder
	for _, b := range blocks[1:] {
		chainBuf.Write(pem.EncodeToMemory(b))
	}
	return leafPEM, chainBuf.String(), leaf, nil
}
