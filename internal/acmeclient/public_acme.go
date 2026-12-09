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

	solver, err := m.solverFor(tenant, dnsProv)
	if err != nil {
		return nil, err
	}

	allDomains := uniqueDomains(commonName, sanDNS)
	subject := commonName
	if subject == "" && len(allDomains) > 0 {
		subject = allDomains[0]
	}

	// 2. ACME Directory laden
	dir, err := m.fetchDirectory(ctx, acmeAcc.DirectoryURL)
	if err != nil {
		return nil, err
	}
	step(ctx, subject, "directory", map[string]string{"url": acmeAcc.DirectoryURL})
	nonce, err := m.fetchNonce(ctx, dir.NewNonce)
	if err != nil {
		return nil, err
	}

	// CAA vorab prüfen: verbietet der DNS die CA, früh mit verständlicher Meldung abbrechen statt mit einem CA-Fehler.
	if srv, sErr := dnscheck.Server(m.repo.GetSystemSettings(store.SystemRuntimeSettings{}).DNSServerFor(subject)); sErr == nil {
		if bad := dnscheck.Forbidden(ctx, srv, dir.caaIssuer(acmeAcc.DirectoryURL), uniqueDomains(commonName, sanDNS)); bad != nil {
			return nil, i18n.New("msg.dns.caa_forbidden", bad.Args["checked"], bad.Args["name"], dir.caaIssuer(acmeAcc.DirectoryURL))
		}
		step(ctx, subject, "caa_ok", map[string]string{"issuer": orDash(dir.caaIssuer(acmeAcc.DirectoryURL))})
	}
	if err := checkAlias(ctx, subject, allDomains, dnsProv.ChallengeAliasDomain); err != nil {
		return nil, err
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
	step(ctx, subject, "account", map[string]string{"email": acmeAcc.Email})

	// 4. Neue Order für FQDN / Wildcard anlegen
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
	step(ctx, subject, "order_created", map[string]string{"names": strings.Join(allDomains, ", ")})

	// 5. Alle DNS-01 Authorizations lösen (inkl. sicherer CNAME-Delegation!)
	type cleanupTask struct{ rec, val string }
	var cleanups []cleanupTask
	defer func() {
		for _, c := range cleanups {
			_ = solver.CleanUpTXT(context.Background(), c.rec, c.val)
		}
		if len(cleanups) > 0 {
			step(ctx, subject, "cleanup", map[string]string{"count": fmt.Sprint(len(cleanups))})
		}
	}()

	// Erst alle TXT setzen, dann gemeinsam auf die Nameserver warten, dann alle Challenges auslösen: So dauert die
	// Propagation einmal statt einmal pro Name.
	type pendingChallenge struct{ name, url, rec, val string }
	var pending []pendingChallenge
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
		step(ctx, subject, "txt_set", map[string]string{"record": effectiveRecord, "name": authz.Identifier.Value})
		pending = append(pending, pendingChallenge{authz.Identifier.Value, challURL, effectiveRecord, txtVal})
	}

	// Erst auslösen, wenn alle autoritativen Nameserver alle Werte liefern – sonst verbrennt die CA die Authorization.
	timeout := propagationTimeout(dnsProv)
	deadline := time.Now().Add(timeout)
	for _, pc := range pending {
		if err := m.waitTXT(ctx, subject, pc.rec, pc.val, deadline, timeout); err != nil {
			return nil, err
		}
	}
	for _, pc := range pending {
		_, _, nNonce, err := m.signedPost(ctx, pc.url, nonce, accPriv, kidURL, map[string]any{})
		if err != nil {
			return nil, err
		}
		nonce = nNonce
		step(ctx, subject, "challenge_triggered", map[string]string{"name": pc.name})
	}

	// RFC 8555 §7.5.1: Die CA prüft asynchron – erst finalisieren, wenn die Order "ready" ist.
	if orderResp.Status != "ready" {
		step(ctx, subject, "validating", nil)
	}
	for i := 0; orderResp.Status != "ready"; i++ {
		if orderResp.Status == "invalid" {
			return nil, m.authzFailure(ctx, orderResp.Authorizations, nonce, accPriv, kidURL)
		}
		if i >= 30 {
			return nil, i18n.New("msg.acme.order_not_ready", 60, orderResp.Status)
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

	step(ctx, subject, "validated", nil)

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
	step(ctx, subject, "finalized", nil)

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
	step(ctx, subject, "issued", map[string]string{"serial": record.SerialNumber, "not_after": record.NotAfter.Format("2006-01-02")})
	return record, nil
}

// solverFor entschlüsselt die Zugangsdaten des DNS-Providers und liefert den passenden DNS-01-Treiber.
func (m *Manager) solverFor(tenant *store.Tenant, dnsProv *store.DNSProvider) (DNSChallengeSolver, error) {
	dnsCreds, err := m.vault.OpenTenantSecret(tenant.ID, tenant.WrappedDEK, "dns_creds", dnsProv.ID, dnsProv.CredentialsSealed)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(dnsCreds)
	return NewSolver(dnsProv.ProviderCode, dnsCreds)
}

func propagationTimeout(dnsProv *store.DNSProvider) time.Duration {
	if dnsProv.PropagationTimeoutSeconds <= 0 {
		return 90 * time.Second
	}
	return time.Duration(dnsProv.PropagationTimeoutSeconds) * time.Second
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// checkAlias prüft bei gesetzter Challenge-Zone, ob _acme-challenge.<name> per CNAME dorthin zeigt – sonst findet
// die CA den TXT nicht, obwohl AutoCert ihn erfolgreich gesetzt hat.
func checkAlias(ctx context.Context, subject string, names []string, alias string) error {
	if alias == "" {
		return nil
	}
	for _, d := range names {
		if diag := CheckCNAMEDelegation(ctx, d, alias, i18n.Default); !diag.DelegationReady {
			return i18n.New("msg.dns.alias_cname_missing", diag.AcmeRecordFQDN, diag.ExpectedTargetFQDN)
		}
	}
	step(ctx, subject, "cname_ok", map[string]string{"alias": alias})
	return nil
}

// waitTXT wartet, bis alle autoritativen Nameserver den TXT-Wert liefern (so prüft auch die CA).
// deadline gilt für alle TXT einer Order gemeinsam; timeout steht nur in den Meldungen.
func (m *Manager) waitTXT(ctx context.Context, subject, record, value string, deadline time.Time, timeout time.Duration) error {
	srv, err := dnscheck.Server(m.repo.GetSystemSettings(store.SystemRuntimeSettings{}).DNSServerFor(record))
	if err != nil {
		return err
	}
	for first := true; ; first = false {
		servers, missing := dnscheck.TXTVisible(ctx, srv, record, value)
		if first {
			step(ctx, subject, "propagation_wait", map[string]string{"record": record, "servers": strings.Join(servers, ", "), "timeout": fmt.Sprint(int(timeout.Seconds()))})
		}
		if len(missing) == 0 {
			step(ctx, subject, "propagation_ok", map[string]string{"record": record})
			return nil
		}
		if time.Now().After(deadline) {
			return i18n.New("msg.dns.txt_not_propagated", record, strings.Join(missing, ", "), int(timeout.Seconds()))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// authzFailure liefert den Grund der CA für eine gescheiterte Challenge (RFC 8555 §7.1.4: challenges[].error).
func (m *Manager) authzFailure(ctx context.Context, authzURLs []string, nonce string, priv *ecdsa.PrivateKey, kid string) error {
	for _, u := range authzURLs {
		raw, _, next, err := m.signedPost(ctx, u, nonce, priv, kid, nil)
		if err != nil {
			break
		}
		nonce = next
		var az struct {
			Status     string `json:"status"`
			Identifier struct {
				Value string `json:"value"`
			} `json:"identifier"`
			Challenges []struct {
				Error *struct {
					Detail string `json:"detail"`
				} `json:"error"`
			} `json:"challenges"`
		}
		if json.Unmarshal(raw, &az) != nil || az.Status != "invalid" {
			continue
		}
		for _, c := range az.Challenges {
			if c.Error != nil && c.Error.Detail != "" {
				return i18n.New("msg.acme.challenge_invalid", az.Identifier.Value, c.Error.Detail)
			}
		}
		return i18n.New("msg.acme.challenge_invalid", az.Identifier.Value, "-")
	}
	return i18n.New("msg.acme.order_invalid")
}

// TestDNS01 prüft einen DNS-Provider ohne CA: CNAME-Delegation, Test-TXT setzen, Sichtbarkeit auf allen autoritativen
// Nameservern abwarten, TXT wieder löschen. So fallen API-, Zonen- und Alias-Fehler vor einer Bestellung auf.
func (m *Manager) TestDNS01(ctx context.Context, scope store.AccessScope, tenantID, domain string, dnsProv *store.DNSProvider) error {
	tenant, err := m.repo.GetTenant(scope, tenantID)
	if err != nil {
		return err
	}
	solver, err := m.solverFor(tenant, dnsProv)
	if err != nil {
		return err
	}
	if err := checkAlias(ctx, domain, []string{domain}, dnsProv.ChallengeAliasDomain); err != nil {
		return err
	}
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	val := base64.RawURLEncoding.EncodeToString(raw)
	rec := ResolveChallengeRecordName(domain, dnsProv.ChallengeAliasDomain)
	if err := solver.PresentTXT(ctx, rec, val); err != nil {
		return fmt.Errorf("DNS-01 TXT setzen fehlgeschlagen (%s): %w", rec, err)
	}
	step(ctx, domain, "txt_set", map[string]string{"record": rec, "name": domain})
	defer func() {
		_ = solver.CleanUpTXT(context.Background(), rec, val)
		step(ctx, domain, "cleanup", map[string]string{"count": "1"})
	}()
	timeout := propagationTimeout(dnsProv)
	return m.waitTXT(ctx, domain, rec, val, time.Now().Add(timeout), timeout)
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
