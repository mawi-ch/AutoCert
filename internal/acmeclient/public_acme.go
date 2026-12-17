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
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/dnscheck"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/version"
)

const (
	LetsEncryptProductionURL = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ZeroSSLProductionURL     = "https://acme.zerossl.com/v2/DV90"
	GoogleTrustProductionURL = "https://dv.acme-v02.api.pki.goog/directory"
)

// Manager runs outbound RFC 8555 ACME orders and automatic renewals via DNS-01.
type Manager struct {
	repo       *store.Repository
	vault      *acrypto.EnvelopeVault
	httpClient *http.Client
}

func NewManager(repo *store.Repository, vault *acrypto.EnvelopeVault) *Manager {
	return &Manager{
		repo:  repo,
		vault: vault,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DialContext: netguard.DialContext(15*time.Second, netguard.Options{BlockLoopback: true}),
			},
			CheckRedirect: netguard.NoRedirects,
		},
	}
}

// ComputeDNS01KeyAuthDigest computes the RFC 8555 TXT value from the challenge token and JWK thumbprint:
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

// ComputeECDSAJWKThumbprint computes the canonical RFC 7638 JWK thumbprint of a P-256 account key.
func ComputeECDSAJWKThumbprint(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return "", errors.New("ACME account key requires P-256")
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

// BuildEABJWS builds the RFC 8555 external account binding (HS256) object for ZeroSSL, GTS, Sectigo, DigiCert & SwissSign.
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

// RateLimitError is returned when the ACME CA responds with HTTP 429 or urn:ietf:params:acme:error:rateLimited.
type RateLimitError struct {
	StatusCode int
	RetryAfter time.Duration
	Body       string
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("ACME rate limited HTTP %d: %s", e.StatusCode, e.Body)
}

// OrderOptions carries optional RFC 8555 / draft-ietf-acme-profiles / RFC 9773 order parameters.
type OrderOptions struct {
	Profile        string
	ReplacesCertID string
}

// ARIInfo holds an ACME Renewal Information (RFC 9773) suggested renewal window.
type ARIInfo struct {
	WindowStart    time.Time
	WindowEnd      time.Time
	ExplanationURL string
	RetryAfter     time.Duration
}

// RequestOrRenewPublicCertWithOptions runs outbound ACME DNS-01 with optional ACME profile and ARI replaces CertID.
func (m *Manager) RequestOrRenewPublicCertWithOptions(ctx context.Context, scope store.AccessScope, tenantID, name, commonName string, sanDNS []string, keyAlg string, acmeAcc *store.ACMEAccount, dnsProv *store.DNSProvider, opts OrderOptions) (*store.Certificate, error) {
	return m.order(ctx, scope, tenantID, name, commonName, sanDNS, keyAlg, acmeAcc, dnsProv, nil, opts)
}

// RequestPublicCertForCSR orders for a client's CSR (public ACME proxy): the key stays with the client,
// AutoCert only stores the certificate and does not renew it itself.
func (m *Manager) RequestPublicCertForCSR(ctx context.Context, scope store.AccessScope, tenantID, name string, csr *x509.CertificateRequest, acmeAcc *store.ACMEAccount, dnsProv *store.DNSProvider) (*store.Certificate, error) {
	cn := csr.Subject.CommonName
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0]
	}
	return m.order(ctx, scope, tenantID, name, cn, csr.DNSNames, "", acmeAcc, dnsProv, csr, OrderOptions{})
}

func (m *Manager) order(ctx context.Context, scope store.AccessScope, tenantID, name, commonName string, sanDNS []string, keyAlg string, acmeAcc *store.ACMEAccount, dnsProv *store.DNSProvider, clientCSR *x509.CertificateRequest, opts OrderOptions) (*store.Certificate, error) {
	tenant, err := m.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, err
	}

	// 1. Decrypt the account key & DNS credentials in RAM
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
		return nil, errors.New("ACME account key must be ECDSA P-256")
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

	// 2. Fetch ACME directory
	dir, err := m.fetchDirectory(ctx, acmeAcc.DirectoryURL)
	if err != nil {
		return nil, err
	}
	step(ctx, subject, "directory", map[string]string{"url": acmeAcc.DirectoryURL})
	nonce, err := m.fetchNonce(ctx, dir.NewNonce)
	if err != nil {
		return nil, err
	}

	// Check CAA per SAN (respecting split-horizon DNS overrides and RFC 8657 accounturi) before spending rate limits at the CA.
	sysSettings := m.repo.GetSystemSettings(store.SystemRuntimeSettings{})
	caaIssuers := dir.caaIssuers(acmeAcc.DirectoryURL)
	if len(caaIssuers) > 0 {
		for _, dom := range allDomains {
			if srv, sErr := dnscheck.Server(sysSettings.DNSServerFor(dom)); sErr == nil {
				if bad := dnscheck.ForbiddenAnyWithAccount(ctx, srv, caaIssuers, []string{dom}, acmeAcc.AccountURL); bad != nil {
					return nil, i18n.New("msg.dns.caa_forbidden", bad.Args["checked"], bad.Args["name"], strings.Join(caaIssuers, ", "))
				}
			}
		}
		step(ctx, subject, "caa_ok", map[string]string{"issuer": orDash(dir.caaIssuer(acmeAcc.DirectoryURL))})
	}
	if err := checkAlias(ctx, sysSettings, subject, allDomains, dnsProv.ChallengeAliasDomain); err != nil {
		return nil, err
	}

	// 3. Register/fetch ACME account (incl. EAB if configured) and persist AccountURL for single-use EAB CAs.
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
		if kidURL != "" {
			acmeAcc.AccountURL = kidURL
			// EAB credentials are single-use for account registration; scrub the HMAC secret once registered.
			acmeAcc.EABHMACSealed = nil
			_ = m.repo.SaveACMEAccount(scope, acmeAcc)
		}
	}
	step(ctx, subject, "account", map[string]string{"email": acmeAcc.Email})

	// 4. Create a new order for the FQDN / wildcard
	identifiers := make([]map[string]string, 0, len(allDomains))
	for _, d := range allDomains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": d})
	}
	orderPayload := map[string]any{
		"identifiers": identifiers,
	}
	if strings.TrimSpace(opts.Profile) != "" {
		orderPayload["profile"] = strings.TrimSpace(opts.Profile)
	}
	if strings.TrimSpace(opts.ReplacesCertID) != "" {
		orderPayload["replaces"] = strings.TrimSpace(opts.ReplacesCertID)
	}
	orderBody, orderURL, nextNonce, err := m.signedPost(ctx, dir.NewOrder, nonce, accPriv, kidURL, orderPayload)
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

	// 5. Solve all DNS-01 authorizations (including secure CNAME delegation)
	type cleanupTask struct{ rec, val string }
	var cleanups []cleanupTask
	defer func() {
		if len(cleanups) == 0 {
			return
		}
		cleanupTimeout := time.Duration(len(cleanups)) * 30 * time.Second
		if cleanupTimeout < 60*time.Second {
			cleanupTimeout = 60 * time.Second
		}
		// Keep context values (progress callback) while decoupling cancellation so TXT cleanup still runs.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cleanupCancel()
		for _, c := range cleanups {
			_ = solver.CleanUpTXT(cleanupCtx, c.rec, c.val)
		}
		step(cleanupCtx, subject, "cleanup", map[string]string{"count": fmt.Sprint(len(cleanups))})
	}()

	// Set all TXT records first, then wait for the name servers together, then trigger all challenges: this way
	// propagation takes once instead of once per name.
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
			Wildcard   bool            `json:"wildcard"`
			Challenges []acmeChallenge `json:"challenges"`
		}
		if err := json.Unmarshal(authzRaw, &authz); err != nil {
			return nil, err
		}
		if authz.Status == "valid" {
			continue
		}
		if used, pErr := m.tryDNSPersist(ctx, subject, dir, authz.Identifier.Value, authz.Wildcard, authz.Challenges, &accPriv.PublicKey, kidURL); pErr != nil {
			return nil, pErr
		} else if used != "" {
			pending = append(pending, pendingChallenge{name: authz.Identifier.Value, url: used})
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
			return nil, fmt.Errorf("CA offers no dns-01 challenge for %s", authz.Identifier.Value)
		}

		txtVal, _, err := ComputeDNS01KeyAuthDigest(challToken, &accPriv.PublicKey)
		if err != nil {
			return nil, err
		}
		effectiveRecord := ResolveChallengeRecordName(authz.Identifier.Value, dnsProv.ChallengeAliasDomain)
		if err := solver.PresentTXT(ctx, effectiveRecord, txtVal); err != nil {
			return nil, fmt.Errorf("setting the DNS-01 TXT failed (%s): %w", effectiveRecord, err)
		}
		cleanups = append(cleanups, cleanupTask{rec: effectiveRecord, val: txtVal})
		step(ctx, subject, "txt_set", map[string]string{"record": effectiveRecord, "name": authz.Identifier.Value})
		pending = append(pending, pendingChallenge{authz.Identifier.Value, challURL, effectiveRecord, txtVal})
	}

	// Only trigger once all authoritative name servers return all values – otherwise the CA burns the authorization.
	timeout := propagationTimeout(dnsProv)
	deadline := time.Now().Add(timeout)
	for _, pc := range pending {
		if pc.rec == "" { // dns-persist-01: the record is already in place
			continue
		}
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

	// RFC 8555 §7.5.1: the CA validates asynchronously – only finalize once the order is "ready" or already "valid".
	if orderResp.Status != "ready" && orderResp.Status != "valid" {
		step(ctx, subject, "validating", nil)
	}
	var pollRetryAfter time.Duration
	for i := 0; orderResp.Status != "ready" && orderResp.Status != "valid"; i++ {
		if orderResp.Status == "invalid" {
			return nil, m.authzFailure(ctx, orderResp.Authorizations, nonce, accPriv, kidURL)
		}
		if i >= 30 {
			return nil, i18n.New("msg.acme.order_not_ready", 60, orderResp.Status)
		}
		wait := pollRetryAfter
		if wait <= 0 {
			wait = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		pollRaw, _, nNonce, ra, pErr := m.signedPostWithRetryAfter(ctx, orderURL, nonce, accPriv, kidURL, nil)
		if pErr != nil {
			return nil, pErr
		}
		nonce = nNonce
		pollRetryAfter = ra
		if err := json.Unmarshal(pollRaw, &orderResp); err != nil {
			return nil, err
		}
	}

	step(ctx, subject, "validated", nil)

	// 6. Take over the client's CSR or create a key pair & CSR, then finalize the order
	var certKeyPEM, csrDER []byte
	if clientCSR != nil {
		csrDER = clientCSR.Raw
	} else if orderResp.Status != "valid" || orderResp.Certificate == "" {
		certPriv, keyPEM, kErr := pki.GenerateKeyPair(keyAlg)
		if kErr != nil {
			return nil, kErr
		}
		certKeyPEM = keyPEM
		defer acrypto.ZeroBytes(certKeyPEM)
		var csrSubj pkix.Name
		if len(commonName) <= 64 {
			csrSubj.CommonName = commonName
		}
		if csrDER, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  csrSubj,
			DNSNames: allDomains,
		}, certPriv); err != nil {
			return nil, err
		}
	}

	if orderResp.Status != "valid" || orderResp.Certificate == "" {
		finRaw, _, nextNonce, ra, fErr := m.signedPostWithRetryAfter(ctx, orderResp.Finalize, nonce, accPriv, kidURL, map[string]string{
			"csr": base64.RawURLEncoding.EncodeToString(csrDER),
		})
		if fErr != nil {
			return nil, fErr
		}
		nonce = nextNonce
		pollRetryAfter = ra
		_ = json.Unmarshal(finRaw, &orderResp)
		step(ctx, subject, "finalized", nil)

		// Wait for issuance if the status is still processing
		for i := 0; i < 30 && orderResp.Certificate == ""; i++ {
			if orderResp.Status == "invalid" {
				return nil, m.authzFailure(ctx, orderResp.Authorizations, nonce, accPriv, kidURL)
			}
			wait := pollRetryAfter
			if wait <= 0 {
				wait = 2 * time.Second
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			pollRaw, _, nNonce, raNext, pErr := m.signedPostWithRetryAfter(ctx, orderURL, nonce, accPriv, kidURL, nil)
			if pErr != nil {
				return nil, pErr
			}
			nonce = nNonce
			pollRetryAfter = raNext
			_ = json.Unmarshal(pollRaw, &orderResp)
		}
	}
	if orderResp.Certificate == "" {
		return nil, errors.New("ACME order returned no certificate URL")
	}

	fullPEMBytes, certHdr, _, err := m.signedPostHeaders(ctx, orderResp.Certificate, nonce, accPriv, kidURL, nil)
	if err != nil {
		return nil, err
	}

	leafPEM, chainPEM, leafX509, err := splitPEMBundle(fullPEMBytes)
	if err != nil {
		return nil, err
	}
	if acmeAcc.PreferredChain != "" && !chainMatches(chainPEM, acmeAcc.PreferredChain) {
		chainPEM = m.preferredChain(ctx, orderResp.Certificate, certHdr, accPriv, kidURL, leafX509, chainPEM, acmeAcc.PreferredChain)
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
		ACMEProfile:      strings.TrimSpace(opts.Profile),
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

// solverFor decrypts the DNS provider credentials and returns the matching DNS-01 driver.
func (m *Manager) solverFor(tenant *store.Tenant, dnsProv *store.DNSProvider) (DNSChallengeSolver, error) {
	dnsCreds, err := m.vault.OpenTenantSecret(tenant.ID, tenant.WrappedDEK, "dns_creds", dnsProv.ID, dnsProv.CredentialsSealed)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(dnsCreds)
	s, err := NewSolver(dnsProv.ProviderCode, dnsCreds)
	if a, ok := s.(*agentDNSSolver); ok {
		a.repo, a.tenantID = m.repo, tenant.ID
	}
	return s, err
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

// checkAlias checks, when a challenge zone is set, whether _acme-challenge.<name> points there via CNAME using configured split-horizon DNS servers.
func checkAlias(ctx context.Context, sys store.SystemRuntimeSettings, subject string, names []string, alias string) error {
	if alias == "" {
		return nil
	}
	for _, d := range names {
		srv := ""
		if resolved, err := dnscheck.Server(sys.DNSServerFor(d)); err == nil {
			srv = resolved
		}
		if diag := CheckCNAMEDelegationVia(ctx, srv, d, alias, i18n.Default); !diag.DelegationReady {
			return i18n.New("msg.dns.alias_cname_missing", diag.AcmeRecordFQDN, diag.ExpectedTargetFQDN)
		}
	}
	step(ctx, subject, "cname_ok", map[string]string{"alias": alias})
	return nil
}

// waitTXT waits until all authoritative name servers return the TXT value (the CA checks the same way).
// deadline applies to all TXT records of an order together; timeout is only used in messages.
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

// authzFailure returns the CA's reason for a failed challenge (RFC 8555 §7.1.4: challenges[].error).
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

// TestDNS01 checks a DNS provider without a CA: CNAME delegation, set a test TXT, wait for visibility on all
// authoritative name servers, delete the TXT again. This surfaces API, zone and alias errors before an order.
func (m *Manager) TestDNS01(ctx context.Context, scope store.AccessScope, tenantID, domain string, dnsProv *store.DNSProvider) error {
	tenant, err := m.repo.GetTenant(scope, tenantID)
	if err != nil {
		return err
	}
	solver, err := m.solverFor(tenant, dnsProv)
	if err != nil {
		return err
	}
	sysSettings := m.repo.GetSystemSettings(store.SystemRuntimeSettings{})
	if err := checkAlias(ctx, sysSettings, domain, []string{domain}, dnsProv.ChallengeAliasDomain); err != nil {
		return err
	}
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	val := base64.RawURLEncoding.EncodeToString(raw)
	rec := ResolveChallengeRecordName(domain, dnsProv.ChallengeAliasDomain)
	if err := solver.PresentTXT(ctx, rec, val); err != nil {
		return fmt.Errorf("setting the DNS-01 TXT failed (%s): %w", rec, err)
	}
	step(ctx, domain, "txt_set", map[string]string{"record": rec, "name": domain})
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = solver.CleanUpTXT(cleanupCtx, rec, val)
		step(cleanupCtx, domain, "cleanup", map[string]string{"count": "1"})
	}()
	timeout := propagationTimeout(dnsProv)
	return m.waitTXT(ctx, domain, rec, val, time.Now().Add(timeout), timeout)
}

type acmeDirectory struct {
	NewNonce    string `json:"newNonce"`
	NewAccount  string `json:"newAccount"`
	NewOrder    string `json:"newOrder"`
	RevokeCert  string `json:"revokeCert"`
	RenewalInfo string `json:"renewalInfo"`
	Meta        struct {
		CAAIdentities     []string          `json:"caaIdentities"`
		Profiles          map[string]string `json:"profiles"`
		IssuerDomainNames []string          `json:"issuerDomainNames"` // draft-ietf-acme-dns-persist-03 §3.2
		AccountHashPrefix string            `json:"accountHashPrefix"`
	} `json:"meta"`
}

// ComputeARICertID computes the RFC 9773 §4.1 ACME Renewal Information certificate identifier:
// base64url(AKI) + "." + base64url(DER Integer value bytes of SerialNumber).
func ComputeARICertID(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.AuthorityKeyId) == 0 || cert.SerialNumber == nil {
		return "", errors.New("certificate missing AuthorityKeyId or SerialNumber for ARI")
	}
	derSerial, err := asn1.Marshal(cert.SerialNumber)
	if err != nil || len(derSerial) < 3 || derSerial[0] != 0x02 {
		return "", errors.New("failed to ASN.1 encode certificate serial number")
	}
	off := 2
	if derSerial[1]&0x80 != 0 {
		nb := int(derSerial[1] & 0x7f)
		if nb == 0 || 2+nb >= len(derSerial) {
			return "", errors.New("malformed DER serial length")
		}
		off += nb
	}
	serialVal := derSerial[off:]
	return base64.RawURLEncoding.EncodeToString(cert.AuthorityKeyId) + "." + base64.RawURLEncoding.EncodeToString(serialVal), nil
}

// FetchRenewalInfo queries the CA's RFC 9773 renewalInfo endpoint for the suggested replacement window.
// Returns nil, nil when the ACME directory does not advertise a renewalInfo endpoint.
func (m *Manager) FetchRenewalInfo(ctx context.Context, dirURL string, cert *x509.Certificate) (*ARIInfo, error) {
	dir, err := m.fetchDirectory(ctx, dirURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(dir.RenewalInfo) == "" {
		return nil, nil
	}
	certID, err := ComputeARICertID(cert)
	if err != nil {
		return nil, err
	}
	ariURL := strings.TrimRight(strings.TrimSpace(dir.RenewalInfo), "/") + "/" + certID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ariURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", acmeUserAgent())
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("ACME ARI HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var payload struct {
		SuggestedWindow struct {
			Start string `json:"start"`
			End   string `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return nil, err
	}
	start, err := time.Parse(time.RFC3339, payload.SuggestedWindow.Start)
	if err != nil {
		return nil, fmt.Errorf("invalid ARI window start: %w", err)
	}
	end, err := time.Parse(time.RFC3339, payload.SuggestedWindow.End)
	if err != nil {
		return nil, fmt.Errorf("invalid ARI window end: %w", err)
	}
	retry := parseRetryAfterUncapped(resp.Header.Get("Retry-After"), 24*time.Hour)
	if retry == 0 {
		retry = 6 * time.Hour
	} else if retry < 5*time.Minute {
		retry = 5 * time.Minute
	}
	return &ARIInfo{
		WindowStart:    start.UTC(),
		WindowEnd:      end.UTC(),
		ExplanationURL: safeExplanationURL(payload.ExplanationURL),
		RetryAfter:     retry,
	}, nil
}

// FetchDirectoryProfiles returns available ACME profiles advertised in meta.profiles (draft-ietf-acme-profiles).
func (m *Manager) FetchDirectoryProfiles(ctx context.Context, dirURL string) (map[string]string, error) {
	dir, err := m.fetchDirectory(ctx, dirURL)
	if err != nil {
		return nil, err
	}
	if dir.Meta.Profiles == nil {
		return map[string]string{}, nil
	}
	return dir.Meta.Profiles, nil
}

// RevokePublicCert sends an RFC 8555 §7.6 revokeCert request signed by the tenant's ACME account key.
func (m *Manager) RevokePublicCert(ctx context.Context, scope store.AccessScope, cert *store.Certificate, acmeAcc *store.ACMEAccount, reason int) error {
	if cert == nil || strings.TrimSpace(cert.CertPEM) == "" {
		return errors.New("certificate PEM missing for public ACME revocation")
	}
	if acmeAcc == nil {
		return errors.New("ACME account missing for public ACME revocation")
	}
	leaf, err := pki.ParseCertPEM(cert.CertPEM)
	if err != nil {
		return fmt.Errorf("invalid certificate PEM: %w", err)
	}
	accPriv, dir, nonce, kidURL, err := m.accountSession(ctx, scope, acmeAcc)
	if err != nil {
		return err
	}
	if strings.TrimSpace(dir.RevokeCert) == "" {
		return errors.New("ACME directory does not expose a revokeCert endpoint")
	}

	payload := map[string]any{
		"certificate": base64.RawURLEncoding.EncodeToString(leaf.Raw),
	}
	if reason > 0 {
		payload["reason"] = reason
	}
	_, _, _, rErr := m.signedPost(ctx, dir.RevokeCert, nonce, accPriv, kidURL, payload)
	if rErr != nil {
		if strings.Contains(rErr.Error(), "urn:ietf:params:acme:error:alreadyRevoked") {
			return nil
		}
		return rErr
	}
	return nil
}

// DeactivateAccount deactivates the account at the CA (RFC 8555 §7.3.6), so a deleted account is not left active
// with its contact address. An account the CA already reports as deactivated counts as success.
func (m *Manager) DeactivateAccount(ctx context.Context, scope store.AccessScope, acmeAcc *store.ACMEAccount) error {
	accPriv, _, nonce, kidURL, err := m.accountSession(ctx, scope, acmeAcc)
	if err != nil {
		// The CA never knew this key (RFC 8555 §7.3.1): nothing is active there.
		if strings.Contains(err.Error(), "urn:ietf:params:acme:error:accountDoesNotExist") {
			return nil
		}
		return err
	}
	_, _, _, err = m.signedPost(ctx, kidURL, nonce, accPriv, kidURL, map[string]any{"status": "deactivated"})
	if err != nil && strings.Contains(err.Error(), "urn:ietf:params:acme:error:unauthorized") && strings.Contains(err.Error(), "deactivated") {
		return nil
	}
	return err
}

// accountSession opens the account key and returns it with the directory, a fresh nonce and the account URL (kid).
// Without a stored account URL it looks the account up (RFC 8555 §7.3.1, onlyReturnExisting).
func (m *Manager) accountSession(ctx context.Context, scope store.AccessScope, acmeAcc *store.ACMEAccount) (*ecdsa.PrivateKey, *acmeDirectory, string, string, error) {
	tenant, err := m.repo.GetTenant(scope, acmeAcc.TenantID)
	if err != nil {
		return nil, nil, "", "", err
	}
	accKeyPEM, err := m.vault.OpenTenantSecret(acmeAcc.TenantID, tenant.WrappedDEK, "acme_acc_key", acmeAcc.ID, acmeAcc.AccountKeySealed)
	if err != nil {
		return nil, nil, "", "", err
	}
	defer acrypto.ZeroBytes(accKeyPEM)
	signerAny, err := pki.ParsePrivateKeyPEM(accKeyPEM)
	if err != nil {
		return nil, nil, "", "", err
	}
	accPriv, ok := signerAny.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, "", "", errors.New("ACME account key must be ECDSA P-256")
	}
	dir, err := m.fetchDirectory(ctx, acmeAcc.DirectoryURL)
	if err != nil {
		return nil, nil, "", "", err
	}
	nonce, err := m.fetchNonce(ctx, dir.NewNonce)
	if err != nil {
		return nil, nil, "", "", err
	}
	kidURL := acmeAcc.AccountURL
	if kidURL == "" {
		_, loc, nextNonce, aErr := m.signedPost(ctx, dir.NewAccount, nonce, accPriv, "", map[string]any{"onlyReturnExisting": true})
		if aErr != nil {
			return nil, nil, "", "", fmt.Errorf("ACME account lookup failed: %w", aErr)
		}
		if nextNonce != "" {
			nonce = nextNonce
		}
		kidURL = loc
	}
	return accPriv, dir, nonce, kidURL, nil
}

// caaIssuers returns all CAA identities from the directory (RFC 8555 §7.1.1), or falls back to the known list.
func (d *acmeDirectory) caaIssuers(dirURL string) []string {
	if len(d.Meta.CAAIdentities) > 0 {
		out := make([]string, 0, len(d.Meta.CAAIdentities))
		for _, id := range d.Meta.CAAIdentities {
			if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
				out = append(out, id)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if known := dnscheck.IssuerForDirectory(dirURL); known != "" {
		return []string{known}
	}
	return nil
}

// caaIssuer returns the primary CAA identifier from the directory (RFC 8555 §7.1.1) or from the known list.
func (d *acmeDirectory) caaIssuer(dirURL string) string {
	if list := d.caaIssuers(dirURL); len(list) > 0 {
		return list[0]
	}
	return ""
}

// CAAIssuer loads the directory and returns the CA's CAA identifier ("" = unknown).
func (m *Manager) CAAIssuer(ctx context.Context, dirURL string) string {
	dir, err := m.fetchDirectory(ctx, dirURL)
	if err != nil {
		return dnscheck.IssuerForDirectory(dirURL)
	}
	return dir.caaIssuer(dirURL)
}

// CAAIssuers loads the directory and returns all CAA identifiers for the CA.
func (m *Manager) CAAIssuers(ctx context.Context, dirURL string) []string {
	dir, err := m.fetchDirectory(ctx, dirURL)
	if err != nil {
		if known := dnscheck.IssuerForDirectory(dirURL); known != "" {
			return []string{known}
		}
		return nil
	}
	return dir.caaIssuers(dirURL)
}

func acmeUserAgent() string {
	return "AutoCert/" + version.Version
}

func (m *Manager) fetchDirectory(ctx context.Context, dirURL string) (*acmeDirectory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", acmeUserAgent())
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("ACME directory HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var d acmeDirectory
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	if d.NewNonce == "" || d.NewAccount == "" || d.NewOrder == "" {
		return nil, errors.New("ACME directory missing required endpoints (newNonce/newAccount/newOrder)")
	}
	return &d, nil
}

func (m *Manager) fetchNonce(ctx context.Context, nonceURL string) (string, error) {
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, err := http.NewRequestWithContext(ctx, method, nonceURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", acmeUserAgent())
		resp, err := m.httpClient.Do(req)
		if err != nil {
			if method == http.MethodHead {
				continue
			}
			return "", err
		}
		resp.Body.Close()
		if n := resp.Header.Get("Replay-Nonce"); resp.StatusCode >= 200 && resp.StatusCode < 300 && n != "" {
			return n, nil
		}
	}
	return "", errors.New("ACME server returned no Replay-Nonce")
}

func (m *Manager) signedPost(ctx context.Context, targetURL, nonce string, priv *ecdsa.PrivateKey, kid string, payload any) ([]byte, string, string, error) {
	body, loc, nextNonce, _, err := m.signedPostWithRetryAfter(ctx, targetURL, nonce, priv, kid, payload)
	return body, loc, nextNonce, err
}

// signedPostWithRetryAfter posts an RFC 8555 JWS and automatically retries up to 3 times on badNonce (§6.5).
func (m *Manager) signedPostWithRetryAfter(ctx context.Context, targetURL, nonce string, priv *ecdsa.PrivateKey, kid string, payload any) ([]byte, string, string, time.Duration, error) {
	body, hdr, retryAfter, err := m.signedPostHeaders(ctx, targetURL, nonce, priv, kid, payload)
	if err != nil {
		return nil, "", hdr.Get("Replay-Nonce"), retryAfter, err
	}
	return body, hdr.Get("Location"), hdr.Get("Replay-Nonce"), retryAfter, nil
}

// signedPostHeaders is signedPostWithRetryAfter returning all response headers (nil without a response).
func (m *Manager) signedPostHeaders(ctx context.Context, targetURL, nonce string, priv *ecdsa.PrivateKey, kid string, payload any) ([]byte, http.Header, time.Duration, error) {
	const maxBadNonceRetries = 3
	curNonce := nonce
	for attempt := 0; attempt <= maxBadNonceRetries; attempt++ {
		hdr := map[string]any{
			"alg":   "ES256",
			"nonce": curNonce,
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
				return nil, nil, 0, err
			}
			payB64 = base64.RawURLEncoding.EncodeToString(payBytes)
		}

		digest := sha256.Sum256([]byte(protB64 + "." + payB64))
		rInt, sInt, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			return nil, nil, 0, err
		}
		rawSig := append(pad32(rInt.Bytes()), pad32(sInt.Bytes())...)
		jwsBody, _ := json.Marshal(map[string]string{
			"protected": protB64,
			"payload":   payB64,
			"signature": base64.RawURLEncoding.EncodeToString(rawSig),
		})

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(jwsBody))
		if err != nil {
			return nil, nil, 0, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("User-Agent", acmeUserAgent())
		resp, err := m.httpClient.Do(req)
		if err != nil {
			return nil, nil, 0, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		resp.Body.Close()

		nextNonce := resp.Header.Get("Replay-Nonce")
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		if resp.StatusCode < 400 {
			return body, resp.Header, retryAfter, nil
		}

		var prob struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(body, &prob)
		if prob.Type == "urn:ietf:params:acme:error:badNonce" && attempt < maxBadNonceRetries {
			curNonce = nextNonce
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || prob.Type == "urn:ietf:params:acme:error:rateLimited" {
			raUncapped := parseRetryAfterUncapped(resp.Header.Get("Retry-After"), 24*time.Hour)
			return nil, resp.Header, raUncapped, &RateLimitError{
				StatusCode: resp.StatusCode,
				RetryAfter: raUncapped,
				Body:       string(body),
			}
		}
		return nil, resp.Header, retryAfter, fmt.Errorf("ACME error HTTP %d: %s", resp.StatusCode, string(body))
	}
	return nil, http.Header{"Replay-Nonce": {curNonce}}, 0, errors.New("ACME badNonce retries exhausted")
}

func parseRetryAfterUncapped(raw string, maxDur time.Duration) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(raw); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(raw); err == nil {
		d = time.Until(t)
	} else {
		return 0
	}
	if d < 0 {
		return 0
	}
	if maxDur > 0 && d > maxDur {
		return maxDur
	}
	return d
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(raw); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(raw); err == nil {
		d = time.Until(t)
	} else {
		return 0
	}
	if d < 2*time.Second {
		return 2 * time.Second
	}
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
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
		return "", "", nil, errors.New("no certificate in the ACME bundle")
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

// maxAlternateChains bounds how many alternate chains are fetched per order.
const maxAlternateChains = 5

// preferredChain returns the first alternate chain (RFC 8555 §7.4.2, Link rel="alternate") whose topmost issuer is
// named preferred, or defaultChain when none matches. Alternates must come from the CA's host and carry the same leaf.
func (m *Manager) preferredChain(ctx context.Context, certURL string, hdr http.Header, priv *ecdsa.PrivateKey, kid string, leaf *x509.Certificate, defaultChain, preferred string) string {
	base, err := url.Parse(certURL)
	if err != nil {
		return defaultChain
	}
	nonce := hdr.Get("Replay-Nonce")
	for i, link := range alternateLinks(hdr) {
		if i == maxAlternateChains {
			break
		}
		u, err := base.Parse(link)
		if err != nil || u.Scheme != base.Scheme || u.Host != base.Host {
			continue
		}
		body, altHdr, _, err := m.signedPostHeaders(ctx, u.String(), nonce, priv, kid, nil)
		if altHdr != nil {
			nonce = altHdr.Get("Replay-Nonce")
		}
		if err != nil {
			continue
		}
		_, chain, altLeaf, err := splitPEMBundle(body)
		if err == nil && bytes.Equal(altLeaf.Raw, leaf.Raw) && chainMatches(chain, preferred) {
			return chain
		}
	}
	return defaultChain
}

// alternateLinks extracts the targets of Link headers with rel="alternate" (RFC 8288).
func alternateLinks(hdr http.Header) []string {
	var out []string
	for _, v := range hdr.Values("Link") {
		for _, part := range strings.Split(v, ",") {
			target, params, ok := strings.Cut(strings.TrimSpace(part), ">")
			if !ok || !strings.HasPrefix(target, "<") {
				continue
			}
			for _, p := range strings.Split(params, ";") {
				if k, val, _ := strings.Cut(strings.TrimSpace(p), "="); strings.EqualFold(k, "rel") && strings.Trim(val, `"`) == "alternate" {
					out = append(out, target[1:])
				}
			}
		}
	}
	return out
}

// chainMatches reports whether the issuer of the chain's topmost certificate has the common name preferred
// (the same rule as certbot's --preferred-chain).
func chainMatches(chainPEM, preferred string) bool {
	var top *x509.Certificate
	rest := []byte(chainPEM)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			top = c
		}
	}
	return top != nil && strings.EqualFold(top.Issuer.CommonName, preferred)
}

// safeExplanationURL keeps the CA-supplied explanationURL (RFC 9773 §4.2) only as an absolute http(s) URL with a host:
// the UI renders it as a link, and a CA must not be able to place javascript: or data: URLs there.
func safeExplanationURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(raw) > 2048 {
		return ""
	}
	return u.String()
}
