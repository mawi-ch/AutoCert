package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func testCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, eku x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "agent01"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestVerifyAgentChain(t *testing.T) {
	root, rootKey, rootPEM := testCA(t, "Root", nil, nil)
	sub, subKey, subPEM := testCA(t, "Sub", root, rootKey)
	cas := []*store.CertificateAuthority{{CertPEM: subPEM, ChainPEM: subPEM + rootPEM}}

	good := testLeaf(t, sub, subKey, x509.ExtKeyUsageClientAuth)
	if err := verifyAgentChain(good, nil, cas, time.Now()); err != nil {
		t.Fatalf("valid agent certificate rejected: %v", err)
	}

	serverOnly := testLeaf(t, sub, subKey, x509.ExtKeyUsageServerAuth)
	if err := verifyAgentChain(serverOnly, nil, cas, time.Now()); err == nil {
		t.Fatal("certificate without clientAuth EKU must be rejected")
	}

	// A foreign CA (not in the tenant) must not be trusted – not even if the client sends it along.
	otherRoot, otherKey, _ := testCA(t, "Evil Root", nil, nil)
	evil := testLeaf(t, otherRoot, otherKey, x509.ExtKeyUsageClientAuth)
	if err := verifyAgentChain(evil, []*x509.Certificate{otherRoot}, cas, time.Now()); err == nil {
		t.Fatal("certificate of a foreign CA must be rejected")
	}

	if err := verifyAgentChain(good, nil, nil, time.Now()); err == nil {
		t.Fatal("without a tenant CA no agent may be accepted")
	}

	if err := verifyAgentChain(good, nil, cas, time.Now().Add(48*time.Hour)); err == nil {
		t.Fatal("expired certificate must be rejected")
	}
}

func TestAgentLifecycleRenewalDecommissionAndCRLRelay(t *testing.T) {
	e := newRBACEnv(t)
	hAgent := e.plat.BuildAgentHandler()

	// 1. Create a site-relay agent
	code, body := e.do("tadmin", "POST", "/api/v1/agents", map[string]any{
		"name":          "relay-branch-01",
		"hostname":      "relay01.kunde.intern",
		"os_arch":       "linux/arm64",
		"is_site_relay": true,
		"issuing_ca_id": e.subID,
	})
	if code != 201 {
		t.Fatalf("create agent failed: %d %s", code, body)
	}
	var created struct {
		Agent struct {
			ID                 string `json:"id"`
			IssuingCAID        string `json:"issuing_ca_id"`
			MTLSCertThumbprint string `json:"mtls_cert_thumbprint"`
		} `json:"agent"`
		MTLS_Cert string `json:"mtls_cert_pem"`
		LinuxCmd  string `json:"linux_script"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	if created.Agent.IssuingCAID != e.subID || !strings.Contains(created.LinuxCmd, "autocert-agent-linux-arm64") {
		t.Fatalf("unexpected agent onboarding result: ca=%s scriptHasArm64=%v", created.Agent.IssuingCAID, strings.Contains(created.LinuxCmd, "autocert-agent-linux-arm64"))
	}
	blk, _ := pem.Decode([]byte(created.MTLS_Cert))
	if blk == nil {
		t.Fatal("missing initial mTLS cert PEM")
	}
	origLeaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	// The daily trust bundle: issuing CA chain, server certificate file and bootstrap CA, never a key.
	tlsDir := t.TempDir()
	e.plat.Cfg.TLSCertFile = filepath.Join(tlsDir, "server.crt")
	_ = os.WriteFile(e.plat.Cfg.TLSCertFile, []byte("-----BEGIN CERTIFICATE-----\nU0VSVkVS\n-----END CERTIFICATE-----\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tlsDir, "bootstrap-ca.crt"), []byte("-----BEGIN CERTIFICATE-----\nQk9PVA==\n-----END CERTIFICATE-----\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tlsDir, "bootstrap-ca.key"), []byte("-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----\n"), 0o600)
	reqTrust := httptest.NewRequest(http.MethodGet, "/agent/v1/"+created.Agent.ID+"/trust", nil)
	reqTrust.RemoteAddr = "127.0.0.1:41234"
	reqTrust.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{origLeaf}}
	recTrust := httptest.NewRecorder()
	hAgent.ServeHTTP(recTrust, reqTrust)
	sub, _ := e.plat.Repo.GetCA(store.AccessScope{IsSuperAdmin: true}, e.subID)
	if recTrust.Code != http.StatusOK || !strings.Contains(recTrust.Body.String(), "U0VSVkVS") || !strings.Contains(recTrust.Body.String(), "Qk9PVA==") ||
		strings.Contains(recTrust.Body.String(), "PRIVATE KEY") || !strings.Contains(recTrust.Body.String(), strings.Split(strings.TrimSpace(sub.CertPEM), "\n")[1]) {
		t.Fatalf("trust bundle: %d %s", recTrust.Code, recTrust.Body.String())
	}
	e.plat.Cfg.TLSCertFile = ""

	// 2. Call POST /agent/v1/{agentID}/renew using initial mTLS cert -> stages NextMTLSCertThumbprint
	reqRenew := httptest.NewRequest(http.MethodPost, "/agent/v1/"+created.Agent.ID+"/renew", nil)
	reqRenew.RemoteAddr = "127.0.0.1:41234"
	reqRenew.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{origLeaf}}
	recRenew := httptest.NewRecorder()
	hAgent.ServeHTTP(recRenew, reqRenew)
	if recRenew.Code != http.StatusOK {
		t.Fatalf("agent renew failed: %d %s", recRenew.Code, recRenew.Body.String())
	}
	var renewed struct {
		CertPEM          string `json:"cert_pem"`
		KeyPEM           string `json:"key_pem"`
		ThumbprintSHA256 string `json:"thumbprint_sha256"`
	}
	_ = json.Unmarshal(recRenew.Body.Bytes(), &renewed)
	if renewed.CertPEM == "" || renewed.KeyPEM == "" || renewed.ThumbprintSHA256 == "" {
		t.Fatalf("incomplete renew payload: %+v", renewed)
	}
	blk2, _ := pem.Decode([]byte(renewed.CertPEM))
	newLeaf, err := x509.ParseCertificate(blk2.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Create CRL relay publisher -> queued_for_agent:<jobID>
	pubCode, pubBody := e.do("tadmin", "POST", "/api/v1/crl-publishers", map[string]any{
		"ca_id":          e.subID,
		"name":           "Branch SMB CRL",
		"publisher_type": "smb_share",
		"relay_agent_id": created.Agent.ID,
		"config":         map[string]string{"target_dir": "/var/www/crl"},
	})
	if pubCode != 201 {
		t.Fatalf("create CRL publisher failed: %d %s", pubCode, pubBody)
	}
	var pubCreated struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(pubBody), &pubCreated)
	bundle, err := e.plat.Revocation.RefreshCRL(e.subID)
	if err != nil {
		t.Fatal(err)
	}
	super := store.AccessScope{IsSuperAdmin: true, TenantID: e.tenant.ID, Actor: "test"}
	if errs := e.plat.Publishers.PublishAll(context.Background(), super, e.subID, bundle); len(errs) != 0 {
		t.Fatalf("PublishAll errors: %v", errs)
	}
	pubAfterQueue, _ := e.plat.Repo.GetPublisher(super, pubCreated.ID)
	if !strings.HasPrefix(pubAfterQueue.LastStatus, "queued_for_agent:") {
		t.Fatalf("expected queued_for_agent:<jobID> status, got %q", pubAfterQueue.LastStatus)
	}

	// 4. Poll /jobs presenting the NEW leaf cert -> promotes NextMTLSCertThumbprint and revokes old cert
	reqPoll := httptest.NewRequest(http.MethodPost, "/agent/v1/"+created.Agent.ID+"/jobs", strings.NewReader(`{"version":"0.9.8-alpha","os_arch":"linux/arm64"}`))
	reqPoll.RemoteAddr = "127.0.0.1:41234"
	reqPoll.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{newLeaf}}
	recPoll := httptest.NewRecorder()
	hAgent.ServeHTTP(recPoll, reqPoll)
	if recPoll.Code != http.StatusOK {
		t.Fatalf("agent poll with renewed cert failed: %d %s", recPoll.Code, recPoll.Body.String())
	}
	var leasedJobs []store.AgentJob
	_ = json.Unmarshal(recPoll.Body.Bytes(), &leasedJobs)
	if len(leasedJobs) != 1 || leasedJobs[0].JobType != "publish_crl" || !strings.Contains(string(leasedJobs[0].PayloadJSON), `"crl_csv"`) {
		t.Fatalf("expected 1 publish_crl job with crl_csv, got %+v", leasedJobs)
	}
	// Old cert must now be rejected on port 8446
	reqOld := httptest.NewRequest(http.MethodPost, "/agent/v1/"+created.Agent.ID+"/jobs", nil)
	reqOld.RemoteAddr = "127.0.0.1:41234"
	reqOld.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{origLeaf}}
	recOld := httptest.NewRecorder()
	hAgent.ServeHTTP(recOld, reqOld)
	if recOld.Code != http.StatusForbidden {
		t.Fatalf("expected superseded old mTLS cert to be rejected with 403, got %d", recOld.Code)
	}

	// 5. ACK CRL job -> publisher LastStatus updates to "ok"
	ackPayload, _ := json.Marshal(map[string]any{"success": true, "message": "published"})
	reqAck := httptest.NewRequest(http.MethodPost, "/agent/v1/"+created.Agent.ID+"/jobs/"+leasedJobs[0].ID+"/ack", bytes.NewReader(ackPayload))
	reqAck.RemoteAddr = "127.0.0.1:41234"
	reqAck.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{newLeaf}}
	recAck := httptest.NewRecorder()
	hAgent.ServeHTTP(recAck, reqAck)
	if recAck.Code != http.StatusOK {
		t.Fatalf("agent ACK failed: %d %s", recAck.Code, recAck.Body.String())
	}
	pubAfterAck, _ := e.plat.Repo.GetPublisher(super, pubCreated.ID)
	if pubAfterAck.LastStatus != "ok" {
		t.Fatalf("expected publisher LastStatus=ok after ACK, got %q", pubAfterAck.LastStatus)
	}

	// 6. Delete agent -> revokes active mTLS cert & cleans up agent
	delCode, _ := e.do("tadmin", "DELETE", "/api/v1/agents/"+created.Agent.ID, nil)
	if delCode != 200 {
		t.Fatalf("delete agent failed: %d", delCode)
	}
	var newCertRevoked bool
	for _, c := range e.plat.Repo.ListCertificates(super) {
		if strings.EqualFold(c.ThumbprintSHA256, renewed.ThumbprintSHA256) && c.Status == "revoked" {
			newCertRevoked = true
		}
	}
	if !newCertRevoked {
		t.Fatal("expected deleting agent to revoke its mTLS certificate")
	}
	_ = revocation.CRLBundle{}
}
