package revocation

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
	"golang.org/x/crypto/ocsp"
)

func setupOCSPService(t *testing.T) (*Service, string, *x509.Certificate, *big.Int) {
	t.Helper()
	kek := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	vault, err := crypto.NewConfigurableEnvelopeVault(kek, true)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := store.NewRepository(vault, "")
	if err != nil {
		t.Fatal(err)
	}
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, err := repo.CreateTenant(super, "ocsp-test", "OCSP Test", "pki@example.com")
	if err != nil {
		t.Fatal(err)
	}
	scope := store.AccessScope{TenantID: ten.ID, IsSuperAdmin: true, Actor: "test"}
	engine := pki.NewEngine(repo, vault, "http://crl.test")
	root, err := engine.CreateRootCA(scope, ten.ID, "ocsp-root", "OCSP Root", "Test", "ECDSA-P256", "rootpass-1234", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(scope, ten.ID, root.ID, "rootpass-1234", "ocsp-sub", "OCSP Sub", "Test", "ECDSA-P256", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := engine.IssueCertificate(scope, ten.ID, sub.ID, "srv", "tls_server", "srv.example.com", []string{"srv.example.com"}, nil, "ECDSA-P256", 30)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := pki.ParseCertPEM(sub.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	serial := new(big.Int)
	serial.SetString(leaf.SerialNumber, 16)
	return NewService(repo, engine), sub.Slug, caCert, serial
}

func buildOCSPReq(t *testing.T, caCert *x509.Certificate, serials []*big.Int, nonce []byte) []byte {
	t.Helper()
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(caCert.RawSubjectPublicKeyInfo, &spki); err != nil {
		t.Fatal(err)
	}
	nameHash := sha1.Sum(caCert.RawSubject)
	keyHash := sha1.Sum(spki.PublicKey.RightAlign())

	var req ocspRequestASN1
	for _, sn := range serials {
		req.TBSRequest.RequestList = append(req.TBSRequest.RequestList, struct {
			ReqCert    ocspCertIDASN1
			Extensions []pkix.Extension `asn1:"optional,explicit,tag:0"`
		}{
			ReqCert: ocspCertIDASN1{
				HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oidSHA1},
				IssuerNameHash: nameHash[:],
				IssuerKeyHash:  keyHash[:],
				SerialNumber:   sn,
			},
		})
	}
	if nonce != nil {
		wrappedNonce, _ := asn1.Marshal(nonce)
		req.TBSRequest.Extensions = []pkix.Extension{{Id: oidOCSPNonce, Value: wrappedNonce}}
	}
	der, err := asn1.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestHandleOCSPRequestHardening(t *testing.T) {
	svc, slug, caCert, serial := setupOCSPService(t)

	// 1. Non-nonce requests populate cache and return identical bytes on repeat
	reqDER := buildOCSPReq(t, caCert, []*big.Int{serial}, nil)
	resp1, err := handleOCSP(svc, slug, reqDER)
	if err != nil {
		t.Fatalf("HandleOCSPRequest: %v", err)
	}
	resp2, err := handleOCSP(svc, slug, reqDER)
	if err != nil || !bytes.Equal(resp1, resp2) {
		t.Fatalf("expected cached response on identical non-nonce request, err=%v", err)
	}

	// 2. Oversized batch (> maxOCSPBatch) must be rejected
	many := make([]*big.Int, maxOCSPBatch+1)
	for i := range many {
		many[i] = serial
	}
	if _, err := handleOCSP(svc, slug, buildOCSPReq(t, caCert, many, nil)); err == nil {
		t.Fatal("expected oversized OCSP batch request to be rejected")
	}

	// 3. Invalid nonce length (> maxOCSPNonceBytes bytes or 0 bytes) must be rejected
	if _, err := handleOCSP(svc, slug, buildOCSPReq(t, caCert, []*big.Int{serial}, make([]byte, maxOCSPNonceBytes+1))); err == nil {
		t.Fatalf("expected >%d-byte OCSP nonce to be rejected", maxOCSPNonceBytes)
	}
	// RFC 9654 allows up to 128-byte nonces
	if resp128, err := handleOCSP(svc, slug, buildOCSPReq(t, caCert, []*big.Int{serial}, make([]byte, 64))); err != nil || len(resp128) == 0 {
		t.Fatalf("expected 64-byte RFC 9654 nonce to succeed, got err=%v", err)
	}
	if _, err := handleOCSP(svc, slug, buildOCSPReq(t, caCert, []*big.Int{serial}, []byte{})); err == nil {
		t.Fatal("expected empty OCSP nonce to be rejected")
	}

	// 4. Valid nonce succeeds without polluting cache, and burst triggers ocspTryLater
	svc.cacheMu.Lock()
	cacheLenBefore := len(svc.ocspCache)
	svc.cacheMu.Unlock()

	respNonce, err := handleOCSP(svc, slug, buildOCSPReq(t, caCert, []*big.Int{serial}, []byte{1, 2, 3, 4}))
	if err != nil || bytes.Equal(respNonce, ocspTryLater) {
		t.Fatalf("expected valid nonce request to succeed, err=%v", err)
	}
	svc.cacheMu.Lock()
	cacheLenAfter := len(svc.ocspCache)
	svc.cacheMu.Unlock()
	if cacheLenAfter != cacheLenBefore {
		t.Fatalf("nonce request should not pollute ocspCache (%d vs %d)", cacheLenAfter, cacheLenBefore)
	}

	var gotTryLater bool
	for i := 0; i < maxNonceOCSPPerSec+5; i++ {
		r, err := handleOCSP(svc, slug, buildOCSPReq(t, caCert, []*big.Int{serial}, []byte{1, 2, 3, byte(i)}))
		if err != nil {
			t.Fatalf("unexpected error during nonce burst: %v", err)
		}
		if bytes.Equal(r, ocspTryLater) {
			gotTryLater = true
			break
		}
	}
	if !gotTryLater {
		t.Fatal("expected nonce burst to return ocspTryLater")
	}
}

func TestOCSPRSASignatureIncludesASN1NullAndRootCRLServed(t *testing.T) {
	kek := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := crypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "rsa-ocsp", "RSA OCSP", "pki@example.com")
	scope := store.AccessScope{TenantID: ten.ID, IsSuperAdmin: true, Actor: "test"}
	engine := pki.NewEngine(repo, vault, "http://crl.test")
	root, err := engine.CreateRootCA(scope, ten.ID, "rsa-root", "RSA Root", "Test", "RSA-2048", "rootpass-1234", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(scope, ten.ID, root.ID, "rootpass-1234", "rsa-sub", "RSA Sub", "Test", "RSA-2048", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := engine.IssueCertificate(scope, ten.ID, sub.ID, "srv", "tls_server", "srv.example.com", []string{"srv.example.com"}, nil, "RSA-2048", 30)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(repo, engine)

	// Root CRL must be served cleanly from the Root CA slug without 404
	rootCRL, err := svc.GenerateCRL(root.Slug)
	if err != nil || len(rootCRL.DER) == 0 {
		t.Fatalf("expected Root CA CRL to be generated/served, err=%v", err)
	}

	subCert, _ := pki.ParseCertPEM(sub.CertPEM)
	serial := new(big.Int)
	serial.SetString(leaf.SerialNumber, 16)
	res, err := svc.HandleOCSPRequestWithMeta(sub.Slug, buildOCSPReq(t, subCert, []*big.Int{serial}, nil))
	if err != nil || !res.Cacheable {
		t.Fatalf("RSA OCSP request failed: err=%v cacheable=%v", err, res.Cacheable)
	}
	var outer ocspResponseASN1
	if _, err := asn1.Unmarshal(res.DER, &outer); err != nil || outer.ResponseStatus != 0 {
		t.Fatalf("invalid OCSP outer DER: err=%v status=%d", err, outer.ResponseStatus)
	}
	var basic basicOCSPResponseASN1
	if _, err := asn1.Unmarshal(outer.ResponseBytes.Response, &basic); err != nil {
		t.Fatalf("invalid BasicOCSPResponse: %v", err)
	}
	if !bytes.Equal(basic.SignatureAlgorithm.Parameters.FullBytes, asn1.NullBytes) {
		t.Fatalf("expected RSA OCSP SignatureAlgorithm parameters NULL (05 00), got %x", basic.SignatureAlgorithm.Parameters.FullBytes)
	}
	var _ *rsa.PublicKey
}

func TestOCSPHardeningAndNeedsCRLRefresh(t *testing.T) {
	svc, slug, caCert, serial := setupOCSPService(t)

	ca, err := svc.repo.GetCABySlugUnauthenticated(slug)
	if err != nil {
		t.Fatal(err)
	}
	if !svc.NeedsCRLRefresh(ca) {
		t.Fatal("expected NeedsCRLRefresh=true when no CRL is cached yet")
	}
	if _, err := svc.RefreshCRL(slug); err != nil {
		t.Fatalf("RefreshCRL failed: %v", err)
	}
	if svc.NeedsCRLRefresh(ca) {
		t.Fatal("expected NeedsCRLRefresh=false immediately after RefreshCRL")
	}

	// Malformed non-OCTET-STRING nonce must yield OCSPMalformedRequest
	var parsedReq ocspRequestASN1
	_, _ = asn1.Unmarshal(buildOCSPReq(t, caCert, []*big.Int{serial}, nil), &parsedReq)
	parsedReq.TBSRequest.Extensions = []pkix.Extension{{Id: oidOCSPNonce, Value: []byte{0x02, 0x01, 0x01}}} // INTEGER instead of OCTET STRING
	badReqDER, _ := asn1.Marshal(parsedReq)
	resBad, err := svc.HandleOCSPRequestWithMeta(slug, badReqDER)
	if err == nil || !bytes.Equal(resBad.DER, OCSPMalformedRequest) {
		t.Fatalf("expected malformed nonce error, got err=%v", err)
	}

	// Valid non-nonce response must have ThisUpdate < ProducedAt (1m clock skew buffer)
	resOK, err := svc.HandleOCSPRequestWithMeta(slug, buildOCSPReq(t, caCert, []*big.Int{serial}, nil))
	if err != nil || !resOK.Cacheable {
		t.Fatalf("OCSP lookup failed: %v", err)
	}
	if time.Since(resOK.ThisUpdate) < 30*time.Second {
		t.Fatalf("expected OCSP ThisUpdate to be backdated ~1m, got %v", resOK.ThisUpdate)
	}

	// Cache-miss burst on unknown serials triggers ocspTryLater DoS protection
	var gotTryLater bool
	for i := 1; i <= maxOCSPMissPerSec+10; i++ {
		unk := big.NewInt(int64(100000 + i))
		r, _ := svc.HandleOCSPRequestWithMeta(slug, buildOCSPReq(t, caCert, []*big.Int{unk}, nil))
		if bytes.Equal(r.DER, ocspTryLater) {
			gotTryLater = true
			break
		}
	}
	if !gotTryLater {
		t.Fatal("expected OCSP unknown-serial miss burst to return ocspTryLater")
	}
}

func TestCRLIDPAndDelegatedOCSPResponder(t *testing.T) {
	kek := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := crypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "idp-ocsp", "IDP OCSP", "pki@example.com")
	scope := store.AccessScope{TenantID: ten.ID, IsSuperAdmin: true, Actor: "test"}
	engine := pki.NewEngine(repo, vault, "http://crl.test")
	root, err := engine.CreateRootCA(scope, ten.ID, "idp-root", "IDP Root", "Test", "ECDSA-P256", "rootpass-1234", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(scope, ten.ID, root.ID, "rootpass-1234", "idp-sub", "IDP Sub", "Test", "ECDSA-P256", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := engine.IssueCertificate(scope, ten.ID, sub.ID, "srv", "tls_server", "srv.idp.test", []string{"srv.idp.test"}, nil, "ECDSA-P256", 30)
	if err != nil {
		t.Fatal(err)
	}

	svc := NewService(repo, engine)
	// Sub-CA CRL must include critical IssuingDistributionPoint extension (OID 2.5.29.28)
	crlBundle, err := svc.RefreshCRL(sub.Slug)
	if err != nil {
		t.Fatal(err)
	}
	parsedCRL, err := x509.ParseRevocationList(crlBundle.DER)
	if err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}
	foundIDP := false
	for _, ext := range parsedCRL.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}) {
			foundIDP = true
			if !ext.Critical {
				t.Fatal("IssuingDistributionPoint extension must be critical (RFC 5280 §5.2.5)")
			}
			if !bytes.Contains(ext.Value, []byte("http://crl.test/crl/idp-sub.crl")) {
				t.Fatalf("IDP extension missing expected CRL URI: %x", ext.Value)
			}
		}
	}
	if !foundIDP {
		t.Fatal("expected IssuingDistributionPoint extension on Sub-CA CRL")
	}

	// Issue delegated OCSP responder cert and verify OCSP response with x/crypto/ocsp.ParseResponseForCert
	updatedSub, err := engine.IssueDelegatedOCSPResponder(scope, sub.ID, 90)
	if err != nil || updatedSub.OCSPResponderCertPEM == "" {
		t.Fatalf("IssueDelegatedOCSPResponder failed: %v", err)
	}
	svc.InvalidateOCSPCache(sub.ID)

	subCert, _ := pki.ParseCertPEM(updatedSub.CertPEM)
	leafCert, _ := pki.ParseCertPEM(leaf.CertPEM)
	serial := new(big.Int)
	serial.SetString(leaf.SerialNumber, 16)
	respDER, err := handleOCSP(svc, sub.Slug, buildOCSPReq(t, subCert, []*big.Int{serial}, nil))
	if err != nil {
		t.Fatalf("delegated OCSP request failed: %v", err)
	}
	parsedOCSP, err := ocsp.ParseResponseForCert(respDER, leafCert, subCert)
	if err != nil {
		t.Fatalf("ocsp.ParseResponseForCert failed for delegated responder: %v", err)
	}
	if parsedOCSP.Status != ocsp.Good {
		t.Fatalf("expected OCSP Good status, got %d", parsedOCSP.Status)
	}
}

// handleOCSP returns only the DER response.
func handleOCSP(s *Service, caSlug string, reqDER []byte) ([]byte, error) {
	res, err := s.HandleOCSPRequestWithMeta(caSlug, reqDER)
	return res.DER, err
}
