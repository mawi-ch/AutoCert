package revocation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// CRLBundle contains the freshly signed revocation list in all four required formats.
type CRLBundle struct {
	CASlug     string    `json:"ca_slug"`
	CRLNumber  int64     `json:"crl_number"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
	DER        []byte    `json:"-"`
	PEM        []byte    `json:"-"`
	JSON       []byte    `json:"-"`
	CSV        []byte    `json:"-"`
}

type jsonCRLEntry struct {
	SerialNumber string    `json:"serial_number"`
	RevokedAt    time.Time `json:"revoked_at"`
	ReasonCode   int       `json:"reason_code"`
}

// Service creates RFC 5280 compliant CRLs (DER, PEM, JSON, CSV) and answers RFC 6960 OCSP requests.
type Service struct {
	repo *store.Repository
	pki  *pki.Engine

	genMu     sync.Mutex // serializes signing (no "thundering herd" with an empty cache)
	cacheMu   sync.Mutex
	crlCache  map[string]*cachedCRL  // key: CA ID
	ocspCache map[string]*cachedOCSP // key: CA ID + "|" + canonical request hash

	nonceMu          sync.Mutex
	nonceWindowStart time.Time
	nonceWindowCount int
	missMu           sync.Mutex
	missWindowStart  time.Time
	missWindowCount  int
	ocspSem          chan struct{}
}

type cachedCRL struct {
	bundle *CRLBundle
	at     time.Time
}

type cachedOCSP struct {
	der        []byte
	thisUpdate time.Time
	nextUpdate time.Time
	at         time.Time
}

const (
	// The public endpoints are unauthenticated; without a cache every request would trigger a signature with the
	// CA key (CPU DoS). Revocations invalidate the cache immediately (RefreshCRL).
	crlCacheTTL        = 10 * time.Minute
	ocspCacheTTL       = 5 * time.Minute
	ocspCacheSize      = 4096
	maxOCSPBatch       = 10
	maxOCSPNonceBytes  = 128 // RFC 9654 §2.1
	maxNonceOCSPPerSec = 20
	maxOCSPMissPerSec  = 40
)

func NewService(repo *store.Repository, pkiEngine *pki.Engine) *Service {
	return &Service{
		repo:      repo,
		pki:       pkiEngine,
		crlCache:  make(map[string]*cachedCRL),
		ocspCache: make(map[string]*cachedOCSP),
		ocspSem:   make(chan struct{}, 4),
	}
}

// GenerateCRL returns the current CRL of the CA (from the cache, at most crlCacheTTL old).
// For offline root CAs it returns the CRL signed when the root was last unlocked.
func (s *Service) GenerateCRL(caSlugOrID string) (*CRLBundle, error) {
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlugOrID)
	if err != nil {
		return nil, err
	}
	if b := s.cachedCRLFor(ca.ID); b != nil {
		return b, nil
	}
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if b := s.cachedCRLFor(ca.ID); b != nil {
		return b, nil
	}
	if ca.CAType == "root" && len(ca.RootCRLDER) > 0 {
		b, err := buildCRLBundleFromDER(ca, ca.RootCRLDER)
		if err != nil {
			return nil, err
		}
		s.cacheMu.Lock()
		s.crlCache[ca.ID] = &cachedCRL{bundle: b, at: time.Now()}
		s.cacheMu.Unlock()
		return b, nil
	}
	return s.signAndCacheCRL(ca)
}

// RefreshCRL forces a new CRL (with an incremented CRL number) and discards cached OCSP responses
// of this CA. To be called after revocations and by the scheduler.
func (s *Service) RefreshCRL(caSlugOrID string) (*CRLBundle, error) {
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlugOrID)
	if err != nil {
		return nil, err
	}
	s.genMu.Lock()
	defer s.genMu.Unlock()
	b, err := s.signAndCacheCRL(ca)
	if err != nil {
		return nil, err
	}
	s.InvalidateOCSPCache(ca.ID)
	return b, nil
}

// InvalidateOCSPCache evicts all cached OCSP responses belonging to caID (e.g. after responder cert rotation).
func (s *Service) InvalidateOCSPCache(caID string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	for k := range s.ocspCache {
		if strings.HasPrefix(k, caID+"|") {
			delete(s.ocspCache, k)
		}
	}
}

func (s *Service) cachedCRLFor(caID string) *CRLBundle {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if c, ok := s.crlCache[caID]; ok && time.Since(c.at) < crlCacheTTL {
		return c.bundle
	}
	return nil
}

func (s *Service) signAndCacheCRL(ca *store.CertificateAuthority) (*CRLBundle, error) {
	b, err := s.buildCRL(ca)
	if err != nil {
		return nil, err
	}
	s.cacheMu.Lock()
	s.crlCache[ca.ID] = &cachedCRL{bundle: b, at: time.Now()}
	s.cacheMu.Unlock()
	return b, nil
}

// NeedsCRLRefresh reports whether the CA's cached CRL is missing or has passed half of its remaining validity.
func (s *Service) NeedsCRLRefresh(ca *store.CertificateAuthority) bool {
	if ca == nil {
		return false
	}
	s.cacheMu.Lock()
	c, ok := s.crlCache[ca.ID]
	s.cacheMu.Unlock()
	if !ok || c.bundle == nil {
		return true
	}
	validHours := ca.CRLValidityHours
	if validHours <= 0 {
		validHours = 24
	}
	refreshBefore := time.Duration(validHours) * time.Hour / 2
	if refreshBefore > 6*time.Hour {
		refreshBefore = 6 * time.Hour
	}
	return time.Until(c.bundle.NextUpdate) <= refreshBefore
}

// buildCRL signs a new X.509 v2 CRL in DER, PEM, JSON and CSV.
func (s *Service) buildCRL(ca *store.CertificateAuthority) (*CRLBundle, error) {
	// Unlock signer BEFORE incrementing persisted CRLNumber so errors never burn CRL numbers.
	signer, caCert, err := s.pki.OpenSubCASigner(ca)
	if err != nil {
		return nil, err
	}
	// RFC 5280 §5.2.3: the CRL number must increase strictly monotonically per issued CRL (persisted).
	crlNumber, err := s.repo.NextCRLNumber(ca.ID)
	if err != nil {
		return nil, err
	}

	revokedCerts := s.repo.ListRevokedByCA(ca.ID)
	var entries []x509.RevocationListEntry
	var jsonEntries []jsonCRLEntry

	var csvBuf bytes.Buffer
	csvWriter := csv.NewWriter(&csvBuf)
	_ = csvWriter.Write([]string{"serial_number", "revoked_at_utc", "reason_code"})

	for _, rc := range revokedCerts {
		// Prune revoked certs whose expiration passed >30 days ago from newly issued CRLs (kept in DB/OCSP).
		if !rc.NotAfter.IsZero() && time.Since(rc.NotAfter) > 30*24*time.Hour {
			continue
		}
		serialBytes, decErr := hex.DecodeString(rc.SerialNumber)
		if decErr != nil {
			continue
		}
		revTime := time.Now().UTC()
		if rc.RevokedAt != nil {
			revTime = rc.RevokedAt.UTC()
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   new(big.Int).SetBytes(serialBytes),
			RevocationTime: revTime,
			ReasonCode:     rc.RevocationReason,
		})
		jsonEntries = append(jsonEntries, jsonCRLEntry{
			SerialNumber: rc.SerialNumber,
			RevokedAt:    revTime,
			ReasonCode:   rc.RevocationReason,
		})
		_ = csvWriter.Write([]string{rc.SerialNumber, revTime.Format(time.RFC3339), fmt.Sprintf("%d", rc.RevocationReason)})
	}
	csvWriter.Flush()

	validHours := ca.CRLValidityHours
	if validHours <= 0 {
		validHours = 24
	}
	now := time.Now().UTC().Add(-1 * time.Minute)
	next := now.Add(time.Duration(validHours) * time.Hour)

	crlURLs, _, _ := pki.ResolveRevocationURLs(s.pki.PublicCRLBaseURL(), ca)
	var extra []pkix.Extension
	if idp, err := pki.BuildIDPExtension(crlURLs, true, false); err == nil {
		extra = append(extra, idp)
	}
	crlTmpl := &x509.RevocationList{
		Number:                    big.NewInt(crlNumber),
		ThisUpdate:                now,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
		ExtraExtensions:           extra,
	}
	derCRL, err := x509.CreateRevocationList(rand.Reader, crlTmpl, caCert, signer)
	if err != nil {
		return nil, err
	}
	pemCRL := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: derCRL})

	jsonPayload, err := json.MarshalIndent(map[string]any{
		"issuer":       caCert.Subject.CommonName,
		"ca_slug":      ca.Slug,
		"crl_number":   crlNumber,
		"this_update":  now,
		"next_update":  next,
		"revoked_list": jsonEntries,
	}, "", "  ")
	if err != nil {
		return nil, err
	}

	return &CRLBundle{
		CASlug:     ca.Slug,
		CRLNumber:  crlNumber,
		ThisUpdate: now,
		NextUpdate: next,
		DER:        derCRL,
		PEM:        pemCRL,
		JSON:       jsonPayload,
		CSV:        csvBuf.Bytes(),
	}, nil
}

func buildCRLBundleFromDER(ca *store.CertificateAuthority, derCRL []byte) (*CRLBundle, error) {
	parsed, err := x509.ParseRevocationList(derCRL)
	if err != nil {
		return nil, err
	}
	crlNum := ca.CRLNumber
	if parsed.Number != nil {
		crlNum = parsed.Number.Int64()
	}
	var jsonEntries []jsonCRLEntry
	var csvBuf bytes.Buffer
	csvWriter := csv.NewWriter(&csvBuf)
	_ = csvWriter.Write([]string{"serial_number", "revoked_at_utc", "reason_code"})
	for _, entry := range parsed.RevokedCertificateEntries {
		sn := strings.ToUpper(hex.EncodeToString(entry.SerialNumber.Bytes()))
		revTime := entry.RevocationTime.UTC()
		jsonEntries = append(jsonEntries, jsonCRLEntry{
			SerialNumber: sn,
			RevokedAt:    revTime,
			ReasonCode:   entry.ReasonCode,
		})
		_ = csvWriter.Write([]string{sn, revTime.Format(time.RFC3339), fmt.Sprintf("%d", entry.ReasonCode)})
	}
	csvWriter.Flush()

	jsonPayload, err := json.MarshalIndent(map[string]any{
		"issuer":       ca.CommonName,
		"ca_slug":      ca.Slug,
		"crl_number":   crlNum,
		"this_update":  parsed.ThisUpdate.UTC(),
		"next_update":  parsed.NextUpdate.UTC(),
		"revoked_list": jsonEntries,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	pemCRL := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: derCRL})
	return &CRLBundle{
		CASlug:     ca.Slug,
		CRLNumber:  crlNum,
		ThisUpdate: parsed.ThisUpdate.UTC(),
		NextUpdate: parsed.NextUpdate.UTC(),
		DER:        derCRL,
		PEM:        pemCRL,
		JSON:       jsonPayload,
		CSV:        csvBuf.Bytes(),
	}, nil
}

// --- RFC 6960 / RFC 5019 ASN.1 DER OCSP Responder ---

var oidOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
var oidSHA256WithECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
var oidSHA384WithECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
var oidSHA512WithECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
var oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
var oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}

var (
	oidOCSPNonce = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidSHA1      = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

type ocspRequestASN1 struct {
	TBSRequest struct {
		Version       int           `asn1:"optional,explicit,tag:0,default:0"`
		RequestorName asn1.RawValue `asn1:"optional,explicit,tag:1"`
		RequestList   []struct {
			ReqCert    ocspCertIDASN1
			Extensions []pkix.Extension `asn1:"optional,explicit,tag:0"`
		}
		Extensions []pkix.Extension `asn1:"optional,explicit,tag:2"`
	}
	OptionalSignature asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type ocspCertIDASN1 struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type ocspResponseASN1 struct {
	ResponseStatus asn1.Enumerated
	ResponseBytes  struct {
		ResponseType asn1.ObjectIdentifier
		Response     []byte
	} `asn1:"optional,explicit,tag:0"`
}

type basicOCSPResponseASN1 struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certs              []asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type responseDataASN1 struct {
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []singleResponseASN1
	Extensions  []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

// Pre-encoded OCSP error responses (RFC 6960 §2.3).
var (
	OCSPMalformedRequest = []byte{0x30, 0x03, 0x0a, 0x01, 0x01} // malformedRequest (1)
	OCSPInternalError    = []byte{0x30, 0x03, 0x0a, 0x01, 0x02} // internalError (2)
	ocspTryLater         = []byte{0x30, 0x03, 0x0a, 0x01, 0x03} // tryLater (3)
	ocspUnauthorized     = []byte{0x30, 0x03, 0x0a, 0x01, 0x06} // unauthorized (6)
)

// OCSPResult carries the DER-encoded RFC 6960 OCSPResponse plus RFC 5019 HTTP caching metadata.
type OCSPResult struct {
	DER        []byte
	HasNonce   bool
	ThisUpdate time.Time
	NextUpdate time.Time
	Cacheable  bool
}

// issuedBy checks the name and key hash of the CertID against the CA (SHA-1/256/384/512, RFC 6960 §4.1.1).
func issuedBy(id ocspCertIDASN1, caCert *x509.Certificate) bool {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(caCert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return false
	}
	var name, key []byte
	switch {
	case id.HashAlgorithm.Algorithm.Equal(oidSHA1):
		n, k := sha1.Sum(caCert.RawSubject), sha1.Sum(spki.PublicKey.RightAlign())
		name, key = n[:], k[:]
	case id.HashAlgorithm.Algorithm.Equal(oidSHA256):
		n, k := sha256.Sum256(caCert.RawSubject), sha256.Sum256(spki.PublicKey.RightAlign())
		name, key = n[:], k[:]
	case id.HashAlgorithm.Algorithm.Equal(oidSHA384):
		n, k := sha512.Sum384(caCert.RawSubject), sha512.Sum384(spki.PublicKey.RightAlign())
		name, key = n[:], k[:]
	case id.HashAlgorithm.Algorithm.Equal(oidSHA512):
		n, k := sha512.Sum512(caCert.RawSubject), sha512.Sum512(spki.PublicKey.RightAlign())
		name, key = n[:], k[:]
	default:
		return false
	}
	return bytes.Equal(name, id.IssuerNameHash) && bytes.Equal(key, id.IssuerKeyHash)
}

type singleResponseASN1 struct {
	CertID     ocspCertIDASN1
	CertStatus asn1.RawValue
	ThisUpdate time.Time `asn1:"generalized"`
	NextUpdate time.Time `asn1:"generalized,optional,explicit,tag:0"`
}

// HandleOCSPRequest processes an incoming RFC 6960 DER OCSP request and signs the response.
// Requests without a nonce are cached by canonical cert-ID tuple; nonce requests (RFC 9654, 1–128 bytes)
// bypass cache mutation and are rate-limited to mitigate unauthenticated CPU DoS.
func (s *Service) HandleOCSPRequest(caSlug string, reqDER []byte) ([]byte, error) {
	res, err := s.HandleOCSPRequestWithMeta(caSlug, reqDER)
	if err != nil {
		return nil, err
	}
	return res.DER, nil
}

// HandleOCSPRequestWithMeta returns a DER OCSPResponse (even on protocol errors) plus HTTP caching metadata.
func (s *Service) HandleOCSPRequestWithMeta(caSlug string, reqDER []byte) (OCSPResult, error) {
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlug)
	if err != nil {
		return OCSPResult{DER: ocspUnauthorized}, err
	}
	var parsedReq ocspRequestASN1
	if _, err := asn1.Unmarshal(reqDER, &parsedReq); err != nil || len(parsedReq.TBSRequest.RequestList) == 0 {
		return OCSPResult{DER: OCSPMalformedRequest}, errors.New("invalid RFC 6960 OCSP request")
	}
	if len(parsedReq.TBSRequest.RequestList) > maxOCSPBatch {
		return OCSPResult{DER: OCSPMalformedRequest}, fmt.Errorf("OCSP batch size %d exceeds limit %d", len(parsedReq.TBSRequest.RequestList), maxOCSPBatch)
	}
	nonceExt, err := validateOCSPNonce(parsedReq.TBSRequest.Extensions)
	if err != nil {
		return OCSPResult{DER: OCSPMalformedRequest}, err
	}

	if nonceExt == nil {
		key := ocspCacheKey(ca.ID, &parsedReq)
		s.cacheMu.Lock()
		if c, ok := s.ocspCache[key]; ok && time.Since(c.at) < ocspCacheTTL {
			res := OCSPResult{DER: c.der, ThisUpdate: c.thisUpdate, NextUpdate: c.nextUpdate, Cacheable: true}
			s.cacheMu.Unlock()
			return res, nil
		}
		s.cacheMu.Unlock()

		if !s.allowOCSPMiss() {
			return OCSPResult{DER: ocspTryLater}, nil
		}

		s.acquireOCSPSem()
		der, thisUpd, nextUpd, err := s.signOCSP(ca, &parsedReq, nil)
		s.releaseOCSPSem()
		if err != nil {
			return OCSPResult{DER: OCSPInternalError}, err
		}
		cacheable := !bytes.Equal(der, ocspUnauthorized)
		if cacheable {
			s.cacheMu.Lock()
			if len(s.ocspCache) >= ocspCacheSize {
				for k, c := range s.ocspCache {
					if time.Since(c.at) >= ocspCacheTTL {
						delete(s.ocspCache, k)
					}
				}
				if len(s.ocspCache) >= ocspCacheSize {
					// Partial eviction (~25%) to avoid flushing the entire warm cache on unknown-serial floods.
					evicted := 0
					target := ocspCacheSize / 4
					for k := range s.ocspCache {
						delete(s.ocspCache, k)
						evicted++
						if evicted >= target {
							break
						}
					}
				}
			}
			s.ocspCache[key] = &cachedOCSP{der: der, thisUpdate: thisUpd, nextUpdate: nextUpd, at: time.Now()}
			s.cacheMu.Unlock()
		}
		return OCSPResult{DER: der, ThisUpdate: thisUpd, NextUpdate: nextUpd, Cacheable: cacheable}, nil
	}

	if !s.allowNonceOCSP() {
		return OCSPResult{DER: ocspTryLater, HasNonce: true}, nil
	}
	s.acquireOCSPSem()
	defer s.releaseOCSPSem()
	der, thisUpd, nextUpd, err := s.signOCSP(ca, &parsedReq, nonceExt)
	if err != nil {
		return OCSPResult{DER: OCSPInternalError, HasNonce: true}, err
	}
	return OCSPResult{DER: der, HasNonce: true, ThisUpdate: thisUpd, NextUpdate: nextUpd}, nil
}

func validateOCSPNonce(exts []pkix.Extension) (*pkix.Extension, error) {
	var found *pkix.Extension
	for i := range exts {
		if !exts[i].Id.Equal(oidOCSPNonce) {
			if exts[i].Critical {
				return nil, fmt.Errorf("unsupported critical OCSP request extension %s", exts[i].Id.String())
			}
			continue
		}
		if found != nil {
			return nil, errors.New("duplicate OCSP nonce extension")
		}
		var inner []byte
		rest, err := asn1.Unmarshal(exts[i].Value, &inner)
		if err != nil || len(rest) != 0 {
			return nil, errors.New("malformed OCSP nonce (expected ASN.1 OCTET STRING)")
		}
		nLen := len(inner)
		if nLen < 1 || nLen > maxOCSPNonceBytes {
			return nil, fmt.Errorf("invalid OCSP nonce length %d (RFC 9654 requires 1..%d bytes)", nLen, maxOCSPNonceBytes)
		}
		cp := exts[i]
		found = &cp
	}
	return found, nil
}

func ocspCacheKey(caID string, parsedReq *ocspRequestASN1) string {
	h := sha256.New()
	h.Write([]byte(caID))
	for _, r := range parsedReq.TBSRequest.RequestList {
		h.Write([]byte{0})
		h.Write([]byte(r.ReqCert.HashAlgorithm.Algorithm.String()))
		h.Write([]byte{0})
		h.Write(r.ReqCert.IssuerNameHash)
		h.Write([]byte{0})
		h.Write(r.ReqCert.IssuerKeyHash)
		h.Write([]byte{0})
		if r.ReqCert.SerialNumber != nil {
			h.Write(r.ReqCert.SerialNumber.Bytes())
		}
	}
	return caID + "|" + hex.EncodeToString(h.Sum(nil))
}

func (s *Service) allowNonceOCSP() bool {
	now := time.Now()
	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	if s.nonceWindowStart.IsZero() || now.Sub(s.nonceWindowStart) >= time.Second {
		s.nonceWindowStart = now
		s.nonceWindowCount = 0
	}
	if s.nonceWindowCount >= maxNonceOCSPPerSec {
		return false
	}
	s.nonceWindowCount++
	return true
}

func (s *Service) allowOCSPMiss() bool {
	now := time.Now()
	s.missMu.Lock()
	defer s.missMu.Unlock()
	if s.missWindowStart.IsZero() || now.Sub(s.missWindowStart) >= time.Second {
		s.missWindowStart = now
		s.missWindowCount = 0
	}
	if s.missWindowCount >= maxOCSPMissPerSec {
		return false
	}
	s.missWindowCount++
	return true
}

func (s *Service) acquireOCSPSem() {
	if s.ocspSem != nil {
		s.ocspSem <- struct{}{}
	}
}

func (s *Service) releaseOCSPSem() {
	if s.ocspSem != nil {
		<-s.ocspSem
	}
}

// ocspStatus: [0] IMPLICIT NULL = good, [1] IMPLICIT RevokedInfo = revoked, [2] IMPLICIT NULL = unknown.
func (s *Service) ocspStatus(caID string, serial *big.Int, now time.Time) asn1.RawValue {
	if serial == nil {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2}
	}
	rec, err := s.repo.FindCertBySerial(caID, strings.ToUpper(hex.EncodeToString(serial.Bytes())))
	if err != nil {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2}
	}
	if rec.Status != "revoked" {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0}
	}
	revAt := now
	if rec.RevokedAt != nil {
		revAt = rec.RevokedAt.UTC()
	}
	// RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime, revocationReason [0] EXPLICIT CRLReason OPTIONAL }
	info, _ := asn1.MarshalWithParams(revAt, "generalized")
	if rec.RevocationReason > 0 {
		reason, _ := asn1.MarshalWithParams(asn1.Enumerated(rec.RevocationReason), "explicit,tag:0")
		info = append(info, reason...)
	}
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: info}
}

func (s *Service) signOCSP(ca *store.CertificateAuthority, parsedReq *ocspRequestASN1, nonceExt *pkix.Extension) ([]byte, time.Time, time.Time, error) {
	caSigner, caCert, err := s.pki.OpenSubCASigner(ca)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}

	now := time.Now().UTC()
	thisUpdate := now.Add(-1 * time.Minute)
	next := now.Add(6 * time.Hour)
	// Answer all entries of the list; if one does not belong to this CA, the whole request is "unauthorized".
	var responses []singleResponseASN1
	for _, r := range parsedReq.TBSRequest.RequestList {
		if !issuedBy(r.ReqCert, caCert) {
			return ocspUnauthorized, time.Time{}, time.Time{}, nil
		}
		responses = append(responses, singleResponseASN1{CertID: r.ReqCert, CertStatus: s.ocspStatus(ca.ID, r.ReqCert.SerialNumber, now), ThisUpdate: thisUpdate, NextUpdate: next})
	}

	// Sign with the delegated OCSP responder certificate when enabled; otherwise sign directly with the sub-CA.
	signer := caSigner
	signCert := caCert
	var embeddedCerts []asn1.RawValue
	if dSigner, dCert, ok := s.pki.OpenDelegatedOCSPSigner(ca); ok {
		signer = dSigner
		signCert = dCert
		embeddedCerts = []asn1.RawValue{{FullBytes: dCert.Raw}}
	}

	tbs := responseDataASN1{
		// ResponderID byName [1] EXPLICIT Name
		ResponderID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: signCert.RawSubject},
		ProducedAt:  now,
		Responses:   responses,
	}
	// Return the validated nonce unchanged (RFC 9654) so clients can detect replays.
	if nonceExt != nil {
		tbs.Extensions = []pkix.Extension{{Id: oidOCSPNonce, Value: nonceExt.Value}}
	}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}

	var (
		sig    []byte
		sigAlg pkix.AlgorithmIdentifier
	)
	switch signCert.PublicKeyAlgorithm {
	case x509.RSA:
		digest := sha256.Sum256(tbsDER)
		sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		// RFC 4055 §5 / RFC 8017 App. A.2.4: RSA AlgorithmIdentifier requires explicit ASN.1 NULL parameters.
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidSHA256WithRSA, Parameters: asn1.NullRawValue}
	case x509.Ed25519:
		sig, err = signer.Sign(rand.Reader, tbsDER, crypto.Hash(0))
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidEd25519}
	default:
		if ec, ok := signCert.PublicKey.(*ecdsa.PublicKey); ok && ec.Curve == elliptic.P521() {
			digest := sha512.Sum512(tbsDER)
			sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA512)
			sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidSHA512WithECDSA}
		} else if ok && ec.Curve == elliptic.P384() {
			digest := sha512.Sum384(tbsDER)
			sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA384)
			sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidSHA384WithECDSA}
		} else {
			digest := sha256.Sum256(tbsDER)
			sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidSHA256WithECDSA}
		}
	}
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}

	basic := basicOCSPResponseASN1{
		TBSResponseData:    asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: sigAlg,
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
		Certs:              embeddedCerts,
	}
	basicDER, err := asn1.Marshal(basic)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}

	outer := ocspResponseASN1{
		ResponseStatus: 0, // successful
	}
	outer.ResponseBytes.ResponseType = oidOCSPBasic
	outer.ResponseBytes.Response = basicDER
	out, err := asn1.Marshal(outer)
	return out, thisUpdate, next, err
}
