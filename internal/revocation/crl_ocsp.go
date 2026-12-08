package revocation

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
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

// CRLBundle enthält die frisch signierte Sperrliste in allen vier geforderten Formaten.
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

// Service erzeugt RFC-5280-konforme CRLs (DER, PEM, JSON, CSV) und beantwortet RFC-6960 OCSP-Anfragen.
type Service struct {
	repo *store.Repository
	pki  *pki.Engine

	genMu     sync.Mutex // serialisiert das Signieren (kein "Thundering Herd" bei leerem Cache)
	cacheMu   sync.Mutex
	crlCache  map[string]*cachedCRL  // Schlüssel: CA-ID
	ocspCache map[string]*cachedOCSP // Schlüssel: CA-ID + "|" + SHA-256(Anfrage)
}

type cachedCRL struct {
	bundle *CRLBundle
	at     time.Time
}

type cachedOCSP struct {
	der []byte
	at  time.Time
}

const (
	// Die öffentlichen Endpunkte sind unauthentifiziert; ohne Cache würde jede Anfrage eine Signatur mit dem
	// CA-Schlüssel auslösen (CPU-DoS). Widerrufe invalidieren den Cache sofort (RefreshCRL).
	crlCacheTTL   = 10 * time.Minute
	ocspCacheTTL  = 5 * time.Minute
	ocspCacheSize = 4096
)

func NewService(repo *store.Repository, pkiEngine *pki.Engine) *Service {
	return &Service{
		repo:      repo,
		pki:       pkiEngine,
		crlCache:  make(map[string]*cachedCRL),
		ocspCache: make(map[string]*cachedOCSP),
	}
}

// GenerateCRL liefert die aktuelle CRL der CA (aus dem Cache, höchstens crlCacheTTL alt).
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
	return s.signAndCacheCRL(ca)
}

// RefreshCRL erzwingt eine neue CRL (mit erhöhter CRL-Nummer) und verwirft zwischengespeicherte OCSP-Antworten
// dieser CA. Aufzurufen nach Widerrufen und durch den Scheduler.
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
	s.cacheMu.Lock()
	for k := range s.ocspCache {
		if strings.HasPrefix(k, ca.ID+"|") {
			delete(s.ocspCache, k)
		}
	}
	s.cacheMu.Unlock()
	return b, nil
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

// buildCRL signiert eine neue X.509 v2 CRL in DER, PEM, JSON und CSV.
func (s *Service) buildCRL(ca *store.CertificateAuthority) (*CRLBundle, error) {
	// RFC 5280 §5.2.3: Die CRL-Nummer muss pro ausgestellter CRL streng monoton steigen (persistiert).
	crlNumber, err := s.repo.NextCRLNumber(ca.ID)
	if err != nil {
		return nil, err
	}
	signer, caCert, err := s.pki.OpenSubCASigner(ca)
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

	crlTmpl := &x509.RevocationList{
		Number:                    big.NewInt(crlNumber),
		ThisUpdate:                now,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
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

// --- Schlanker RFC-6960 ASN.1 DER OCSP-Responder ---

var oidOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
var oidSHA256WithECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
var oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}

type ocspRequestASN1 struct {
	TBSRequest struct {
		Version     int `asn1:"optional,explicit,tag:0,default:0"`
		RequestList []struct {
			ReqCert ocspCertIDASN1
		}
	}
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
}

type singleResponseASN1 struct {
	CertID     ocspCertIDASN1
	CertStatus asn1.RawValue
	ThisUpdate time.Time `asn1:"generalized"`
	NextUpdate time.Time `asn1:"generalized,optional,explicit,tag:0"`
}

// HandleOCSPRequest verarbeitet eine eingehende RFC-6960 DER OCSP-Anfrage und signiert die Antwort.
// Antworten werden kurz zwischengespeichert, damit unauthentifizierte Anfragen nicht jedes Mal eine
// Signatur mit dem CA-Schlüssel auslösen; Widerrufe verwerfen den Cache (RefreshCRL).
func (s *Service) HandleOCSPRequest(caSlug string, reqDER []byte) ([]byte, error) {
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlug)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(reqDER)
	key := ca.ID + "|" + hex.EncodeToString(sum[:])
	s.cacheMu.Lock()
	if c, ok := s.ocspCache[key]; ok && time.Since(c.at) < ocspCacheTTL {
		der := c.der
		s.cacheMu.Unlock()
		return der, nil
	}
	s.cacheMu.Unlock()

	der, err := s.signOCSP(ca, reqDER)
	if err != nil {
		return nil, err
	}
	s.cacheMu.Lock()
	if len(s.ocspCache) >= ocspCacheSize {
		for k, c := range s.ocspCache {
			if time.Since(c.at) >= ocspCacheTTL {
				delete(s.ocspCache, k)
			}
		}
		if len(s.ocspCache) >= ocspCacheSize {
			s.ocspCache = make(map[string]*cachedOCSP)
		}
	}
	s.ocspCache[key] = &cachedOCSP{der: der, at: time.Now()}
	s.cacheMu.Unlock()
	return der, nil
}

func (s *Service) signOCSP(ca *store.CertificateAuthority, reqDER []byte) ([]byte, error) {
	signer, caCert, err := s.pki.OpenSubCASigner(ca)
	if err != nil {
		return nil, err
	}

	var parsedReq ocspRequestASN1
	if _, err := asn1.Unmarshal(reqDER, &parsedReq); err != nil || len(parsedReq.TBSRequest.RequestList) == 0 {
		return nil, errors.New("ungültige RFC-6960 OCSP-Anfrage")
	}

	certID := parsedReq.TBSRequest.RequestList[0].ReqCert
	serialHex := strings.ToUpper(hex.EncodeToString(certID.SerialNumber.Bytes()))

	now := time.Now().UTC()
	next := now.Add(6 * time.Hour)

	// CertStatus: [0] IMPLICIT NULL = good, [1] IMPLICIT RevokedInfo = revoked, [2] IMPLICIT NULL = unknown
	var statusRaw asn1.RawValue
	certRecord, findErr := s.repo.FindCertBySerial(ca.ID, serialHex)
	if findErr != nil {
		statusRaw = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: false, Bytes: []byte{}}
	} else if certRecord.Status == "revoked" {
		revAt := now
		if certRecord.RevokedAt != nil {
			revAt = certRecord.RevokedAt.UTC()
		}
		revTimeDER, _ := asn1.MarshalWithParams(revAt, "generalized")
		statusRaw = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: revTimeDER}
	} else {
		statusRaw = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: []byte{}}
	}

	// ResponderID byName [1] EXPLICIT Name
	respID := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: caCert.RawSubject}
	tbs := responseDataASN1{
		ResponderID: respID,
		ProducedAt:  now,
		Responses: []singleResponseASN1{
			{
				CertID:     certID,
				CertStatus: statusRaw,
				ThisUpdate: now,
				NextUpdate: next,
			},
		},
	}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(tbsDER)
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}

	sigAlg := pkix.AlgorithmIdentifier{Algorithm: oidSHA256WithECDSA}
	if caCert.PublicKeyAlgorithm == x509.RSA {
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidSHA256WithRSA}
	}

	basic := basicOCSPResponseASN1{
		TBSResponseData:    asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: sigAlg,
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
		// Keine certs: die CA signiert selbst. Ein eingebettetes Zertifikat gilt als delegierter Responder
		// und müsste von der CA signiert sein – Go-Clients (x/crypto/ocsp) lehnen die Antwort sonst ab.
	}
	basicDER, err := asn1.Marshal(basic)
	if err != nil {
		return nil, err
	}

	outer := ocspResponseASN1{
		ResponseStatus: 0, // successful
	}
	outer.ResponseBytes.ResponseType = oidOCSPBasic
	outer.ResponseBytes.Response = basicDER
	return asn1.Marshal(outer)
}
