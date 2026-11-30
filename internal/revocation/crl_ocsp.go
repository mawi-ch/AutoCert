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
}

func NewService(repo *store.Repository, pkiEngine *pki.Engine) *Service {
	return &Service{repo: repo, pki: pkiEngine}
}

// GenerateCRL erstellt für eine Issuing Sub-CA eine X.509 v2 CRL in DER, PEM, JSON und CSV.
func (s *Service) GenerateCRL(caSlugOrID string) (*CRLBundle, error) {
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlugOrID)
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
		Number:                    big.NewInt(ca.CRLNumber),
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
		"crl_number":   ca.CRLNumber,
		"this_update":  now,
		"next_update":  next,
		"revoked_list": jsonEntries,
	}, "", "  ")
	if err != nil {
		return nil, err
	}

	return &CRLBundle{
		CASlug:     ca.Slug,
		CRLNumber:  ca.CRLNumber,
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
func (s *Service) HandleOCSPRequest(caSlug string, reqDER []byte) ([]byte, error) {
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlug)
	if err != nil {
		return nil, err
	}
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
		Certs:              []asn1.RawValue{{FullBytes: caCert.Raw}},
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
