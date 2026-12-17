package acmeserver

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// ACME Renewal Information (RFC 9773) for certificates of a sub-CA. The public proxy does not offer it: there the
// upstream CA decides the window.

// ariRetryAfter is how long clients wait before polling renewalInfo again (RFC 9773 §4.3).
const ariRetryAfter = 6 * time.Hour

// findARICert resolves an RFC 9773 §4.1 certificate identifier (base64url AKI "." base64url serial) to a certificate
// issued by the source's sub-CA. The AKI must match the sub-CA's key, so identifiers of other CAs never match.
func (s *Server) findARICert(src *acmeSource, certID string) (*store.Certificate, bool) {
	akiB64, serialB64, ok := strings.Cut(certID, ".")
	if !ok || src.proxy {
		return nil, false
	}
	aki, err1 := base64.RawURLEncoding.DecodeString(akiB64)
	serial, err2 := base64.RawURLEncoding.DecodeString(serialB64)
	if err1 != nil || err2 != nil || len(aki) == 0 || len(serial) == 0 {
		return nil, false
	}
	ca, err := s.repo.GetCA(store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}, src.id)
	if err != nil {
		return nil, false
	}
	caCert, err := pki.ParseCertPEM(ca.CertPEM)
	if err != nil || !bytes.Equal(caCert.SubjectKeyId, aki) {
		return nil, false
	}
	serialHex := strings.ToUpper(hex.EncodeToString(new(big.Int).SetBytes(serial).Bytes()))
	c, err := s.repo.FindCertBySerial(src.id, serialHex)
	return c, err == nil
}

// suggestedWindow follows the usual practice of renewing after two thirds of the lifetime. A revoked certificate
// gets a window in the past, which asks the client to replace it immediately (RFC 9773 §4.2).
func suggestedWindow(c *store.Certificate, now time.Time) (start, end time.Time) {
	if c.Status == "revoked" {
		return now.Add(-2 * time.Hour), now.Add(-time.Hour)
	}
	life := c.NotAfter.Sub(c.NotBefore)
	return c.NotBefore.Add(life * 2 / 3), c.NotBefore.Add(life * 5 / 6)
}

// handleRenewalInfo answers GET {renewalInfo}/{certID} (RFC 9773 §4.1, unauthenticated like the directory).
func (s *Server) handleRenewalInfo(w http.ResponseWriter, r *http.Request, src *acmeSource, certID string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeACMEError(w, http.StatusMethodNotAllowed, "malformed", "renewalInfo requires GET")
		return
	}
	c, ok := s.findARICert(src, certID)
	if !ok {
		writeACMEError(w, http.StatusNotFound, "malformed", "unknown certificate identifier")
		return
	}
	start, end := suggestedWindow(c, s.now().UTC())
	w.Header().Set("Retry-After", strconv.Itoa(int(ariRetryAfter.Seconds())))
	writeJSON(w, http.StatusOK, map[string]any{
		"suggestedWindow": map[string]string{"start": start.Format(time.RFC3339), "end": end.Format(time.RFC3339)},
	})
}

// checkReplaces validates the replaces field of a newOrder (RFC 9773 §5): it must name a certificate of this sub-CA
// that is not replaced yet and shares an identifier with the order. Returns the replaced certificate's ID.
func (s *Server) checkReplaces(src *acmeSource, certID string, idents []acmeIdentifier) (string, *acmeErr) {
	if certID == "" || src.proxy {
		return "", nil
	}
	c, ok := s.findARICert(src, certID)
	if !ok {
		return "", newErr(http.StatusBadRequest, "malformed", "replaces does not identify a certificate of this CA")
	}
	if c.RenewedByID != "" {
		return "", newErr(http.StatusConflict, "alreadyReplaced", "the certificate has already been replaced")
	}
	for _, id := range idents {
		if id.Value == c.CommonName || slices.Contains(c.SANDNS, id.Value) {
			return c.ID, nil
		}
	}
	return "", newErr(http.StatusBadRequest, "malformed", "the replaced certificate shares no identifier with the order")
}

// linkReplacement records that issued replaces oldID, so the old certificate leaves expiry alerting and both share one
// timeline. A certificate already replaced by another order keeps its first successor.
func (s *Server) linkReplacement(oldID string, issued *store.Certificate) {
	scope := store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}
	old, err := s.repo.GetCertificate(scope, oldID)
	if err != nil || old.RenewedByID != "" {
		return
	}
	issued.ReplacesCertID = old.ID
	if s.repo.SaveCertificate(scope, issued) != nil {
		return
	}
	old.RenewedByID = issued.ID
	if old.Status != "revoked" {
		old.Status = "renewed"
	}
	_ = s.repo.SaveCertificate(scope, old)
	s.repo.RecordCertEvent(issued.TenantID, issued.ID, "renewed", map[string]string{
		"serial": issued.SerialNumber, "not_after": issued.NotAfter.UTC().Format("2006-01-02"), "by": "acme-client",
	})
}
