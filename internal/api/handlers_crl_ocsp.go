package api

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/revocation"
)

// handleServeCACert returns the CA certificate for AIA (caIssuers): <slug>.crt as DER, <slug>.pem as PEM.
func (p *Platform) handleServeCACert(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	slug, isPEM := strings.CutSuffix(file, ".pem")
	if !isPEM {
		var ok bool
		if slug, ok = strings.CutSuffix(file, ".crt"); !ok {
			http.NotFound(w, r)
			return
		}
	}
	ca, err := p.Repo.GetCABySlugUnauthenticated(slug)
	if err != nil || ca.CertPEM == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if isPEM {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write([]byte(ca.CertPEM))
		return
	}
	block, _ := pem.Decode([]byte(ca.CertPEM))
	if block == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	_, _ = w.Write(block.Bytes)
}

func (p *Platform) handleServeCRL(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	var slug, ext string
	switch {
	case strings.HasSuffix(file, ".crl.pem"):
		slug = strings.TrimSuffix(file, ".crl.pem")
		ext = "pem"
	case strings.HasSuffix(file, ".crl.json"):
		slug = strings.TrimSuffix(file, ".crl.json")
		ext = "json"
	case strings.HasSuffix(file, ".crl.csv"):
		slug = strings.TrimSuffix(file, ".crl.csv")
		ext = "csv"
	case strings.HasSuffix(file, ".crl"):
		slug = strings.TrimSuffix(file, ".crl")
		ext = "der"
	default:
		http.NotFound(w, r)
		return
	}

	bundle, err := p.Revocation.GenerateCRL(slug)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	etag := fmt.Sprintf(`"%s-%d-%s"`, bundle.CASlug, bundle.CRLNumber, ext)
	if !bundle.ThisUpdate.IsZero() {
		w.Header().Set("Last-Modified", bundle.ThisUpdate.UTC().Format(http.TimeFormat))
	}
	if !bundle.NextUpdate.IsZero() {
		w.Header().Set("Expires", bundle.NextUpdate.UTC().Format(http.TimeFormat))
		maxAge := int(time.Until(bundle.NextUpdate).Seconds())
		if maxAge > 600 {
			maxAge = 600
		}
		if maxAge < 0 {
			maxAge = 0
		}
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, must-revalidate", maxAge))
	}
	w.Header().Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	switch ext {
	case "pem":
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(bundle.PEM)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(bundle.JSON)
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		_, _ = w.Write(bundle.CSV)
	default:
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(bundle.DER)
	}
}

func (p *Platform) handleServeOCSPPost(w http.ResponseWriter, r *http.Request) {
	reqDER, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if err != nil {
		writeOCSPDER(w, http.StatusOK, revocation.OCSPResult{DER: revocation.OCSPMalformedRequest})
		return
	}
	res, err := p.Revocation.HandleOCSPRequestWithMeta(r.PathValue("caSlug"), reqDER)
	if err != nil && len(res.DER) == 0 {
		res.DER = revocation.OCSPInternalError
	}
	writeOCSPDER(w, http.StatusOK, res)
}

func (p *Platform) handleServeOCSPGet(w http.ResponseWriter, r *http.Request) {
	caSlug := r.PathValue("caSlug")
	// Extract the raw path segment after /ocsp/<caSlug>/ so base64 '/' characters or %2F survive proxy normalization.
	raw := r.URL.RawPath
	if raw == "" {
		raw = r.URL.Path
	}
	prefix := "/ocsp/" + url.PathEscape(caSlug) + "/"
	encoded, found := strings.CutPrefix(raw, prefix)
	if !found {
		prefixAlt := "/ocsp/" + caSlug + "/"
		if encoded, found = strings.CutPrefix(raw, prefixAlt); !found {
			encoded = r.PathValue("reqB64")
		}
	}
	if unesc, uErr := url.PathUnescape(encoded); uErr == nil {
		encoded = unesc
	}
	encoded = strings.TrimSpace(strings.TrimLeft(encoded, "/"))
	encoded = strings.NewReplacer(" ", "", "\n", "", "\r", "").Replace(encoded)
	if rem := len(encoded) % 4; rem != 0 {
		encoded += strings.Repeat("=", 4-rem)
	}
	reqDER, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		writeOCSPDER(w, http.StatusOK, revocation.OCSPResult{DER: revocation.OCSPMalformedRequest})
		return
	}
	res, err := p.Revocation.HandleOCSPRequestWithMeta(caSlug, reqDER)
	if err != nil && len(res.DER) == 0 {
		res.DER = revocation.OCSPInternalError
	}
	writeOCSPDER(w, http.StatusOK, res)
}

func writeOCSPDER(w http.ResponseWriter, status int, res revocation.OCSPResult) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	if res.HasNonce || !res.Cacheable {
		w.Header().Set("Cache-Control", "no-store")
	} else {
		sum := sha1.Sum(res.DER)
		w.Header().Set("ETag", fmt.Sprintf(`"%s"`, hex.EncodeToString(sum[:8])))
		if !res.ThisUpdate.IsZero() {
			w.Header().Set("Last-Modified", res.ThisUpdate.UTC().Format(http.TimeFormat))
		}
		if !res.NextUpdate.IsZero() {
			w.Header().Set("Expires", res.NextUpdate.UTC().Format(http.TimeFormat))
			maxAge := int(time.Until(res.NextUpdate).Seconds())
			if maxAge > 300 {
				maxAge = 300
			}
			if maxAge < 0 {
				maxAge = 0
			}
			w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d, no-transform, must-revalidate", maxAge))
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(res.DER)
}
