package api

import (
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
)

// handleServeCACert liefert das CA-Zertifikat für AIA (caIssuers): <slug>.crt als DER, <slug>.pem als PEM.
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
		http.Error(w, "bad ocsp request", http.StatusBadRequest)
		return
	}
	respDER, err := p.Revocation.HandleOCSPRequest(r.PathValue("caSlug"), reqDER)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(respDER)
}

func (p *Platform) handleServeOCSPGet(w http.ResponseWriter, r *http.Request) {
	reqDER, err := base64.StdEncoding.DecodeString(r.PathValue("reqB64"))
	if err != nil {
		http.Error(w, "bad base64 ocsp request", http.StatusBadRequest)
		return
	}
	respDER, err := p.Revocation.HandleOCSPRequest(r.PathValue("caSlug"), reqDER)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(respDER)
}
