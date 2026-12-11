package acmeserver

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// CEPCESHandler implements the modular Windows CA listener (:8445) with native
// MS-XCEP (Certificate Enrollment Policy) and MS-WSTEP (Certificate Enrollment Service)
// plus the GPO PowerShell/agent JSON endpoint.
type CEPCESHandler struct {
	repo         *store.Repository
	pki          *pki.Engine
	auth         *auth.Manager
	bruteforce   *auth.BruteforceGuard
	audit        *audit.Logger
	winCABaseURL string
}

func NewCEPCESHandler(winCABaseURL string, repo *store.Repository, pkiEng *pki.Engine, authMgr *auth.Manager, auditLog *audit.Logger) *CEPCESHandler {
	return &CEPCESHandler{
		winCABaseURL: strings.TrimRight(winCABaseURL, "/"),
		repo:         repo,
		pki:          pkiEng,
		auth:         authMgr,
		audit:        auditLog,
	}
}

// SetBruteforceGuard attaches a shared brute-force limiter to the Windows CA endpoints.
func (h *CEPCESHandler) SetBruteforceGuard(bf *auth.BruteforceGuard) {
	h.bruteforce = bf
}

func (h *CEPCESHandler) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP", h.withModuleEnabled(h.handleCEP))
	mux.HandleFunc("POST /ADPolicyProvider_CES_UsernamePassword/service.svc/CES", h.withModuleEnabled(h.handleCES))
	mux.HandleFunc("POST /ad-enroll/v1/gpo-enroll", h.withModuleEnabled(h.handleGPOJSONEnroll))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "ok",
			"listener":       "winca-8445",
			"win_ca_enabled": h.repo.IsWinCAEnabled(),
		})
	})
	return mux
}

func (h *CEPCESHandler) withModuleEnabled(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.repo.IsWinCAEnabled() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "The Windows CA / AD auto-enrollment module is disabled globally (AUTOCERT_WINCA_ENABLED=false)",
			})
			return
		}
		next(w, r)
	}
}

func (h *CEPCESHandler) authenticateWinCARequest(ctx context.Context, r *http.Request, soapUser, soapPass string) (ok, isProvisioner bool, authUser string, adID *auth.ADIdentity) {
	user := strings.TrimSpace(soapUser)
	pass := soapPass
	if user == "" {
		if u, p, hasBasic := r.BasicAuth(); hasBasic {
			user, pass = strings.TrimSpace(u), p
		}
	}
	if user == "" || pass == "" {
		return false, false, "", nil
	}

	ip := auth.ExtractRemoteIP(r).String()
	if h.bruteforce != nil && h.bruteforce.IsBlocked(ip, user) {
		return false, false, user, nil
	}

	// 1. Check the configured GPO/CEP provisioner
	adCfg := h.repo.GetADEnrollmentConfig()
	if adCfg != nil && adCfg.ProvisionerUser != "" && strings.EqualFold(user, adCfg.ProvisionerUser) && adCfg.ProvisionerPassHash != "" {
		if acrypto.VerifyPassword(pass, adCfg.ProvisionerPassHash) {
			if h.bruteforce != nil {
				h.bruteforce.RecordSuccess(ip, user)
			}
			return true, true, user, nil
		}
	}

	// 2. Check the Active Directory LDAPS bind if AD SSO is configured
	sso := h.repo.GetSSOConfig()
	if sso != nil && sso.ADEnabled && sso.ADLDAPSHostPort != "" && h.auth != nil {
		upn := user
		if !strings.Contains(upn, "@") && sso.ADDomainSuffix != "" {
			upn += sso.ADDomainSuffix
		}
		host, _, _ := net.SplitHostPort(sso.ADLDAPSHostPort)
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			InsecureSkipVerify: sso.ADInsecureSkipTLS,
		}
		if identity, err := h.auth.AuthenticateADLDAPSWithIdentity(ctx, sso.ADLDAPSHostPort, upn, pass, tlsCfg); err == nil {
			if h.bruteforce != nil {
				h.bruteforce.RecordSuccess(ip, user)
			}
			return true, false, user, identity
		}
	}
	if h.bruteforce != nil {
		h.bruteforce.RecordFailure(ip, user)
	}
	return false, false, user, nil
}

func validateWinCATemplateAndExt(adCfg *store.ADEnrollmentConfig, tplName, objectSID, upn string, isProvisioner bool, adID *auth.ADIdentity) (effSID, effUPN, effMail string, strict bool, err error) {
	switch strings.ToLower(strings.TrimSpace(tplName)) {
	case "ad_domain_controller", "autocert-domaincontroller":
		if !adCfg.AllowDCTemplate || !isProvisioner {
			return "", "", "", false, errors.New("domain controller template is disabled or requires provisioner credentials")
		}
	case "ad_user", "autocert-user":
		if !adCfg.AllowUserTemplate {
			return "", "", "", false, errors.New("user certificate template is disabled")
		}
		if isProvisioner {
			return "", "", "", false, errors.New("user certificate template requires direct AD user authentication, not shared provisioner credentials")
		}
	case "", "ad_computer", "autocert-computer":
		if !adCfg.AllowComputerTemplate || !isProvisioner {
			return "", "", "", false, errors.New("computer certificate template is disabled or requires provisioner credentials")
		}
	default:
		return "", "", "", false, fmt.Errorf("certificate template %q is not allowed", tplName)
	}

	if !isProvisioner {
		if strings.TrimSpace(objectSID) != "" || strings.TrimSpace(upn) != "" {
			return "", "", "", false, errors.New("caller-supplied ObjectSID or UPN requires provisioner authentication")
		}
		// ESC1 protection: strictly bind user certificates to the authenticated AD directory identity.
		if adID == nil {
			return "", "", "", false, errors.New("AD user identity could not be verified")
		}
		effUPN = adID.UPN
		effMail = adID.Mail
		if adCfg.EmbedSIDExtension {
			if strings.TrimSpace(adID.ObjectSID) == "" {
				return "", "", "", false, errors.New("AD user ObjectSID could not be verified via LDAPS (EmbedSIDExtension is enabled)")
			}
			effSID = adID.ObjectSID
		}
		return effSID, effUPN, effMail, true, nil
	}
	if !adCfg.EmbedSIDExtension {
		return "", upn, "", false, nil
	}
	return objectSID, upn, "", false, nil
}

// handleCEP answers MS-XCEP GetPolicies SOAP requests from Windows auto-enrollment clients.
func (h *CEPCESHandler) handleCEP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	user, pass := extractWSSecurityUsernameToken(string(body))
	if ok, _, _, _ := h.authenticateWinCARequest(r.Context(), r, user, pass); !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="AutoCert"`)
		http.Error(w, "Unauthorized (WS-Security UsernameToken required)", http.StatusUnauthorized)
		return
	}

	adCfg := h.repo.GetADEnrollmentConfig()
	if adCfg.IssuingCAID == "" {
		http.Error(w, "No issuing sub-CA configured for Windows auto-enrollment", http.StatusServiceUnavailable)
		return
	}

	cesURI := h.winCABaseURL + "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES"
	var policiesXML strings.Builder
	addPolicy := func(oid, name string) {
		policiesXML.WriteString(fmt.Sprintf(`
          <policy>
            <policyOIDReference>%s</policyOIDReference>
            <cAs><cAReference>0</cAReference></cAs>
            <attributes>
              <commonName>%s</commonName>
              <policySchema>3</policySchema>
              <certificateValidity>
                <validityPeriodSeconds>%d</validityPeriodSeconds>
                <renewalPeriodSeconds>%d</renewalPeriodSeconds>
              </certificateValidity>
              <permission><enroll>true</enroll><autoEnroll>true</autoEnroll></permission>
            </attributes>
          </policy>`, oid, name, adCfg.ValidityDays*86400, (adCfg.ValidityDays*86400)/5))
	}
	if adCfg.AllowComputerTemplate {
		addPolicy("1.3.6.1.4.1.311.21.8.100.1", "AutoCert-Computer")
	}
	if adCfg.AllowUserTemplate {
		addPolicy("1.3.6.1.4.1.311.21.8.100.2", "AutoCert-User")
	}
	if adCfg.AllowDCTemplate {
		addPolicy("1.3.6.1.4.1.311.21.8.100.3", "AutoCert-DomainController")
	}

	resp := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse</a:Action>
  </s:Header>
  <s:Body>
    <GetPoliciesResponse xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">
      <response>
        <policyID>{autocert-xcep-policy-1}</policyID>
        <policyFriendlyName>AutoCert AD Auto-Enrollment</policyFriendlyName>
        <nextUpdateHours>8</nextUpdateHours>
        <policies>%s
        </policies>
      </response>
      <cAs>
        <cA>
          <uris>
            <cAURI>
              <clientAuthentication>2</clientAuthentication>
              <uri>%s</uri>
              <priority>1</priority>
              <renewalOnly>false</renewalOnly>
            </cAURI>
          </uris>
          <cAReferenceID>0</cAReferenceID>
        </cA>
      </cAs>
    </GetPoliciesResponse>
  </s:Body>
</s:Envelope>`, policiesXML.String(), cesURI)

	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(resp))
}

// handleCES answers MS-WSTEP RequestSecurityToken (PKCS#10 CSR -> signed X.509 certificate).
func (h *CEPCESHandler) handleCES(w http.ResponseWriter, r *http.Request) {
	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	body := string(bodyBytes)
	user, pass := extractWSSecurityUsernameToken(body)
	ok, isProvisioner, authUser, adID := h.authenticateWinCARequest(r.Context(), r, user, pass)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="AutoCert"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	adCfg := h.repo.GetADEnrollmentConfig()
	if adCfg.IssuingCAID == "" {
		http.Error(w, "No issuing sub-CA configured for Windows auto-enrollment", http.StatusServiceUnavailable)
		return
	}

	csrB64 := extractXMLTagValue(body, "BinarySecurityToken")
	if csrB64 == "" {
		http.Error(w, "Missing PKCS#10 BinarySecurityToken in the WSTEP request", http.StatusBadRequest)
		return
	}
	csrDER, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimSpace(csrB64), "\n", ""))
	if err != nil {
		http.Error(w, "Invalid base64 BinarySecurityToken", http.StatusBadRequest)
		return
	}

	tplName := extractXMLTagValue(body, "CertificateTemplate")
	if tplName == "" {
		tplName = "AutoCert-Computer"
	}
	objectSID := extractXMLTagValue(body, "ObjectSID")
	upn := extractXMLTagValue(body, "UserPrincipalName")

	effectiveSID, effUPN, effMail, strict, vErr := validateWinCATemplateAndExt(adCfg, tplName, objectSID, upn, isProvisioner, adID)
	if vErr != nil {
		http.Error(w, vErr.Error(), http.StatusForbidden)
		return
	}

	scope := store.AccessScope{IsSuperAdmin: true, TenantID: adCfg.TenantID, Actor: "wstep:" + authUser}
	certRec, certDER, err := h.pki.SignADTemplateCSRStrict(scope, adCfg.IssuingCAID, tplName, string(csrDER), effectiveSID, effUPN, effMail, adCfg.ValidityDays, strict)
	if err != nil {
		http.Error(w, "Certificate signing failed: "+err.Error(), http.StatusBadRequest)
		return
	}

	h.audit.Record(certRec.TenantID, "wstep:"+authUser, r.RemoteAddr, "ad.cert_enrolled_wstep", "certificate", certRec.ID, map[string]string{
		"cn":       certRec.CommonName,
		"template": tplName,
	})
	h.repo.SyncAudit()

	certB64 := base64.StdEncoding.EncodeToString(certDER)
	resp := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep</a:Action>
  </s:Header>
  <s:Body>
    <wst:RequestSecurityTokenResponseCollection>
      <wst:RequestSecurityTokenResponse>
        <wst:TokenType>http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3</wst:TokenType>
        <wst:RequestedSecurityToken>
          <wsse:BinarySecurityToken ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">%s</wsse:BinarySecurityToken>
        </wst:RequestedSecurityToken>
        <RequestID xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">%s</RequestID>
      </wst:RequestSecurityTokenResponse>
    </wst:RequestSecurityTokenResponseCollection>
  </s:Body>
</s:Envelope>`, certB64, certRec.SerialNumber)

	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(resp))
}

func (h *CEPCESHandler) handleGPOJSONEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username  string `json:"username"`
		Password  string `json:"password"`
		Template  string `json:"template"`
		CSRPEM    string `json:"csr_pem"`
		ObjectSID string `json:"object_sid"`
		UPN       string `json:"upn"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON format", http.StatusBadRequest)
		return
	}
	ok, isProvisioner, authUser, adID := h.authenticateWinCARequest(r.Context(), r, req.Username, req.Password)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="AutoCert"`)
		http.Error(w, "Authentication failed", http.StatusUnauthorized)
		return
	}
	adCfg := h.repo.GetADEnrollmentConfig()
	if adCfg.IssuingCAID == "" {
		http.Error(w, "No issuing sub-CA configured for Windows auto-enrollment", http.StatusServiceUnavailable)
		return
	}
	effectiveSID, effUPN, effMail, strict, vErr := validateWinCATemplateAndExt(adCfg, req.Template, req.ObjectSID, req.UPN, isProvisioner, adID)
	if vErr != nil {
		http.Error(w, vErr.Error(), http.StatusForbidden)
		return
	}
	scope := store.AccessScope{IsSuperAdmin: true, TenantID: adCfg.TenantID, Actor: "gpo:" + authUser}
	certRec, _, err := h.pki.SignADTemplateCSRStrict(scope, adCfg.IssuingCAID, req.Template, req.CSRPEM, effectiveSID, effUPN, effMail, adCfg.ValidityDays, strict)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.audit.Record(certRec.TenantID, "gpo:"+authUser, r.RemoteAddr, "ad.cert_enrolled_gpo", "certificate", certRec.ID, map[string]string{
		"cn":       certRec.CommonName,
		"template": req.Template,
	})
	h.repo.SyncAudit()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":                certRec.ID,
		"common_name":       certRec.CommonName,
		"thumbprint_sha256": certRec.ThumbprintSHA256,
		"thumbprint_sha1":   certRec.ThumbprintSHA1,
		"cert_pem":          certRec.CertPEM,
		"chain_pem":         certRec.ChainPEM,
		"not_after":         certRec.NotAfter,
	})
}

// extractWSSecurityUsernameToken extracts Username and Password strictly from <Envelope>/<Header>/<Security>/<UsernameToken>.
func extractWSSecurityUsernameToken(xmlBody string) (string, string) {
	dec := xml.NewDecoder(strings.NewReader(xmlBody))
	var stack []string
	var user, pass string
	inWSSEPath := func() bool {
		// Expect at least Header -> Security -> UsernameToken in the ancestor stack.
		idx := -1
		for i, el := range stack {
			if strings.EqualFold(el, "Header") {
				idx = i
				break
			}
		}
		if idx < 0 || idx+2 >= len(stack) {
			return false
		}
		for i := idx + 1; i < len(stack)-1; i++ {
			if strings.EqualFold(stack[i], "Security") && strings.EqualFold(stack[i+1], "UsernameToken") {
				return true
			}
		}
		return false
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return user, pass
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if inWSSEPath() && strings.EqualFold(t.Name.Local, "Username") && user == "" {
				var v string
				if dec.DecodeElement(&v, &t) == nil {
					user = strings.TrimSpace(v)
				}
				continue
			}
			if inWSSEPath() && strings.EqualFold(t.Name.Local, "Password") && pass == "" {
				var v string
				if dec.DecodeElement(&v, &t) == nil {
					pass = strings.TrimSpace(v)
				}
				continue
			}
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func extractXMLTagValue(xmlBody, localTag string) string {
	dec := xml.NewDecoder(strings.NewReader(xmlBody))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && strings.EqualFold(se.Name.Local, localTag) {
			var val string
			if err := dec.DecodeElement(&val, &se); err == nil {
				return strings.TrimSpace(val)
			}
		}
	}
}
