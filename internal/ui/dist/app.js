(() => {
  const state = {
    token: sessionStorage.getItem("autocert_token") || "",
    tenantId: sessionStorage.getItem("autocert_tenant") || "",
    lang: "de",
  };

  const i18n = {
    de: {
      nav_dashboard: "Übersicht & Status",
      nav_tenants: "Mandanten (RLS)",
      nav_pki: "Interne PKI & Sub-CA",
      nav_certs: "Zertifikate (ACME & Intern)",
      nav_eab: "Interner ACME & EAB",
      nav_targets: "Zielsysteme & Agenten",
      nav_monitor: "Live-TLS-Scanner & PRTG",
      nav_audit: "Hash-Audit & Backups",
      tenant_label: "Aktiver Mandant:",
    },
    en: {
      nav_dashboard: "Overview & Health",
      nav_tenants: "Tenants (RLS)",
      nav_pki: "Internal PKI & Sub-CA",
      nav_certs: "Certificates (ACME & Internal)",
      nav_eab: "Internal ACME & EAB",
      nav_targets: "Targets & Agents",
      nav_monitor: "Live TLS Scanner & PRTG",
      nav_audit: "Hash Audit & Backups",
      tenant_label: "Active Tenant:",
    },
  };

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (state.token) headers["Authorization"] = "Bearer " + state.token;
    if (state.tenantId) headers["X-Tenant-ID"] = state.tenantId;
    const res = await fetch(path, Object.assign({}, opts, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  function flash(msg) {
    const el = document.getElementById("status-banner");
    el.textContent = msg;
    setTimeout(() => { if (el.textContent === msg) el.textContent = ""; }, 5000);
  }

  function showApp() {
    document.getElementById("login-view").classList.add("hidden");
    document.getElementById("app-view").classList.remove("hidden");
    refreshAll();
  }

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-error");
    errEl.textContent = "";
    try {
      const out = await api("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: document.getElementById("login-user").value,
          password: document.getElementById("login-pass").value,
          totp_code: document.getElementById("login-totp").value,
        }),
      });
      state.token = out.token;
      sessionStorage.setItem("autocert_token", out.token);
      showApp();
    } catch (err) {
      errEl.textContent = err.message;
    }
  });

  document.getElementById("logout-btn").addEventListener("click", () => {
    sessionStorage.clear();
    location.reload();
  });

  document.getElementById("theme-toggle").addEventListener("click", () => {
    const html = document.documentElement;
    html.dataset.theme = html.dataset.theme === "dark" ? "light" : "dark";
  });

  document.getElementById("lang-toggle").addEventListener("click", () => {
    state.lang = state.lang === "de" ? "en" : "de";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (i18n[state.lang][k]) el.textContent = i18n[state.lang][k];
    });
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
      document.getElementById("tab-" + target).classList.remove("hidden");
    });
  });

  document.getElementById("tenant-select").addEventListener("change", (e) => {
    state.tenantId = e.target.value;
    sessionStorage.setItem("autocert_tenant", state.tenantId);
    refreshTenantData();
  });

  async function refreshAll() {
    const tenants = await api("/api/v1/tenants");
    const sel = document.getElementById("tenant-select");
    sel.innerHTML = "";
    const tbody = document.querySelector("#tbl-tenants tbody");
    tbody.innerHTML = "";
    tenants.forEach((t) => {
      const opt = document.createElement("option");
      opt.value = t.id;
      opt.textContent = `${t.name} (${t.slug})`;
      sel.appendChild(opt);
      const tr = document.createElement("tr");
      tr.innerHTML = `<td><code>${t.slug}</code></td><td>${t.name}</td><td>${t.agent_update_policy}</td>`;
      tbody.appendChild(tr);
    });
    if (!state.tenantId && tenants.length > 0) {
      state.tenantId = tenants[0].id;
    }
    sel.value = state.tenantId;
    await refreshTenantData();
  }

  async function refreshTenantData() {
    if (!state.tenantId) return;
    const [sum, cas, certs, targets, audits] = await Promise.all([
      api("/api/v1/monitoring/summary"),
      api("/api/v1/pki/cas"),
      api("/api/v1/certificates"),
      api("/api/v1/targets"),
      api("/api/v1/audit"),
    ]);

    document.getElementById("kpi-valid").textContent = sum.valid_certificates;
    document.getElementById("kpi-warn").textContent = sum.expiring_warning;
    document.getElementById("kpi-crit").textContent = sum.expiring_critical + sum.unhealthy_targets;
    document.getElementById("kpi-inc").textContent = sum.open_incidents;

    const caBody = document.querySelector("#tbl-cas tbody");
    caBody.innerHTML = "";
    cas.forEach((ca) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td><code>${ca.slug}</code><br/><small>${ca.id}</small></td><td>${ca.ca_type}</td><td>${ca.common_name}</td><td><span class="badge ok">${ca.status}</span></td><td><code>/crl/${ca.slug}.crl</code> | <code>/ocsp/${ca.slug}</code></td>`;
      caBody.appendChild(tr);
    });

    const certBody = document.querySelector("#tbl-certs tbody");
    certBody.innerHTML = "";
    certs.forEach((c) => {
      const tr = document.createElement("tr");
      const badgeCls = c.status === "revoked" ? "crit" : "ok";
      tr.innerHTML = `<td>${c.name}<br/><small><code>${c.id}</code></small></td><td><code>${c.common_name}</code></td><td>${c.profile}</td><td><code>${(c.serial_number || "").slice(0, 14)}…</code></td><td>${(c.not_after || "").slice(0, 10)}</td><td><span class="badge ${badgeCls}">${c.status}</span></td><td><button class="btn secondary" data-revoke="${c.id}">Widerrufen</button></td>`;
      certBody.appendChild(tr);
    });
    certBody.querySelectorAll("[data-revoke]").forEach((b) => {
      b.addEventListener("click", async () => {
        await api(`/api/v1/certificates/${b.getAttribute("data-revoke")}/revoke`, { method: "POST", body: JSON.stringify({ reason: 1 }) });
        flash("Zertifikat widerrufen & Sperrliste (CRL) aktualisiert.");
        refreshTenantData();
      });
    });

    const tgBody = document.querySelector("#tbl-targets tbody");
    tgBody.innerHTML = "";
    targets.forEach((tg) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${tg.name}</td><td><code>${tg.connector_type}</code></td><td>${tg.execution_mode}</td><td>${tg.last_deploy_status || "ready"}</td><td><button class="btn" data-deploy="${tg.id}">Jetzt ausrollen</button></td>`;
      tgBody.appendChild(tr);
    });
    tgBody.querySelectorAll("[data-deploy]").forEach((b) => {
      b.addEventListener("click", async () => {
        const res = await api(`/api/v1/targets/${b.getAttribute("data-deploy")}/deploy`, { method: "POST" });
        flash(res.message || "Deployment ausgeführt.");
        refreshTenantData();
      });
    });

    const auBody = document.querySelector("#tbl-audit tbody");
    auBody.innerHTML = "";
    audits.forEach((a) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${a.seq}</td><td>${(a.occurred_at || "").slice(0, 19)}</td><td>${a.actor}</td><td><code>${a.action}</code></td><td>${a.resource_type}:${(a.resource_id || "").slice(0, 8)}</td><td><code>${(a.entry_hash || "").slice(0, 18)}…</code></td>`;
      auBody.appendChild(tr);
    });
  }

  document.getElementById("form-tenant").addEventListener("submit", async (e) => {
    e.preventDefault();
    await api("/api/v1/tenants", {
      method: "POST",
      body: JSON.stringify({
        slug: document.getElementById("t-slug").value,
        name: document.getElementById("t-name").value,
        contact_email: document.getElementById("t-email").value,
      }),
    });
    flash("Mandant mit isoliertem AES-256 DEK angelegt.");
    refreshAll();
  });

  document.getElementById("form-rootca").addEventListener("submit", async (e) => {
    e.preventDefault();
    await api("/api/v1/pki/root-ca", {
      method: "POST",
      body: JSON.stringify({
        slug: document.getElementById("rca-slug").value,
        common_name: document.getElementById("rca-cn").value,
        organization: document.getElementById("rca-org").value,
        key_algorithm: document.getElementById("rca-alg").value,
        root_passphrase: document.getElementById("rca-pass").value,
        validity_years: 15,
      }),
    });
    flash("Root-CA erzeugt und Offline-at-Rest gesperrt.");
    refreshTenantData();
  });

  document.getElementById("form-subca").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = await api("/api/v1/pki/sub-ca", {
      method: "POST",
      body: JSON.stringify({
        root_ca_id: document.getElementById("sca-parent").value,
        root_passphrase: document.getElementById("sca-pass").value,
        slug: document.getElementById("sca-slug").value,
        common_name: document.getElementById("sca-cn").value,
        organization: "AutoCert Enterprise",
        key_algorithm: "ECDSA-P256",
        validity_years: 5,
      }),
    });
    flash(out.csr_pem ? "Externer Sub-CA CSR erzeugt." : "Issuing Sub-CA aktiv signiert.");
    refreshTenantData();
  });

  document.getElementById("form-cert").addEventListener("submit", async (e) => {
    e.preventDefault();
    const sans = document.getElementById("c-sans").value.split(",").map((s) => s.trim()).filter(Boolean);
    await api("/api/v1/certificates/internal", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("c-name").value,
        sub_ca_id: document.getElementById("c-caid").value,
        profile: document.getElementById("c-profile").value,
        common_name: document.getElementById("c-cn").value,
        san_dns: sans,
        key_algorithm: "ECDSA-P256",
        validity_days: parseInt(document.getElementById("c-days").value, 10) || 90,
      }),
    });
    flash("Zertifikat erfolgreich ausgestellt.");
    refreshTenantData();
  });

  document.getElementById("form-eab").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = await api("/api/v1/acme/eab", {
      method: "POST",
      body: JSON.stringify({
        sub_ca_id: document.getElementById("eab-ca").value,
        description: document.getElementById("eab-desc").value,
        allowed_domains: document.getElementById("eab-domains").value.split(",").map((s) => s.trim()).filter(Boolean),
        allowed_cidrs: document.getElementById("eab-cidrs").value.split(",").map((s) => s.trim()).filter(Boolean),
        allow_preauthorized: true,
      }),
    });
    document.getElementById("eab-snippet").textContent =
`# ACME Directory URL (Port 8444):
${out.directory_url}

# EAB Key ID (KID): ${out.kid}
# EAB HMAC Key:     ${out.hmac_key}

# Linux / Synology / certbot:
certbot certonly --standalone --server "${out.directory_url}" \\
  --eab-kid "${out.kid}" --eab-hmac-key "${out.hmac_key}" -d ${out.allowed_domains[0]}

# Windows (win-acme / wacs.exe):
wacs.exe --baseuri "${out.directory_url}" --eab-key-identifier "${out.kid}" --eab-key "${out.hmac_key}" --target manual --host ${out.allowed_domains[0]}`;
  });

  document.getElementById("form-target").addEventListener("submit", async (e) => {
    e.preventDefault();
    await api("/api/v1/targets", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("tg-name").value,
        connector_type: document.getElementById("tg-type").value,
        execution_mode: document.getElementById("tg-mode").value,
        assigned_cert_id: document.getElementById("tg-cert").value,
        config: JSON.parse(document.getElementById("tg-cfg").value || "{}"),
        credentials: JSON.parse(document.getElementById("tg-creds").value || "{}"),
      }),
    });
    flash("Zielsystem verschlüsselt gespeichert.");
    refreshTenantData();
  });

  document.getElementById("form-probe").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = await api("/api/v1/monitoring/probe", {
      method: "POST",
      body: JSON.stringify({
        host: document.getElementById("pr-host").value,
        port: parseInt(document.getElementById("pr-port").value, 10),
        protocol: document.getElementById("pr-proto").value,
        expected_thumbprint: document.getElementById("pr-expected").value,
      }),
    });
    document.getElementById("probe-result").textContent = JSON.stringify(out, null, 2);
  });

  document.getElementById("btn-verify-audit").addEventListener("click", async () => {
    const out = await api("/api/v1/audit/verify");
    document.getElementById("audit-verify-msg").textContent =
      out.valid ? `✅ Integrität bestätigt: ${out.verified_entries} verkettete SHA-256 Einträge unverändert.` : `❌ WARNUNG: Manipulation erkannt!`;
  });

  if (state.token) {
    showApp();
  }
})();
