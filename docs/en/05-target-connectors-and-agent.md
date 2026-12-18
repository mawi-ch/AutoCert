# 05 – Target Connectors, Windows/Linux Agent & Site Relay

> **Where in the UI:** You connect systems under *Systems* and register agents under *Systems › Agents* (program for Windows and Linux, install script, mTLS client certificate). Built in are SSH (NGINX, Apache, HAProxy), WinRM, webhook and the agent; firewalls, load balancers and cloud services come as extension modules (chapter 8).

## 1. Overview of the Distribution Models

How the three models fit into the network (segments, branch offices, firewall rules) and when a standard ACME client is the better choice is shown by the network map in chapter 1.

```diagram deploy-modes
direct:       AutoCert --(API/SSH/WinRM)--> system
site_relay:   agent in another network --(:8446 mTLS, outbound)--> AutoCert;  agent --(API/SSH/WinRM)--> systems in the LAN
agent_local:  agent on the server --(:8446 mTLS, outbound)--> AutoCert;  agent installs locally
```

1. **`direct` (agentless push):** AutoCert installs the certificate directly via HTTPS REST API or SSH (ideal for appliances in the same network/VPN).
2. **`site_relay` (another network – segment, branch office, partner or customer network – even without VPN and without inbound firewall ports):** A single `autocert-agent` in that network connects **outbound only** via HTTPS/mTLS to port `8446` (agent listener, client certificate mandatory) and executes all connectors and modules (e.g. FortiGate, NetScaler, NGINX/Apache) and AD CRL updates locally in the LAN.
3. **`agent_local` (tier-0/tier-1 protection):** The `autocert-agent` runs locally as a Windows service on domain controllers, Exchange, NPS or RDS servers. **AutoCert stores no domain admin credentials whatsoever!**

**Connecting a new system:** *Systems › Connect a system* (or *New* at the top right) guides you through five steps: system type and template, connection path (direct, site relay or agent on the server – a new agent can be registered on the way, and the flow shows when it reports in), settings, certificate and finally saving with a test run. A diagram shows the path between AutoCert and the system at every step.

**Editing a system:** The pencil in the system list opens the same steps with the stored values (same permission as connecting, `certs:export_key`). The type stays fixed; the certificate assignment stays in the list. Credentials are never shown: empty fields keep the stored value, filled ones replace it. When the connection path, agent, settings or credentials change, AutoCert resets the rollout status so the next run rolls the certificate out again. The audit entry `target.updated` names which credentials were replaced (field names only).

**Agent authentication & lifecycle:** When creating an agent you must pick an issuing CA – AutoCert issues a dedicated mTLS client certificate. On port `8446` every call is checked: certificate chain against active (non-revoked) tenant CAs (EKU `clientAuth`), revocation status and binding of the certificate fingerprint to the agent ID in the URL. Agents renew their mTLS certificate automatically before expiry (< 30 days left) via `POST /agent/v1/{agentID}/renew` with seamless hot-reload (old cert automatically marked `superseded` on handover). Agents missing heartbeats > 10 minutes are flagged offline and alerted. The agent list shows per agent the last contact, the expiry of the mTLS certificate (yellow below 30 days, which means the automatic renewal failed), open and failed jobs, and a hint when the agent runs another version than the server; deleting an agent revokes its mTLS certificates and scrubs pending jobs. Site-relay agents also support `--mode` (`all`/`local`/`relay`), `--allowed-relay-cidrs`, `--check`, environment HTTP proxies, and remote `tls_probe` checks. Job payloads (private key, credentials) are sealed at rest, decrypted only on delivery and deleted after acknowledgement; jobs that are never fetched expire after 24 h.

---

<a id="agent"></a>

## 2. What the Agent Can Do

The agent asks for jobs every 20 seconds (`--interval`) over an outbound mTLS connection, runs them and reports the result. It has no logic of its own about when something happens – AutoCert decides that.

```diagram agent-cycle
1. Register   Systems › Agents: AutoCert issues a client certificate (bound to the agent ID)
2. Poll       agent -> AutoCert :8446 (mTLS, outbound): "any jobs?"  + heartbeat
3. Run        decrypt the job and run it locally or in the LAN
4. Report     agent -> AutoCert: result; AutoCert deletes the payload, writes audit and status
```

| Task | Job | Mode | More |
| :--- | :--- | :--- | :--- |
| Install a certificate on its own server (DC, Exchange, NPS, RDS, IIS, IIS CCS, Linux files with test and rollback) | `deploy_cert` | local | section 4 |
| Deploy a certificate to systems in the LAN (SSH, WinRM, extension modules such as FortiGate or NetScaler) | `deploy_cert` | relay | section 1, chapter 8 |
| Publish a revocation list in the customer network (AD LDAP CDP, SMB share, SFTP …) | `publish_crl` | relay | chapter 4 |
| DNS-01 via a Windows DNS server (set and remove TXT) | `dns_txt` | both | chapter 3 |
| Check TLS endpoints in the local network (expiry, fingerprint) | `tls_probe` | relay | chapter 6 |
| Read IIS sites and HTTPS bindings (selection when connecting) | `iis_sites` | local | section 4 |
| Install a signed update (SHA-256 + Ed25519, `--self-test`) | `agent_update` | both | see below |

**Limiting the mode:** `--mode all` (default) allows everything; `--mode local` rejects relay jobs (`site_relay`, modules, revocation lists, probes), `--mode relay` rejects local installations. `--allowed-relay-cidrs 10.20.0.0/16,10.30.5.0/24` additionally limits which addresses a relay agent may reach – also after DNS resolution. A proxy is set with `HTTPS_PROXY`.

**Security:** Every job is stored encrypted, decrypted only when it is fetched and deleted after the acknowledgement; jobs that are never fetched expire after 24 hours. Reload commands on Linux only come from a fixed list of allowed commands.

**Updates:** AutoCert updates agents to its own server version.

- *Source:* Only the release pipeline on GitHub signs the agent programs (Ed25519, file `agent-release.json`). The server downloads the programs of its own version from GitHub, or a super admin imports them offline (*Administration › System › Security & backup › Agent updates*). The server never offers another version.
- *Checks:* Server and agent check checksum and signature; the agent uses the public key built into its program. A compromised AutoCert server therefore cannot bring foreign code onto your servers. The agent downloads the program only from its own server over its mTLS connection, rejects older versions, first starts the new program with `--self-test` and keeps the old one as `.prev`.
- *When:* per tenant under *Systems › Agents › Agent updates*. **Manual** (default): button "Update" per agent or "Update all". **Automatic in a maintenance window:** start (server time) and duration; the server updates one agent after the other and retries a failed agent only in the next window. If the release is missing, it fetches it from GitHub itself during the window (outbound `github.com:443`, see firewall matrix).
- *Flow:* After the swap the agent exits; the Windows service or systemd restarts it with the new version. The update counts as done only when the agent reports the new version – otherwise the agent list shows "failed" with the reason after 20 minutes.
- AutoCert never updates *containers*: new image, restart the container.
- *Agents up to 0.9.13* do not know the release key yet: reinstall them once (run `install-agent.ps1`/`.sh` again); after that, updates run automatically.

**Troubleshooting:**
- `autocert-agent --check` (with the same parameters as the service) checks the certificate and the connection and exits.
- Log: Windows `C:\ProgramData\AutoCert\agent.log`, Linux `journalctl -u autocert-agent`, container `docker compose logs`.
- Status **"No connection"** (no heartbeat for 10 minutes): check the firewall to `:8446`, the IP allowlist of the agent port and the expiry of the client certificate.
- TLS error "unknown authority" after changing the server certificate: the agent needs a new `ca.crt` (section 4).
- Job rejected with "local-only mode" or "relay-only mode": `--mode` does not match the connection path of the system.

---

<a id="connectors"></a>

## 3. Configuration & Minimal Permissions of the Connectors

### Firewalls, load balancers, hypervisors, storage and cloud (modules)
FortiGate, FortiMail, FortiPAM, Citrix NetScaler, Palo Alto PAN-OS, Sophos SFOS, Kemp, F5, Synology, Proxmox VE/PBS, vCenter, OPNsense, pfSense, Cisco FMC, TrueNAS, VMware NSX, Kubernetes, HashiCorp Vault, AWS ACM, Azure Key Vault and Cloudflare are **extension modules** (chapter 8). They ship signed with AutoCert and appear when you connect a system once a superadmin has activated them under *Administration › Extension modules*. The module README describes the fields and the minimal permissions. Modules run directly, through a site-relay agent or a local agent.

- **Minimal permissions:** Create a dedicated API account or token for AutoCert, limited to certificate management and – where possible – restricted by trusted hosts to the address of AutoCert or the site-relay agent.
- **System missing?** Check the module catalog or write your own module (chapter 8).

### NGINX & Apache (`ssh_nginx` / `ssh_apache`)
- Transfers certificate & key natively over `golang.org/x/crypto/ssh` (works inside the distroless container without an external `ssh` binary) atomically with file mode `0600` (optionally pinned via `host_key_fingerprint`), checks beforehand with `sudo nginx -t` or `sudo apachectl configtest` and automatically rolls back to the previous certificate if the configuration is faulty!
- **Configuration:** `{"host": "10.0.20.15", "port": 22, "user": "autocert", "fullchain_path": "/etc/nginx/ssl/fullchain.pem", "privkey_path": "/etc/nginx/ssl/privkey.pem"}`

### Windows Server without agent (`winrm`)
Installs the certificate via WinRM (WS-Management over HTTPS, port 5986) directly from the AutoCert server – no software on the Windows server. A PFX with a one-time password is transferred; the private key never lands on the server as a plaintext file, and the temporary file is deleted after import. AutoCert then binds the certificate to an IIS site or to RDP, or only imports it into `LocalMachine\My`.

**Preparing the Windows server (once, PowerShell as administrator):**
```powershell
winrm quickconfig -transport:https    # HTTPS listener using the machine certificate
New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
```
Without a machine certificate a self-signed one works (`New-SelfSignedCertificate -DnsName <fqdn> -CertStoreLocation Cert:\LocalMachine\My`, then `winrm create winrm/config/Listener?Address=*+Transport=HTTPS '@{Hostname="<fqdn>";CertificateThumbprint="<thumbprint>"}'`). Enter that certificate's **SHA-256 fingerprint** in the target (`certutil -store My <thumbprint>` shows it as "Cert Hash(sha256)"); AutoCert then accepts exactly this certificate.

**In AutoCert:** Systems › Connect a system › "Windows/Linux" › "Windows Server per WinRM (ohne Agent)". Credentials: an account with local administrator rights on the server (domain account `COMPANY\user` or `user@company.com`, or a local account). Sign-in uses NTLM inside HTTPS; Basic authentication is never used. If the server is in another network, a site-relay agent makes the connection.

**Agent or WinRM?**
- **Agent:** no stored credentials, no inbound ports on the server, additionally supports Exchange, NPS and domain controllers. Recommended for tier-0 systems.
- **WinRM:** nothing to install, but AutoCert stores (encrypted) an account with administrator rights and needs port 5986 to the server.

---

### Further built-in connectors
HAProxy (SSH) and a signed cloud/webhook interface are available as guided templates; the web UI shows the required fields.

---

## 4. Windows Tier-0/Tier-1 Installation via `autocert-agent`

The easiest way is the UI: **Systems › Agents › Register agent**. AutoCert then offers three downloads: the program, an install script (`install-agent.ps1` or `install-agent.sh`, containing certificate, key and CA chain) and the matching command. Put both files in one folder and run it there:

```powershell
# PowerShell as administrator
powershell -ExecutionPolicy Bypass -File .\install-agent.ps1
```

The script stores everything under `C:\ProgramData\AutoCert\` (accessible to SYSTEM and administrators only) and sets up the service **AutoCertAgent** with automatic start and restart on failure. The log is written to `C:\ProgramData\AutoCert\agent.log`. The script contains the agent's private key – delete it after installation.

Manual installation: place `agent.crt`, `agent.key` and `ca.crt`, then let the agent create its own service (`--service install` keeps all other parameters):

```powershell
C:\ProgramData\AutoCert\autocert-agent-windows-amd64.exe --server https://autocert.company.ch:8446 --agent-id <UUID> --cert C:\ProgramData\AutoCert\agent.crt --key C:\ProgramData\AutoCert\agent.key --ca C:\ProgramData\AutoCert\ca.crt --service install
# Remove: autocert-agent-windows-amd64.exe --service uninstall
```

The agent needs **no credentials**: it signs in with its client certificate (mTLS) and runs as LocalSystem. It verifies the server with `ca.crt`, which it fetches again once a day (`GET /agent/v1/<id>/trust`). Without an own server certificate, a bootstrap CA (`data/tls/bootstrap-ca.crt`, valid only for the server names) issues the server certificate, so its yearly renewal does not disconnect the agents. If you switch to a server certificate from another CA, every agent needs a new `ca.crt` first (set the agent up again or replace the file) – without `--ca` the agent uses the system certificates. On Linux, `install-agent.sh` sets up a systemd service `autocert-agent`.

Supported local Windows modules (store import without plaintext key files on disk):
- **`agent_windows_dc`:** Installs the certificate (profile `domain_controller` including the Kerberos KDC OID) into `LocalMachine\My` (optionally `NTDS\MY`) and triggers `renewServerCertificate=1` via RootDSE for an **immediate reload of LDAPS port 636 without restart**.
- **`agent_exchange`:** Activates the new certificate via `Enable-ExchangeCertificate -Services SMTP,IIS -Force`.
- **`agent_windows_nps`:** Updates the certificate thumbprint directly in the Windows NPS 802.1X EAP-TLS/PEAP policies (`netsh nps`, BOM-free UTF-8, restricted temp dir, `$LASTEXITCODE` verification) and restarts the `IAS` service in a controlled way.
- **`agent_windows_rds`:** Supports all Microsoft terminal server/RDS roles (`RDSessionHost` port 3389 WMI `Win32_TSGeneralSetting` including private-key read ACL for `NETWORK SERVICE`, `RDGateway`, `RDWebAccess`, `RDPublishing`, `RDRedirector`).
- **`agent_windows_iis`:** Rebinds HTTPS SNI certificates strictly by site, port, and host header in IIS. Optionally ("Remove the replaced certificate") it then deletes the previously deployed certificate from `LocalMachine\My` – only if AutoCert imported it and no HTTPS binding still uses it.
- **`agent_windows_iis_ccs` (IIS Central Certificate Store):** Places one PFX file per DNS name of the certificate into the CCS folder (`www.company.com.pfx`, wildcard `_.company.com.pfx`). The files are protected with the private key password configured in IIS; IIS loads them itself, bindings stay unchanged. The folder can be local or a share (write access for the computer account); several IIS servers of a farm share it. If a DNS name is dropped from the certificate, AutoCert deletes its old file – but only if it opens with the CCS password and holds exactly the previously deployed certificate. Other files stay untouched.
- **Choosing IIS sites:** After choosing the agent, "Load IIS sites from the agent" asks the server for its sites and HTTPS bindings (WebAdministration module). A chosen binding fills in site name, host header and port. The agent answers at its next poll (every 20 seconds by default); AutoCert waits at most 90 seconds.
- **IIS with several websites:** Create one target per site or binding (same agent, own host header). Each target has its own certificate; each certificate is renewed independently and rolled out only to its targets. Without host header (no SNI) all sites share `0.0.0.0:443` and therefore one certificate – so AutoCert rejects a second target without host header on the same port with a different certificate. A SAN certificate for several sites works too: assign the same certificate to several targets.
- **`agent_windows_nps` addition:** If no previous thumbprint is configured, AutoCert uses the one of the certificate last deployed to this target.
- **`agent_linux`:** Also supports `combined_pem_path` (e.g. HAProxy) and `test_command` with automatic certificate file rollback on failure.
- **Why on-premises Windows targets remain built in:** Declarative extension modules (chapter 8) strictly execute **HTTPS REST** requests without code or shell execution. Local Microsoft/Windows services (IIS, AD/LDAPS, Exchange, NPS, RDS, Windows DNS) and WinRM require Windows CryptoAPI, NTLM/WS-Management or local PowerShell cmdlets and therefore remain built into the server and agent. Cloud APIs such as Azure Key Vault and Azure DNS already live as extension modules.

## 5. Agent as a container

A Linux agent can also run as a small container (distroless, no shell, user `nonroot`). After registration, *Deployment › Agents* offers a `docker-compose.yml` under “Run as a Docker container”. It contains certificate, key and CA as Compose configs. Put the program file `autocert-agent-linux-amd64` next to it:

```bash
chmod +x autocert-agent-linux-amd64 && chmod 600 docker-compose.yml && docker compose up -d
```

If you prefer your own image: `docker build -f deploy/docker/Dockerfile --target agent -t autocert/agent .` – mount the PEM files under `/run/autocert/`.

**Suited for:**
- **Site relay:** the container deploys in another network zone via SSH, WinRM or API (FortiGate, NetScaler …). This works fully.
- **File drop:** the “Linux server” target writes certificate and key into a mounted folder, e.g. the certificate directory of an nginx container (`- /srv/nginx/certs:/certs` in the Compose file). The folder must be writable for the container user: `chown 65532 /srv/nginx/certs`.

**Limits:**
- Reload commands (`systemctl reload nginx` …) only act inside the container, not on the host. The target container has to reload itself (e.g. nginx watching the files) or a host job does it.
- Windows roles (IIS, RDS, Exchange …) do not work in a container – use the Windows service or WinRM.
- Automatic agent updates are off in a container: deploy a new program file or image and restart the container.
