# 01 – Introduction: How AutoCert Works in Your Network

AutoCert manages certificates in one central place: it orders, issues, deploys, renews, revokes and monitors them. This chapter shows how AutoCert fits into a segmented network, which connections it needs and where its limits are.

> In short: AutoCert sits in an internal server segment, needs no inbound ports from the internet and reaches systems in three ways: directly (push), through an agent, or by letting standard ACME clients fetch their certificates themselves.

## 1. What AutoCert covers

- **Public certificates** (Let's Encrypt, ZeroSSL, Sectigo …) via ACME **DNS-01**: the domain is validated through a DNS record, no web server on the internet is needed (chapter 3).
- **Internal PKI** with root and sub-CA for server, client, VPN and domain controller certificates, plus revocation lists (CRL) and OCSP (chapter 4).
- **Deployment** to firewalls, load balancers, hypervisors, web servers and Windows roles – without an agent, with an agent or through ACME clients (chapter 5).
- **Monitoring** of the delivered certificates, alerts and tickets (chapter 6).
- **Tenants:** several companies or departments can be run strictly separated in one installation.

```diagram lifecycle
Issue / order -> Deploy -> Monitor -> Renew (before expiry, ARI) -> Deploy …
                                       \-> Revoke (CRL/OCSP) when needed
```

---

## 2. Network map

The map shows a typical network: every zone is a network of its own (VLAN/subnet), and all connections pass the firewall. The arrows show **who opens the connection**.

```diagram network
          Internet                Branch (VPN)         Other network, no VPN       Management
   [ACME CA]  [DNS API]       [Appliances/servers]     [Agent] -> [Targets]         [Admin PC]
          ^ 443 outbound           <-> VPN tunnel           | :8446 mTLS                | :8443
==================================== Firewall (perimeter & segmentation) ====================================
          |                        | Push 443/22             ^ :8446 mTLS              ^ :8444 ACME
   [AutoCert server]          [FortiGate, NetScaler]   [DC, Exchange, IIS + agent]   [NAS, Linux: ACME client]
     Server segment            Appliances               Windows servers              Servers/NAS
```

**How to read the map:**
- **Push (AutoCert → target):** AutoCert signs in to the target via API, SSH or WinRM and installs the certificate. The firewall must allow connections from the AutoCert server into the target segment.
- **Agent (agent → AutoCert :8446):** the agent asks for jobs at regular intervals. The connection is always opened by the agent; no inbound port is needed in the agent's network.
- **ACME client (client → AutoCert :8444):** servers and appliances with their own ACME client fetch and renew their certificates themselves.
- **Branch with VPN:** behaves like another segment. Push and ACME run through the tunnel.
- **Other network without VPN** (remote site, partner or customer network, isolated zone): an agent in *site relay* mode handles deployment in that local LAN.

---

## 3. Connections at a glance

| From | To | Port | Purpose |
| :--- | :--- | :--- | :--- |
| Admin network | AutoCert | `8443` HTTPS | Web UI and API (IP allowlist, MFA) |
| Servers, NAS, appliances | AutoCert | `8444` HTTPS | ACME server for internal and public certificates |
| Agents | AutoCert | `8446` HTTPS + mTLS | Fetch jobs, report results |
| All clients | AutoCert | `8080` HTTP | Revocation lists (CRL), OCSP, CA certificates |
| Windows clients (optional) | AutoCert | `8445` HTTPS | Windows auto-enrollment (only if the module is enabled) |
| AutoCert | Internet | `443` HTTPS | Public CA and DNS API – **only** for public certificates |
| AutoCert | Targets | `443`, `22`, `5986` … | Push via API, SSH or WinRM (depending on the target) |

**No port** is needed inbound from the internet. Exception: an agent in a network without VPN must reach port `8446` (see section 4). The exact rules for your configuration are shown in *System › Network & firewall*, where they can also be exported as CSV. The ports can be changed under *System* (chapter 2).

### Restricting access to AutoCert

You decide who may reach AutoCert on two levels that complement each other:

- **External – segmentation firewall:** it decides from which segments connections may reach the server segment at all, and lets through only the ports each source needs. Outbound it allows AutoCert only what is needed: `443` to the CA and DNS API, plus the target ports into the target segments.
- **Internal – IP allowlist in AutoCert:** under *System* every port has its own list of allowed networks (CIDR, default: private networks and loopback). AutoCert rejects requests from other addresses – even if the firewall lets them through. A rate limit also caps requests per address.

| Port | Firewall (which segments) | Allowlist in AutoCert (example) |
| :--- | :--- | :--- |
| `8443` admin | management network only | admin PCs, jump host |
| `8444` ACME | server and NAS segments, branches | networks of the ACME clients |
| `8446` agent | segments and sites with an agent | agent networks; for networks without VPN the site's address |
| `8080` CRL/OCSP | all clients | all internal networks (read-only) |

The firewall matrix under *System › Network & firewall* lists the rules for your configuration and serves as a template for the firewall.

---

## 4. The agent: what it needs

The `autocert-agent` runs as a Windows service, as a systemd service on Linux or as a container.

| Question | Answer |
| :--- | :--- |
| Does the agent need internet access? | **No.** It only needs an outbound HTTPS connection to AutoCert on port `8446`. |
| Does it need inbound ports? | **No.** It opens the connection itself and asks for jobs. |
| How does it sign in? | With its own client certificate (mTLS), issued by AutoCert at registration and bound to the agent ID. No password. |
| Which rights does it need? | As a local agent: local administrator rights on its own server (service as LocalSystem or root) to import certificates and reload services. As a site relay: network access to the targets in the local LAN. |
| What does AutoCert store for it? | Nothing for local agents. For a site relay, the credentials of the targets – encrypted, and handed to the agent only inside a job. |

**Network without VPN:** if the agent sits in a network that reaches AutoCert only over the internet, port `8446` must be reachable from there – ideally opened only for the fixed public address of that site. Without a valid client certificate AutoCert rejects every connection on this port. The agent itself still needs no general internet access, only this one connection.

**Which mode when?**

| Mode | Suited for | Firewall |
| :--- | :--- | :--- |
| `direct` (push without agent) | Appliances and servers in your own network or over VPN | AutoCert → target |
| `agent_local` | Domain controllers, Exchange, NPS, RDS, IIS, Linux servers | Agent → AutoCert `:8446` |
| `site_relay` | Whole networks without VPN or without a rule from the AutoCert server | Agent → AutoCert `:8446`, agent → targets in the LAN |

Installation and connector details: chapter 5.

---

## 5. Standard ACME clients on servers and appliances

Many systems can obtain certificates themselves via ACME: certbot, acme.sh, lego, win-acme, Caddy, Traefik, Kubernetes cert-manager and appliances such as Proxmox VE, OPNsense/pfSense (ACME package) or Synology DSM. For them AutoCert is simply an ACME CA in your own network.

**Advantages:** AutoCert needs no credentials for the target and no firewall rule into its segment. The client renews and reloads its services on its own.

### Internal certificates (your own sub-CA)

- **Directory URL:** `https://<autocert>:8444/acme/<subca-slug>/directory`
- **Access:** create an EAB token under *Devices & clients › ACME & EAB tokens* (key ID and HMAC key), limited to the allowed names. With `allow_preauthorized` these names count as validated – useful for systems that can neither open port 80 nor set DNS records.
- **Without EAB** (optional): only from defined source networks and only for defined domains; the client then validates every name via `http-01` or `dns-01`.
- **Trust:** the client must trust the root CA, otherwise even the connection to `:8444` fails. The root CA is available at `http://<autocert>:8080/ca/<root-slug>.pem`.

certbot example:

```bash
REQUESTS_CA_BUNDLE=/etc/ssl/certs/autocert-root.pem certbot certonly --standalone \
  -d nas.example.lan \
  --server https://autocert.example.lan:8444/acme/<subca-slug>/directory \
  --eab-kid <KEY-ID> --eab-hmac-key <HMAC-KEY> \
  --agree-tos -m it@example.com
```

win-acme example (Windows/IIS):

```powershell
wacs.exe --baseuri https://autocert.example.lan:8444/acme/<subca-slug>/directory --eab-key-identifier <KEY-ID> --eab-key <HMAC-KEY>
```

Appliances ask for the same values in their ACME settings: custom CA or directory URL, EAB key ID and HMAC key. Import the root CA as trusted first.

### Public certificates through the public ACME proxy

- **Directory URL:** `https://<autocert>:8444/acme/public/<dns-provider-id>/directory`
- The client only talks to AutoCert in your own network. AutoCert orders from the public CA and completes DNS-01 validation with the configured DNS provider.
- The client needs **no internet access and no DNS credentials** for this.

### Which way fits?

| Situation | Recommendation |
| :--- | :--- |
| System has an ACME client | ACME client against AutoCert |
| Appliance without ACME (e.g. FortiGate, NetScaler) | Push (`direct`) or site relay |
| Domain controller, Exchange, NPS, RDS | Agent (`agent_local`) |
| Network without VPN and without a rule from the AutoCert server | Site relay agent, or ACME client with access to `:8444` |

EAB tokens, domain patterns and access without EAB, plus how an order works, limits of the public proxy and common errors: chapter 4, section 5.

---

## 6. Advantages and limits

**Advantages**
- **No inbound ports from the internet:** public certificates are validated via DNS-01.
- **One place for all certificates:** inventory, lifetimes, deployment and revocation in one view; renewal and deployment run automatically.
- **The right way for every system:** push for appliances, agent for Windows roles, ACME for everything that can do it itself.
- **No domain admin accounts in the tool:** Windows roles are handled by the local agent.
- **Lean operation:** one program with an embedded SQLite database, as a container or native service; no external database.
- **Multi-tenant:** customers or departments stay separated in data, CAs and permissions.

**Limits and effort**
- **Alpha software:** features and formats may still change. Test before production use and set up backups.
- **Central asset:** AutoCert holds CA keys and credentials. The server belongs in a protected segment, with restricted admin access and backups.
- **Public certificates need DNS access:** a DNS provider with an API or a CNAME delegation (chapter 3).
- **Push needs firewall rules:** for each target segment the firewall must allow connections from the AutoCert server. Where that is not possible, a site relay agent helps.
- **Network without VPN:** port `8446` must be reachable from there (protected by mTLS, ideally limited to the source address).
- **Windows roles** only work with the agent or WinRM; the agent in a container cannot handle them and does not update itself.

---

## 7. Security features at a glance

- **Access:** roles and permissions per tenant; exporting private keys needs its own permission and is logged. Password policy, TOTP MFA (enforceable for admins), protection against password guessing, sign-in via Active Directory or Microsoft Entra ID (chapter 2).
- **Network:** access can be restricted twice – externally by the segmentation firewall, internally by a separate IP allowlist and rate limit per port (section 3); the agent port only accepts valid client certificates.
- **Agents:** client certificate bound to the agent ID and revocable; jobs are stored encrypted, deleted after acknowledgement and expire after 24 hours.
- **Data:** private keys and credentials stored encrypted; backups encrypted with a password (Argon2id + AES-256-GCM) (chapter 2).
- **Traceability:** audit log with an HMAC hash chain that can be verified for audits (chapter 6).
- **Operation:** container without a shell, running as an unprivileged user with a read-only file system; SBOM for all components (chapter 7).
- **Extensions:** modules are declarative (no code), strictly validated and only active after approval; optionally signed (chapter 8).

## 8. Test status and disclaimer

AutoCert is **alpha software and many functions have not been tested** – in particular, many connectors, DNS providers and integrations have not yet been checked against real systems. Try AutoCert in a test environment first and back up certificates, keys and the database regularly.

AutoCert is provided "as is", without warranty of any kind. To the extent permitted by applicable law, the author accepts no liability for any damage arising from or in connection with its use – for example from expired, wrongly issued or revoked certificates, service outages, data loss or exposed keys. The Apache License 2.0 applies (file `LICENSE` in the repository).
