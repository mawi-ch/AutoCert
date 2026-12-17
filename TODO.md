# TODO

Open items from the repo audit of 2026-12-11 and the comparison with certmagic, win-acme, acme.sh, xipki and CertWarden
(2026-12-17). Guiding principles: security, maintainability, RFC fidelity (see AGENTS.md).

## Later, only on demand

dns-persist-01 (draft; once Let's Encrypt offers it in production), EST server (RFC 7030) for network devices,
CT log monitoring of own domains, PKCS#11/HSM for CA keys, IIS site discovery via the agent, IIS Centralized Certificate Store.

Deliberately not planned: HTTP-01/TLS-ALPN-01 in the public client (needs inbound ports), on-demand TLS (a web server
feature), DNS APIs as Go code (extension modules instead), SCEP (shared-secret legacy protocol).

## Security review

All areas were reviewed on 2026-12-17 (web UI, agent, ACME client, CA manager, module rendering, probes, dnscheck,
CRL publishers, backup/restore, encryption-mode migration); the only finding (unchecked ARI explanationURL) is fixed.
