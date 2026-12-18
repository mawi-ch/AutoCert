# TODO

Open items from the repo audit of 2026-12-11 and the comparison with certmagic, win-acme, acme.sh, xipki and CertWarden
(2026-12-17). Guiding principles: security, maintainability, RFC fidelity (see AGENTS.md).

## Later, only on demand

CT log monitoring of own domains, PKCS#11/HSM for CA keys.

Follow-ups of the 0.9.12 features (build when a real setup needs them):
- EST: `serverkeygen` (server-side key generation; only if a device requires it), IDevID (IEEE 802.1AR) sign-in for
  simpleenroll.
- dns-persist-01: IP identifiers (`_ip-validation-persist`) and just-in-time validation in the internal server;
  follow the draft (now -03) until it becomes an RFC.
- Field tests: IIS site discovery and CCS on a Windows Server, EST with a real device, dns-persist-01 against
  Google Trust Services / Let's Encrypt staging.
- Field test of automatic agent updates on a Windows Server: the service restarts after the swap (exit code 3,
  recovery actions) and reports the new version; the first release must carry the `AGENT_SIGNING_KEY` signature.

Deliberately not planned: HTTP-01/TLS-ALPN-01 in the public client (needs inbound ports), on-demand TLS (a web server
feature), DNS APIs as Go code (extension modules instead), SCEP (shared-secret legacy protocol).

## Security review

All areas were reviewed on 2026-12-17 (web UI, agent, ACME client, CA manager, module rendering, probes, dnscheck,
CRL publishers, backup/restore, encryption-mode migration); the only finding (unchecked ARI explanationURL) is fixed.
