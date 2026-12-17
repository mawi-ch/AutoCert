// Run with `npm test` (node --test, Node 22 strips the types).
import { test } from "node:test";
import assert from "node:assert/strict";
import type { CertItem, TargetItem } from "../api/types.ts";
import { attention, dnsAllowed, errorHint, groupRepeats, lifeline, splitNames } from "./certState.ts";

const day = 86_400_000;
const now = Date.parse("2026-12-17T00:00:00Z");
const iso = (offsetDays: number) => new Date(now + offsetDays * day).toISOString();
const cert = (over: Partial<CertItem>): CertItem => ({
  id: "c",
  name: "web",
  common_name: "web.example",
  profile: "tls_server",
  serial_number: "1",
  thumbprint_sha256: "x",
  status: "issued",
  not_before: iso(-80),
  not_after: iso(10),
  renewable: true,
  ...over,
});

test("attention lists failures and manual expiries, not certificates that renew themselves", () => {
  const items = attention(
    [
      cert({ id: "auto" }),
      cert({ id: "manual", renewable: false, not_after: iso(5) }),
      cert({ id: "failing", renewal_fail_count: 2, last_error: "dial tcp: i/o timeout" }),
      cert({ id: "gone", not_after: iso(-1) }),
      cert({ id: "old", status: "renewed", not_after: iso(-30) }),
      cert({ id: "mtls", name: "Agent mTLS: web01", renewable: false, not_after: iso(2) }),
    ],
    [{ id: "t", name: "iis", assigned_cert_id: "auto", last_deploy_status: "error", last_deploy_message: "access is denied" } as TargetItem],
    { unhealthy_targets: 0, open_incidents: 1, agents_offline: 0 },
    now,
  );
  assert.deepEqual(
    items.map((a) => [a.kind, a.certId ?? a.count]),
    [
      ["expired", "gone"],
      ["expiring_manual", "manual"],
      ["renew_failed", "failing"],
      ["deploy_failed", "auto"],
      ["incidents", 1],
    ],
  );
  assert.equal(items[3].error, "access is denied");
});

test("manual certificates show up 21 days before expiry, also when short-lived", () => {
  const short = { renewable: false, not_before: iso(-1), not_after: iso(5) };
  const items = attention([cert({ id: "short", ...short }), cert({ id: "far", renewable: false, not_before: iso(-300), not_after: iso(60) })], [], null, now);
  assert.deepEqual(items.map((a) => [a.certId, a.severity]), [["short", "bad"]]);
  assert.deepEqual(attention([cert({ id: "mid", renewable: false, not_before: iso(-300), not_after: iso(20) })], [], null, now).map((a) => a.severity), ["warn"]);
});

test("lifeline places today and the renewal in percent of the lifetime", () => {
  const l = lifeline({ not_before: iso(-50), not_after: iso(50), next_renewal_at: iso(25) }, now);
  assert.ok(l);
  assert.equal(l.today, 50);
  assert.equal(l.renew, 75);
  assert.equal(l.at(now + 500 * day), 100);
  assert.equal(lifeline({ not_before: "0001-01-01T00:00:00Z", not_after: iso(5) }, now), null);
});

test("groupRepeats collapses directly repeated entries only", () => {
  const g = groupRepeats(["a1", "a2", "b3", "a4"], (s) => s[0]);
  assert.deepEqual(
    g.map((x) => [x.item, x.count, x.oldest]),
    [
      ["a1", 2, "a2"],
      ["b3", 1, "b3"],
      ["a4", 1, "a4"],
    ],
  );
});

test("errorHint recognizes the common connection failures", () => {
  assert.equal(errorHint("dial tcp: lookup web01.lan on 127.0.0.11:53: no such host"), "dns");
  assert.equal(errorHint("dial tcp 10.0.0.5:5986: connect: connection refused"), "refused");
  assert.equal(errorHint("winrm: http response 401"), "auth");
  assert.equal(errorHint("x509: certificate signed by unknown authority"), "tls");
  assert.equal(errorHint("context deadline exceeded"), "timeout");
  assert.equal(errorHint("ssh_nginx rollout failed (automatic rollback done): SSH handshake with h failed: SSH host key fingerprint mismatch (got a, want b) ()"), "hostkey");
  assert.equal(errorHint("agent_linux path outside allowed directories: /tmp/x.pem"), "path");
  assert.equal(errorHint("remote test/reload command is not in the allowed command list"), "command");
  assert.equal(errorHint("reload failed (rolled back): exit status 1 (nginx: [emerg] open() failed: permission denied)"), "reload");
  assert.equal(errorHint("ssh_nginx rollout failed (automatic rollback done): Process exited with status 1 (nginx -t failed)"), "reload");
  assert.equal(errorHint("ssh_nginx rollout failed (automatic rollback done): SSH TCP dial h:22 failed: dial tcp: lookup h: no such host ()"), "dns");
  assert.equal(errorHint("target system credentials could not be decrypted: cipher: message authentication failed"), "decrypt");
  assert.equal(errorHint("write /etc/ssl/x.pem: no space left on device"), "disk");
  assert.equal(errorHint("something else"), null);
  assert.equal(errorHint(undefined), null);
});

test("dnsAllowed follows RFC 5280 dNSName constraints", () => {
  assert.equal(dnsAllowed("web.muster.lan", ["muster.lan"]), true);
  assert.equal(dnsAllowed("muster.lan", ["muster.lan"]), true);
  assert.equal(dnsAllowed("muster.lan", [".muster.lan"]), false);
  assert.equal(dnsAllowed("evilmuster.lan", ["muster.lan"]), false);
  assert.equal(dnsAllowed("*.Muster.LAN", ["muster.lan"]), true);
  assert.equal(dnsAllowed("dmz.muster.lan", ["muster.lan"], ["dmz.muster.lan"]), false);
  assert.equal(dnsAllowed("any.example", []), true);
  assert.equal(dnsAllowed("any.example", null, null), true);
  assert.deepEqual(splitNames(" a.example, ,b.example,a.example "), ["a.example", "b.example"]);
});
