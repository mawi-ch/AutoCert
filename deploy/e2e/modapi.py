# Test-API für die Erweiterungsmodule (e2e): DNS-Records per nsupdate in BIND, Zertifikate im Speicher. Nur HTTPS.
import json, ssl, subprocess, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TSIG = "hmac-sha256:autocert-e2e.:" + open("/certs/tsig.b64").read().strip()
records, certs, tokens = {}, {}, set()


def nsupdate(cmd, fqdn, value):
    script = f"server 10.77.0.53\nzone e2e.test\nupdate {cmd} {fqdn}. 60 TXT \"{value}\"\nsend\n"
    subprocess.run(["nsupdate", "-y", TSIG], input=script.encode(), check=True)


class H(BaseHTTPRequestHandler):
    def reply(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")

    def do_POST(self):
        if self.path == "/records":
            if self.headers.get("X-Api-Key") != "e2e-dns-key":
                return self.reply(401, {"error": "bad key"})
            b, rid = self.body(), str(uuid.uuid4())
            nsupdate("add", b["fqdn"], b["value"])
            records[rid] = (b["fqdn"], b["value"])
            return self.reply(201, {"id": rid})
        if self.path == "/api/login":
            b = self.body()
            if (b.get("username"), b.get("password")) != ("deployer", "e2e-target-pass"):
                return self.reply(401, {"error": "bad login"})
            tok = str(uuid.uuid4())
            tokens.add(tok)
            return self.reply(200, {"token": tok})
        self.reply(404)

    def do_DELETE(self):
        rid = self.path.removeprefix("/records/")
        if self.headers.get("X-Api-Key") == "e2e-dns-key" and rid in records:
            nsupdate("delete", *records.pop(rid))
            return self.reply(204)
        self.reply(404)

    def do_PUT(self):
        if not self.path.startswith("/api/certificates/") or self.headers.get("Authorization", "").removeprefix("Bearer ") not in tokens:
            return self.reply(401)
        certs[self.path.removeprefix("/api/certificates/")] = self.body()
        self.reply(201)

    def do_GET(self):
        c = certs.get(self.path.removeprefix("/api/certificates/"))
        self.reply(200, {"has_cert": bool(c and c.get("certificate", "").startswith("-----BEGIN")),
                         "has_key": bool(c and "PRIVATE KEY" in c.get("private_key", ""))} if c else None) if c else self.reply(404)


srv = ThreadingHTTPServer(("0.0.0.0", 8443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/modapi.crt", "/tmp/modapi.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
