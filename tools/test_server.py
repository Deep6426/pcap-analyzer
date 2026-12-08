"""A tiny local HTTP/1.1 API used to generate realistic, *unencrypted* traffic for capture.

Endpoints exercise the cases the analyzer must handle:
  - JSON bodies (GET/POST/PUT/DELETE)
  - gzip-compressed responses           (/products?gzip=1 or Accept-Encoding: gzip)
  - chunked transfer encoding           (/stream)
  - keep-alive (HTTP/1.1 persistent connections)
  - error status codes                  (/login with wrong password, unknown paths)
  - form-encoded and plain-text bodies  (/echo)

Run:  python tools/test_server.py --port 8000
"""
import argparse
import gzip
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

USERS = {1: {"id": 1, "name": "Asha", "role": "admin"},
         2: {"id": 2, "name": "Ravi", "role": "viewer"}}
PRODUCTS = [{"id": i, "name": f"Product {i}", "price": 100 * i} for i in range(1, 6)]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # enables keep-alive
    server_version = "TestAPI/1.0"

    def log_message(self, fmt, *args):  # keep the console quiet
        pass

    # ---- helpers -------------------------------------------------------
    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _send(self, status, payload, content_type="application/json", gz=False, extra=None):
        data = json.dumps(payload).encode() if content_type == "application/json" else payload
        if isinstance(data, str):
            data = data.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if gz:
            data = gzip.compress(data)
            self.send_header("Content-Encoding", "gzip")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _wants_gzip(self, qs):
        return "gzip" in (self.headers.get("Accept-Encoding") or "") or qs.get("gzip") == ["1"]

    # ---- routes --------------------------------------------------------
    def do_GET(self):
        url = urlparse(self.path)
        qs = parse_qs(url.query)
        if url.path == "/health":
            return self._send(200, {"status": "ok"})
        if url.path == "/users":
            return self._send(200, list(USERS.values()))
        if url.path.startswith("/users/"):
            uid = int(url.path.rsplit("/", 1)[1])
            if uid in USERS:
                return self._send(200, USERS[uid])
            return self._send(404, {"error": "user not found"})
        if url.path == "/products":
            items = PRODUCTS
            if "max_price" in qs:
                items = [p for p in items if p["price"] <= int(qs["max_price"][0])]
            return self._send(200, items, gz=self._wants_gzip(qs))
        if url.path.startswith("/products/"):
            pid = int(url.path.rsplit("/", 1)[1])
            return self._send(200, PRODUCTS[(pid - 1) % len(PRODUCTS)])
        if url.path == "/stream":
            return self._chunked()
        if url.path == "/page":
            html = "<html><head><title>Test</title></head><body><h1>Hello from TestAPI</h1></body></html>"
            return self._send(200, html, content_type="text/html; charset=utf-8")
        return self._send(404, {"error": "not found", "path": url.path})

    def _chunked(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for i in range(1, 4):
            chunk = f"event {i}: tick\n".encode()
            self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def do_POST(self):
        url = urlparse(self.path)
        body = self._body()
        if url.path == "/login":
            try:
                creds = json.loads(body or b"{}")
            except ValueError:
                return self._send(400, {"error": "invalid json"})
            if creds.get("password") == "demo-password":
                return self._send(200, {"token": "demo-token-123", "user": creds.get("username")},
                                  extra={"Set-Cookie": "session=abc123; HttpOnly"})
            return self._send(401, {"error": "invalid credentials"})
        if url.path == "/users":
            new = json.loads(body or b"{}")
            new["id"] = max(USERS) + 1
            USERS[new["id"]] = new
            return self._send(201, new)
        if url.path == "/echo":
            return self._send(200, {"received_bytes": len(body),
                                    "content_type": self.headers.get("Content-Type"),
                                    "body": body.decode(errors="replace")})
        return self._send(404, {"error": "not found"})

    def do_PUT(self):
        url = urlparse(self.path)
        body = json.loads(self._body() or b"{}")
        if url.path.startswith("/users/"):
            uid = int(url.path.rsplit("/", 1)[1])
            USERS.setdefault(uid, {"id": uid}).update(body)
            return self._send(200, USERS[uid])
        return self._send(404, {"error": "not found"})

    def do_DELETE(self):
        url = urlparse(self.path)
        if url.path.startswith("/users/"):
            uid = int(url.path.rsplit("/", 1)[1])
            USERS.pop(uid, None)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        return self._send(404, {"error": "not found"})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--tls-port", type=int, help="also serve HTTPS on this port (needs --cert/--key)")
    ap.add_argument("--cert", default="tools/certs/cert.pem")
    ap.add_argument("--key", default="tools/certs/key.pem")
    a = ap.parse_args()
    if a.tls_port:
        import ssl
        import threading
        tls_srv = ThreadingHTTPServer((a.host, a.tls_port), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
        threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
        print(f"TestAPI (HTTPS) listening on https://{a.host}:{a.tls_port}")
    print(f"TestAPI listening on http://{a.host}:{a.port}")
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()
