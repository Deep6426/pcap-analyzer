"""Fire a known mix of HTTP requests at the local test server so it can be captured.

Uses only the standard library. Some requests share one keep-alive connection,
others use a fresh connection each time, so the capture contains both patterns.

Run (while capturing):  python tools/gen_traffic.py --port 8000
"""
import argparse
import http.client
import json
import random
import time


def run(host, port, rounds):
    random.seed(7)
    # 1) One persistent keep-alive connection with several requests on it
    c = http.client.HTTPConnection(host, port)
    hdr = {"User-Agent": "gen-traffic/1.0", "Accept": "application/json"}
    for path in ["/health", "/users", "/users/1", "/products", "/products?max_price=300"]:
        c.request("GET", path, headers=hdr)
        c.getresponse().read()
    c.request("POST", "/login", body=json.dumps({"username": "asha", "password": "demo-password"}),
              headers={**hdr, "Content-Type": "application/json"})
    c.getresponse().read()
    c.close()

    # 2) Many short-lived connections, varied methods
    for i in range(rounds):
        c = http.client.HTTPConnection(host, port)
        choice = random.random()
        if choice < 0.35:
            c.request("GET", f"/products/{random.randint(1, 5)}", headers=hdr)
        elif choice < 0.55:
            c.request("GET", "/users", headers=hdr)
        elif choice < 0.65:
            c.request("POST", "/login", body=json.dumps({"username": "ravi", "password": "wrong"}),
                      headers={**hdr, "Content-Type": "application/json"})
        elif choice < 0.75:
            c.request("POST", "/users", body=json.dumps({"name": f"user{i}", "role": "viewer"}),
                      headers={**hdr, "Content-Type": "application/json"})
        elif choice < 0.82:
            c.request("PUT", "/users/2", body=json.dumps({"role": "editor"}),
                      headers={**hdr, "Content-Type": "application/json"})
        elif choice < 0.88:
            c.request("DELETE", f"/users/{random.randint(3, 9)}", headers=hdr)
        elif choice < 0.94:
            c.request("GET", "/does-not-exist", headers=hdr)
        else:
            c.request("POST", "/echo", body="name=asha&city=pune",
                      headers={**hdr, "Content-Type": "application/x-www-form-urlencoded"})
        c.getresponse().read()
        c.close()
        time.sleep(0.01)

    # 3) Special cases: gzip, chunked, HTML, a larger body (spans many TCP segments)
    c = http.client.HTTPConnection(host, port)
    c.request("GET", "/products", headers={**hdr, "Accept-Encoding": "gzip"})
    c.getresponse().read()
    c.request("GET", "/stream", headers=hdr)
    c.getresponse().read()
    c.request("GET", "/page", headers={**hdr, "Accept": "text/html"})
    c.getresponse().read()
    big = json.dumps({"blob": "x" * 200_000})
    c.request("POST", "/echo", body=big, headers={**hdr, "Content-Type": "application/json"})
    c.getresponse().read()
    c.close()
    print("traffic done")


def run_tls(host, port, server_name, n=3):
    """A few HTTPS requests: the analyzer should see them as encrypted and read only the SNI."""
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # self-signed test certificate
    for _ in range(n):
        c = http.client.HTTPSConnection(host, port, context=ctx)
        c.sock = ctx.wrap_socket(__import__("socket").create_connection((host, port)), server_hostname=server_name)
        c.request("GET", "/users", headers={"Host": server_name})
        c.getresponse().read()
        c.close()
    print("tls traffic done")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--rounds", type=int, default=40)
    ap.add_argument("--tls-port", type=int, help="also send HTTPS requests to this port")
    ap.add_argument("--sni", default="api.secure-shop.test", help="server name to put in the TLS ClientHello")
    a = ap.parse_args()
    run(a.host, a.port, a.rounds)
    if a.tls_port:
        run_tls(a.host, a.tls_port, a.sni)
