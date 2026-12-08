# PCAP HTTP Analyzer

[![tests](https://github.com/Deep6426/pcap-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/Deep6426/pcap-analyzer/actions/workflows/tests.yml)

Give it a packet capture (`.pcap` / `.pcapng`) and it tells you **which URLs were called, their request & response headers and bodies, and how often each URL was hit** — from the command line or a small web dashboard.

Built for the Akto internship take-home assignment (Option 3: *pcap file analyser*).

![Dashboard](docs/screenshots/02-dashboard.png)

---

## Features

- **URL frequency** — every endpoint with call count, status-code breakdown and average response time. Toggle *split by method* and *ignore query string*.
- **Endpoint discovery** — optionally groups URLs that differ only in path parameters into one endpoint pattern (`/products/1`, `/products/2` → `/products/{id}`), recognising numeric ids, UUIDs, hashes, dates, emails and long tokens.
- **Full request/response view** — start line, all headers (order and duplicates preserved), and bodies, pretty-printed when JSON.
- **Real TCP reassembly** — written from scratch: handles out-of-order segments, retransmissions, overlapping data and missing packets (marked as *incomplete* rather than silently wrong).
- **Real HTTP/1.x parsing** — keep-alive (many requests per connection), `Content-Length`, `Transfer-Encoding: chunked`, read-until-close bodies, `HEAD` / `204` / `304` (no body), `100 Continue`, `101 Switching Protocols`.
- **Decompression** — `gzip`, `deflate` (and `br` if the optional `brotli` package is installed). Shows both decoded size and on-the-wire size.
- **HTTP on any port** — detected by content, not by port number.
- **HTTPS awareness** — encrypted connections are detected and the server name is read from the TLS ClientHello (SNI), so you still see *which hosts* were contacted.
- **Security observations** (a small nod to API security): secrets/passwords or `Authorization` headers sent over plaintext HTTP, cookies without `Secure`/`HttpOnly`, server version disclosure, 5xx errors.
- **Input formats** — pcap and pcapng; Ethernet, BSD loopback (macOS `lo0`), Linux cooked capture (SLL/SLL2, `tcpdump -i any`), raw IP; IPv4 and IPv6.
- **Exports** — full JSON report from the CLI.
- **Tested** — 28 pytest tests built on synthetic captures that reproduce each edge case exactly, run automatically by GitHub Actions on Linux and Windows.

## Screenshots

| | |
|---|---|
| ![Upload](docs/screenshots/01-upload.png) | ![Request detail](docs/screenshots/03-request-detail.png) |
| Upload page | Request & response side by side |
| ![gzip](docs/screenshots/04-gzip-decoded.png) | ![CLI](docs/screenshots/05-cli-summary.png) |
| gzip body decoded automatically | CLI summary |
| ![Grouped](docs/screenshots/06-endpoint-grouping.png) | ![CLI grouped](docs/screenshots/07-cli-grouped.png) |
| Path parameters grouped into endpoint patterns | Same in the CLI (`--group-params`) |

---

## Quick start

```bash
git clone <this repo> && cd pcap-analyzer
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

**CLI**

```bash
python cli.py samples/sample.pcap                       # summary + URL frequency + observations
python cli.py samples/sample.pcap --details             # every request/response, headers and bodies
python cli.py samples/sample.pcap --filter /login --details
python cli.py samples/sample.pcap --json report.json    # full machine-readable report
python cli.py samples/sample.pcap --keep-query --no-method
python cli.py samples/sample.pcap --group-params             # /products/1, /products/2 -> /products/{id}
```

**Web dashboard**

```bash
uvicorn web.app:app --port 8080
# open http://127.0.0.1:8080  ->  "Load sample" or upload your own pcap (drag & drop works)
```

**Tests**

```bash
python -m pytest -q
```

---

## Making your own capture

Most traffic today is HTTPS, whose headers and bodies are encrypted. To see full HTTP details you need **plain HTTP** traffic. The repo includes a small test API and a traffic generator for exactly that.

```bash
# terminal 1 - local test API (plain HTTP on :8000)
python tools/test_server.py --port 8000

# terminal 2 - start capturing
#   Linux:   sudo tcpdump -i lo  -w captures/mine.pcap port 8000
#   macOS:   sudo tcpdump -i lo0 -w captures/mine.pcap port 8000
#   Windows: Wireshark -> capture on "Adapter for loopback traffic capture" (Npcap),
#            filter "tcp port 8000", then File > Save As .pcapng
#            (or: dumpcap -i <loopback-if> -f "tcp port 8000" -w captures\mine.pcapng)

# terminal 3 - generate traffic, then stop the capture with Ctrl+C
python tools/gen_traffic.py --port 8000

python cli.py captures/mine.pcap
```

Capturing real browsing works too (`sudo tcpdump -i any -w browse.pcap`): plain-HTTP sites are fully decoded, HTTPS sites appear under *Encrypted connections* with their hostnames.

**Optional — HTTPS in the sample:** `samples/sample.pcap` also contains 3 HTTPS connections. To reproduce, create a throw-away certificate and add the TLS flags:

```bash
mkdir -p tools/certs && openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout tools/certs/key.pem -out tools/certs/cert.pem -subj "/CN=api.secure-shop.test"
python tools/test_server.py --port 8000 --tls-port 8443
python tools/gen_traffic.py --port 8000 --tls-port 8443
```

The bundled `samples/sample.pcap` contains 50 HTTP requests (GET/POST/PUT/DELETE, keep-alive and one-shot connections, a gzip response, a chunked response, an HTML page, a 200 KB request body spanning many TCP segments, 401/404 errors) plus 3 HTTPS connections.

---

## How it works

```
 .pcap / .pcapng
      │
 [1] reader.py ........ decode link layer -> IPv4/IPv6 -> TCP segments
      │
 [2] reassembly.py .... group segments into connections (4-tuple + SYN, handles port reuse);
      │                 per direction, place payloads at (seq - ISN) and stitch bytes:
      │                 drop retransmissions, trim overlaps, record gaps
      │
 [3] http_parser.py ... split each byte stream into HTTP messages: request/status line,
      │                 headers, body framing (CL / chunked / until-close), decompression;
      │                 resyncs on the next start line after a gap or mid-stream start
      │
 [4] matcher.py ....... decide client vs server (SYN, else content, else ephemeral port);
      │                 pair requests and responses in order on each connection;
      │                 non-HTTP connections -> TLS (with SNI) or "unknown"
      │
 [5] aggregate.py ..... URL frequency, summary stats, security observations, JSON export
      │  templating.py .. path-parameter detection for endpoint grouping
      │
 [6] cli.py  |  web/app.py + web/static/  (FastAPI + plain JS, no build step)
```

### Project layout

```
analyzer/      core library (no web or CLI dependencies besides dpkt)
cli.py         command-line interface (rich tables)
web/           FastAPI backend + static dashboard (HTML/CSS/JS)
tools/         test API server and traffic generator
samples/       sample.pcap used by the demo and the regression test
tests/         pytest suite + a tiny synthetic pcap builder
docs/          screenshots
```

### Design decisions

- **Own reassembly instead of shelling out to `tshark`.** Wireshark's dissectors would do the job, but writing the TCP/HTTP layer is the actual problem here, and it keeps the tool to a single `pip install` with no system dependencies. `dpkt` is used only to decode packet headers.
- **Timestamps per segment** are kept through reassembly, so each message gets the time of its first byte — that is what the response-time column uses.
- **Correctness over guessing.** Missing data is marked *incomplete*; responses without a request (or the opposite) are counted, not dropped silently.
- **Untrusted input.** Captured traffic can contain anything, so the dashboard escapes every value before rendering, uploads have a size limit, and malformed packets are skipped instead of crashing the parser.

---

## Assumptions

The brief leaves some things open; these are the choices I made:

1. **"URLs called" means HTTP requests.** URLs are rebuilt as `http://<Host header><path>?<query>` (falls back to the server IP:port when there is no `Host`).
2. **Frequency** = number of requests per endpoint, grouped by **method + host + path**, with the query string ignored by default. Both choices can be toggled (`--no-method`, `--keep-query`, or the checkboxes in the dashboard). Grouping by path parameters is off by default, so the default view answers the brief literally (exact URLs), and can be switched on with `--group-params` / *Group path parameters*.
3. **HTTPS cannot be decrypted** from a pcap alone. Encrypted connections are detected and reported with their SNI hostname and byte counts, but their headers/bodies are out of scope. Test traffic was therefore generated over plain HTTP against a local server.
4. **HTTP/1.0 and HTTP/1.1 only.** HTTP/2 and HTTP/3 (QUIC, which is UDP) are out of scope; they are almost always encrypted anyway.
5. Bodies are shown as text when the content type is textual (JSON is pretty-printed); binary bodies show their size and a hex preview. Bodies over 64 KB are cut **for display only** — sizes are always the real ones.

## Limitations & next steps

- HTTPS decryption with a TLS key log (`SSLKEYLOGFILE`) is not implemented — the natural next step.
- HTTP/2 (h2c) and WebSocket frames after an upgrade are not decoded.
- IP fragments are not reassembled (rare for TCP).
- Everything is processed in memory; very large captures (GBs) would need streaming per connection.
- Path-parameter detection is pattern-based (ids, UUIDs, hashes, ...); a word-like parameter such as `/users/alice` is not detected. Learning variable segments from how many distinct values appear at a position would catch those.
- Possible extensions: OpenAPI spec generation from the discovered endpoint patterns, HAR export, filtering by host/status in the CLI.
