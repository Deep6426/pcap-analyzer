import gzip
import io
import json
from pathlib import Path

import pytest

from analyzer import PcapError, analyze
from analyzer.models import header
from tests.pcap_builder import Conv, simple, to_pcap

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample.pcap"

REQ = b"GET /users?page=2 HTTP/1.1\r\nHost: api.test\r\nUser-Agent: t\r\n\r\n"
RESP = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{"users": []}'


def test_single_request_response():
    c = Conv()
    c.send(True, REQ)
    c.send(False, RESP)
    r = analyze(simple(c))
    assert len(r.exchanges) == 1
    e = r.exchanges[0]
    assert e.request.method == "GET"
    assert e.url == "http://api.test/users?page=2"
    assert e.path == "/users" and e.query == "page=2"
    assert header(e.request.headers, "user-agent") == "t"
    assert e.response.status == 200
    assert json.loads(e.response.body) == {"users": []}


def test_keep_alive_and_frequency():
    c = Conv()
    for _ in range(3):
        c.send(True, REQ)
        c.send(False, RESP)
    c.send(True, b"POST /login HTTP/1.1\r\nHost: api.test\r\nContent-Length: 2\r\n\r\n{}")
    c.send(False, b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
    r = analyze(simple(c))
    freq = r.url_frequency()
    assert freq[0]["url"] == "http://api.test/users" and freq[0]["count"] == 3
    assert freq[1]["method"] == "POST" and freq[1]["statuses"] == {"401": 1}
    # with the query string kept, the URL is still the same here
    assert r.url_frequency(ignore_query=False)[0]["url"] == "http://api.test/users?page=2"


def test_out_of_order_and_retransmitted_segments():
    body = json.dumps({"data": "x" * 3000}).encode()
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    c = Conv()
    req = c.send(True, REQ)
    segs = c.send(False, resp, mss=500)
    order = [(c, p) for p in c.packets[:2]] + [(c, req[0])]
    shuffled = [segs[3], segs[0], segs[2], segs[1], segs[0], segs[4]] + segs[5:] + [segs[3]]  # reordered + dupes
    order += [(c, s) for s in shuffled]
    r = analyze(to_pcap(order))
    assert len(r.exchanges) == 1
    assert r.exchanges[0].response.body == body
    assert not r.exchanges[0].response.truncated


def test_chunked_and_gzip():
    payload = b'{"ok": true, "items": [1, 2, 3]}'
    gz = gzip.compress(payload)
    chunked = b"".join(b"%x\r\n" % len(gz[i:i + 10]) + gz[i:i + 10] + b"\r\n" for i in range(0, len(gz), 10)) + b"0\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\n\r\n" + chunked
    c = Conv()
    c.send(True, REQ)
    c.send(False, resp, mss=7)                         # chunks split awkwardly across segments
    c.send(True, REQ)
    c.send(False, RESP)
    r = analyze(simple(c))
    assert len(r.exchanges) == 2
    first = r.exchanges[0].response
    assert first.raw_body == gz and first.body == payload
    assert r.exchanges[1].response.status == 200


def test_head_and_204_have_no_body():
    c = Conv()
    c.send(True, b"HEAD /file HTTP/1.1\r\nHost: a\r\n\r\n")
    c.send(False, b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
    c.send(True, b"DELETE /x HTTP/1.1\r\nHost: a\r\n\r\n")
    c.send(False, b"HTTP/1.1 204 No Content\r\n\r\n")
    c.send(True, REQ)
    c.send(False, RESP)
    r = analyze(simple(c))
    assert [e.response.status for e in r.exchanges] == [200, 204, 200]
    assert r.exchanges[0].response.body == b""
    assert r.exchanges[2].response.body == b'{"users": []}'


def test_100_continue_is_skipped():
    c = Conv()
    c.send(True, b"POST /up HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc")
    c.send(False, b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
    r = analyze(simple(c))
    assert len(r.exchanges) == 1
    assert r.exchanges[0].response.status == 201
    assert r.exchanges[0].request.body == b"abc"


def test_capture_started_mid_connection():
    c = Conv(handshake=False, c_port=40000, s_port=8080)
    c.send(False, b"tail of an earlier response body")   # garbage before the first full message
    c.send(True, REQ)
    c.send(False, RESP)
    r = analyze(simple(c))
    assert len(r.exchanges) == 1
    assert r.exchanges[0].client.endswith(":40000")
    assert r.exchanges[0].response.status == 200


def test_missing_segment_marks_truncated():
    body = b"y" * 2000
    c = Conv()
    c.send(True, REQ)
    segs = c.send(False, b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n" + body, mss=400)
    pkts = [(c, p) for p in c.packets if p is not segs[2]]    # drop one segment
    r = analyze(to_pcap(pkts))
    assert r.exchanges[0].response.truncated


def test_unanswered_request():
    c = Conv()
    c.send(True, REQ)
    r = analyze(simple(c))
    assert r.exchanges[0].response is None
    assert r.stats["unanswered_requests"] == 1


@pytest.mark.parametrize("kw", [{"ng": True}, {"linktype": "null"}, {"linktype": "raw"}])
def test_other_file_formats_and_link_types(kw):
    c = Conv()
    c.send(True, REQ)
    c.send(False, RESP)
    assert len(analyze(simple(c, **kw)).exchanges) == 1


def test_non_http_traffic_is_reported_separately():
    c = Conv(s_port=5432)
    c.send(True, b"\x00\x00\x00\x08\x04\xd2\x16\x2f")       # binary protocol (e.g. postgres)
    c.send(False, b"N")
    r = analyze(simple(c))
    assert r.exchanges == []
    assert r.other_streams[0].protocol == "unknown"


def test_findings():
    c = Conv()
    c.send(True, b'POST /login HTTP/1.1\r\nHost: a\r\nAuthorization: Basic dTpw\r\nContent-Length: 17\r\n\r\n{"password": "x"}')
    c.send(False, b"HTTP/1.1 200 OK\r\nSet-Cookie: s=1\r\nServer: nginx/1.18.0\r\nContent-Length: 0\r\n\r\n")
    types = {f["type"] for f in analyze(simple(c)).findings}
    assert {"credentials-in-cleartext", "secret-in-cleartext", "insecure-cookie", "version-disclosure"} <= types


def test_invalid_file():
    with pytest.raises(PcapError):
        analyze(io.BytesIO(b"this is not a pcap file at all"))


@pytest.mark.skipif(not SAMPLE.exists(), reason="sample capture not present")
def test_sample_capture_regression():
    r = analyze(SAMPLE)
    s = r.summary()
    assert s["http_requests"] == 50
    assert s["unanswered_requests"] == 0
    assert s["encrypted_connections"] == 3
    assert list(s["tls_hosts"]) == ["api.secure-shop.test"]
    big = [e for e in r.exchanges if e.path == "/echo" and len(e.request.body) > 100_000]
    assert big and big[0].response.status == 200
    d = r.to_dict()
    json.dumps(d)                                            # fully serialisable


@pytest.mark.parametrize("path,expected", [
    ("/products/42", "/products/{id}"),
    ("/users/7/orders/1001", "/users/{id}/orders/{id}"),
    ("/items/3f2b8c1e-9d4a-4c2b-8e1f-0a1b2c3d4e5f", "/items/{uuid}"),
    ("/files/9f86d081884c7d659a2feaa0c55ad015", "/files/{hash}"),
    ("/reports/2026-12-08", "/reports/{date}"),
    ("/api/v1/users", "/api/v1/users"),            # version prefix and words untouched
    ("/users/me", "/users/me"),
    ("/", "/"),
])
def test_path_template(path, expected):
    from analyzer.templating import path_template
    assert path_template(path) == expected


def test_group_params_frequency():
    c = Conv()
    for pid in (1, 2, 3, 2):
        c.send(True, b"GET /products/%d HTTP/1.1\r\nHost: shop\r\n\r\n" % pid)
        c.send(False, RESP)
    r = analyze(simple(c))
    assert len(r.url_frequency()) == 3                       # literal URLs
    grouped = r.url_frequency(group_params=True)
    assert len(grouped) == 1
    assert grouped[0]["url"] == "http://shop/products/{id}"
    assert grouped[0]["count"] == 4 and grouped[0]["distinct_urls"] == 3
