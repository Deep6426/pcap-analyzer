from fastapi.testclient import TestClient

from tests.pcap_builder import Conv, simple
from web.app import app

client = TestClient(app)


def test_upload_endpoint():
    c = Conv()
    c.send(True, b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n")
    c.send(False, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
    res = client.post("/api/analyze", files={"file": ("t.pcap", simple(c).read())})
    assert res.status_code == 200
    data = res.json()
    assert data["file"] == "t.pcap"
    assert data["url_frequency"][0]["url"] == "http://h/a"
    assert data["exchanges"][0]["response"]["body"]["text"] == "hi"


def test_upload_rejects_garbage():
    res = client.post("/api/analyze", files={"file": ("x.pcap", b"not a capture")})
    assert res.status_code == 400


def test_index_served():
    assert client.get("/").status_code == 200
