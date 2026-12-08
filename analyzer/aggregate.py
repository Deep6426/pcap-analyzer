"""Stage 5: URL frequency, statistics, body rendering, and JSON-ready output."""
from __future__ import annotations

import base64
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .models import Exchange, HttpMessage, OtherStream, header
from .templating import path_template

TEXT_TYPES = ("text/", "application/json", "application/xml", "application/javascript",
              "application/x-www-form-urlencoded", "+json", "+xml", "application/graphql")


@dataclass
class AnalysisResult:
    file: str
    exchanges: List[Exchange]
    other_streams: List[OtherStream]
    stats: dict
    findings: List[dict] = field(default_factory=list)

    # ---------------------------------------------------------- frequency
    def url_frequency(self, by_method: bool = True, ignore_query: bool = True,
                      group_params: bool = False) -> List[dict]:
        """One row per endpoint, most frequent first.

        group_params=True merges URLs that differ only in path parameters
        (/products/1, /products/2 -> /products/{id}); the query string is then always ignored.
        """
        groups: Dict[tuple, List[Exchange]] = defaultdict(list)
        for e in self.exchanges:
            if group_params:
                url = f"http://{e.host}{path_template(e.path)}"
            else:
                url = f"http://{e.host}{e.path}" if ignore_query else e.url
            key = (e.request.method if by_method else "*", url)
            groups[key].append(e)
        rows = []
        for (method, url), items in groups.items():
            statuses = Counter(str(x.response.status) if x.response else "no response" for x in items)
            durations = [x.duration_ms for x in items if x.duration_ms is not None]
            rows.append({
                "method": method, "url": url, "count": len(items),
                "statuses": dict(statuses.most_common()),
                "avg_ms": round(sum(durations) / len(durations), 2) if durations else None,
                "distinct_urls": len({x.url for x in items}),
                "exchange_ids": [x.id for x in items],
            })
        rows.sort(key=lambda r: (-r["count"], r["url"], r["method"]))
        return rows

    def summary(self) -> dict:
        ex = self.exchanges
        status = Counter(e.response.status for e in ex if e.response)
        return {
            **self.stats,
            "http_requests": len(ex),
            "unique_urls": len({(e.host, e.path) for e in ex}),
            "unique_endpoints": len({(e.request.method, e.host, e.path) for e in ex}),
            "endpoint_templates": len({(e.request.method, e.host, path_template(e.path)) for e in ex}),
            "hosts": dict(Counter(e.host for e in ex).most_common()),
            "methods": dict(Counter(e.request.method for e in ex).most_common()),
            "status_codes": {str(k): v for k, v in sorted(status.items())},
            "status_classes": dict(Counter(f"{s // 100}xx" for s in status.elements())),
            "encrypted_connections": sum(1 for o in self.other_streams if o.protocol == "TLS"),
            "tls_hosts": dict(Counter(o.sni or o.server for o in self.other_streams
                                      if o.protocol == "TLS").most_common()),
        }

    # ---------------------------------------------------------- export
    def to_dict(self, max_body: int = 65536, by_method: bool = True, ignore_query: bool = True,
                group_params: bool = False) -> dict:
        return {
            "file": self.file,
            "summary": self.summary(),
            "url_frequency": self.url_frequency(by_method, ignore_query, group_params),
            "endpoint_templates": self.url_frequency(by_method=True, group_params=True),
            "exchanges": [exchange_to_dict(e, max_body) for e in self.exchanges],
            "non_http_connections": [o.__dict__ for o in self.other_streams],
            "findings": self.findings,
        }


# -------------------------------------------------------------- bodies
def is_textual(content_type: str, body: bytes) -> bool:
    if any(t in content_type for t in TEXT_TYPES):
        return True
    if not content_type and body:
        try:
            body[:4096].decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return False


def render_body(msg: HttpMessage, max_body: int = 65536) -> dict:
    body = msg.body
    out = {"size": len(body), "wire_size": len(msg.raw_body), "content_type": msg.content_type,
           "truncated_in_capture": msg.truncated, "notes": msg.notes}
    if not body:
        out.update(kind="empty", text="")
        return out
    if is_textual(msg.content_type, body):
        text = body.decode("utf-8", "replace")
        kind = "text"
        if "json" in msg.content_type or text.lstrip()[:1] in ("{", "["):
            try:
                text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
                kind = "json"
            except ValueError:
                pass
        out["kind"] = kind
        out["display_truncated"] = len(text) > max_body
        out["text"] = text[:max_body]
    else:
        out["kind"] = "binary"
        out["hex_preview"] = body[:64].hex(" ")
        out["base64"] = base64.b64encode(body[:max_body]).decode()
        out["display_truncated"] = len(body) > max_body
    return out


def exchange_to_dict(e: Exchange, max_body: int = 65536) -> dict:
    r = e.request
    d = {
        "id": e.id, "connection": e.conn_id, "client": e.client, "server": e.server,
        "url": e.url, "host": e.host, "path": e.path, "query": e.query,
        "path_template": path_template(e.path),
        "duration_ms": e.duration_ms,
        "request": {"ts": r.ts, "method": r.method, "target": r.target, "version": r.version,
                    "headers": [list(h) for h in r.headers], "body": render_body(r, max_body)},
        "response": None,
    }
    if e.response:
        s = e.response
        d["response"] = {"ts": s.ts, "status": s.status, "reason": s.reason, "version": s.version,
                         "headers": [list(h) for h in s.headers], "body": render_body(s, max_body)}
    return d


# -------------------------------------------------------------- observations
SENSITIVE_KEYS = ("password", "passwd", "pwd", "token", "secret", "api_key", "apikey", "access_token")


def find_issues(exchanges: List[Exchange]) -> List[dict]:
    """Lightweight API-security observations about the plaintext traffic."""
    found: Dict[tuple, dict] = {}

    def add(kind, severity, e: Exchange, detail, per_host=False):
        key = (kind, e.host) if per_host else (kind, e.request.method, e.host, e.path)
        if key in found:
            if e.id not in found[key]["exchange_ids"]:
                found[key]["exchange_ids"].append(e.id)
            return
        where = e.host if per_host else f"{e.request.method} {e.host}{e.path}"
        found[key] = {"type": kind, "severity": severity, "endpoint": where,
                      "detail": detail, "exchange_ids": [e.id]}

    for e in exchanges:
        req, resp = e.request, e.response
        if header(req.headers, "Authorization"):
            add("credentials-in-cleartext", "high", e, "Authorization header sent over unencrypted HTTP")
        body_text = req.body[:65536].decode("utf-8", "ignore").lower() if req.body else ""
        q = e.query.lower()
        hits = sorted({k for k in SENSITIVE_KEYS if f'"{k}"' in body_text or f"{k}=" in body_text or f"{k}=" in q})
        if hits:
            add("secret-in-cleartext", "high", e, f"Sensitive field(s) {', '.join(hits)} sent over unencrypted HTTP")
        if resp:
            for k, v in resp.headers:
                if k.lower() == "set-cookie":
                    missing = [f for f in ("Secure", "HttpOnly") if f.lower() not in v.lower()]
                    if missing:
                        add("insecure-cookie", "medium", e, f"Set-Cookie without {' / '.join(missing)}")
            srv = header(resp.headers, "Server") or header(resp.headers, "X-Powered-By")
            if srv and any(ch.isdigit() for ch in srv):
                add("version-disclosure", "low", e, f"Server software/version exposed: '{srv}'", per_host=True)
            if resp.status >= 500:
                add("server-error", "medium", e, f"Server returned {resp.status}")
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(found.values(), key=lambda f: (order[f["severity"]], f["endpoint"]))
