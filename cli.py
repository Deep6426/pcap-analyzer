"""Command-line interface.

Examples:
  python cli.py samples/sample.pcap                 # summary + URL frequency table
  python cli.py samples/sample.pcap --details       # every request/response with headers and bodies
  python cli.py samples/sample.pcap --filter /login --details
  python cli.py samples/sample.pcap --json report.json
  python cli.py samples/sample.pcap --keep-query --no-method   # count full URLs incl. query string
  python cli.py samples/sample.pcap --group-params             # /products/1, /products/2 -> /products/{id}
"""
import argparse
import json
import sys

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from analyzer import PcapError, analyze
from analyzer.aggregate import exchange_to_dict

STATUS_COLOR = {"2": "green", "3": "cyan", "4": "yellow", "5": "red"}


def status_text(code) -> str:
    c = STATUS_COLOR.get(str(code)[0], "white")
    return f"[{c}]{code}[/{c}]"


def print_summary(con: Console, result):
    s = result.summary()
    lines = [
        f"[bold]File:[/] {result.file}",
        f"[bold]Packets:[/] {s['packets']}  (TCP {s['tcp_packets']})   "
        f"[bold]TCP connections:[/] {s['tcp_connections']}   [bold]HTTP connections:[/] {s['http_connections']}",
        f"[bold]HTTP requests:[/] {s['http_requests']}   [bold]Unique URLs:[/] {s['unique_urls']}   "
        f"[bold]Unique endpoints:[/] {s['unique_endpoints']}   "
        f"[bold]Endpoint patterns:[/] {s['endpoint_templates']}",
        "[bold]Methods:[/] " + ", ".join(f"{k} {v}" for k, v in s["methods"].items()),
        "[bold]Status codes:[/] " + ", ".join(f"{status_text(k)} x{v}" for k, v in s["status_codes"].items()),
        "[bold]Hosts:[/] " + ", ".join(f"{k} ({v})" for k, v in s["hosts"].items()),
    ]
    if s["encrypted_connections"]:
        lines.append(f"[bold]Encrypted (TLS) connections:[/] {s['encrypted_connections']} - "
                     + ", ".join(f"{h} ({n})" for h, n in list(s["tls_hosts"].items())[:8])
                     + "  [dim](contents not readable without TLS keys)[/]")
    if s["unanswered_requests"]:
        lines.append(f"[yellow]Requests without a captured response: {s['unanswered_requests']}[/]")
    con.print(Panel("\n".join(lines), title="PCAP HTTP Analyzer", border_style="blue"))


def print_frequency(con: Console, rows, grouped=False):
    title = "Endpoint frequency (path parameters grouped)" if grouped else "URL frequency"
    t = Table(title=title, box=box.SIMPLE_HEAVY, show_lines=False)
    t.add_column("#", justify="right", style="dim")
    t.add_column("Count", justify="right", style="bold")
    t.add_column("Method")
    t.add_column("Endpoint" if grouped else "URL", overflow="fold")
    if grouped:
        t.add_column("Distinct URLs", justify="right")
    t.add_column("Status codes")
    t.add_column("Avg ms", justify="right")
    for i, r in enumerate(rows, 1):
        extra = [str(r["distinct_urls"])] if grouped else []
        t.add_row(str(i), str(r["count"]), r["method"], r["url"], *extra,
                  " ".join(f"{status_text(k)}x{v}" for k, v in r["statuses"].items()),
                  "" if r["avg_ms"] is None else f"{r['avg_ms']:.2f}")
    con.print(t)


def print_findings(con: Console, findings):
    if not findings:
        return
    t = Table(title="Security observations (plaintext HTTP)", box=box.SIMPLE)
    for c in ("Severity", "Type", "Where", "Detail", "Seen"):
        t.add_column(c)
    col = {"high": "red", "medium": "yellow", "low": "cyan"}
    for f in findings:
        t.add_row(f"[{col[f['severity']]}]{f['severity']}[/]", f["type"], f["endpoint"], f["detail"],
                  str(len(f["exchange_ids"])))
    con.print(t)


def print_body(con: Console, body: dict):
    if body["kind"] == "empty":
        con.print("  [dim](no body)[/]")
        return
    meta = f"{body['size']} bytes" + (f", {body['wire_size']} on the wire" if body["wire_size"] != body["size"] else "")
    if body.get("truncated_in_capture"):
        meta += ", [yellow]incomplete in capture[/]"
    con.print(f"  [dim]Body ({meta})[/]")
    if body["kind"] == "binary":
        con.print(f"  [dim]binary - first bytes:[/] {body['hex_preview']}")
        return
    text = body["text"]
    if len(text) > 3000:
        text = text[:3000] + f"\n... [{len(body['text']) - 3000} more characters, see --json]"
    lexer = "json" if body["kind"] == "json" else ("html" if "html" in body["content_type"] else "text")
    con.print(Syntax(text, lexer, word_wrap=True, background_color="default"))


def print_details(con: Console, result, url_filter, max_body):
    for e in result.exchanges:
        if url_filter and url_filter not in e.url:
            continue
        d = exchange_to_dict(e, max_body)
        rq, rs = d["request"], d["response"]
        title = f"#{d['id']}  {rq['method']} {d['url']}"
        if rs:
            title += f"  ->  {rs['status']} {rs['reason']}  ({d['duration_ms']} ms)"
        con.rule(f"[bold]{title}[/]", align="left")
        con.print(f"[dim]{d['client']} -> {d['server']}  (connection {d['connection']})[/]")
        con.print("[bold cyan]Request headers[/]")
        con.print(f"  {rq['method']} {rq['target']} {rq['version']}")
        for k, v in rq["headers"]:
            con.print(f"  [blue]{k}[/]: {v}", highlight=False)
        print_body(con, rq["body"])
        if rs:
            con.print("[bold magenta]Response headers[/]")
            con.print(f"  {rs['version']} {status_text(rs['status'])} {rs['reason']}")
            for k, v in rs["headers"]:
                con.print(f"  [magenta]{k}[/]: {v}", highlight=False)
            print_body(con, rs["body"])
        else:
            con.print("[yellow]No response captured[/]")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Extract HTTP requests/responses and URL frequency from a pcap file.")
    ap.add_argument("pcap", help="path to a .pcap or .pcapng file")
    ap.add_argument("--details", action="store_true", help="print every request/response with headers and bodies")
    ap.add_argument("--filter", metavar="TEXT", help="only show URLs containing TEXT")
    ap.add_argument("--json", metavar="FILE", help="write the full analysis to a JSON file ('-' for stdout)")
    ap.add_argument("--keep-query", action="store_true", help="count URLs including their query string")
    ap.add_argument("--no-method", action="store_true", help="count URLs regardless of HTTP method")
    ap.add_argument("--group-params", "-g", action="store_true",
                    help="group URLs that differ only in path parameters (/users/1, /users/2 -> /users/{id})")
    ap.add_argument("--max-body", type=int, default=65536, help="max body characters to include (default 65536)")
    a = ap.parse_args(argv)

    try:
        result = analyze(a.pcap)
    except FileNotFoundError:
        sys.exit(f"error: file not found: {a.pcap}")
    except PcapError as e:
        sys.exit(f"error: {e}")

    if a.json:
        data = result.to_dict(a.max_body, by_method=not a.no_method, ignore_query=not a.keep_query,
                              group_params=a.group_params)
        if a.json == "-":
            print(json.dumps(data, indent=2, ensure_ascii=False))
            return
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    con = Console()
    print_summary(con, result)
    rows = result.url_frequency(by_method=not a.no_method, ignore_query=not a.keep_query,
                                group_params=a.group_params)
    if a.filter:
        rows = [r for r in rows if a.filter in r["url"]]
    print_frequency(con, rows, grouped=a.group_params)
    print_findings(con, result.findings)
    if a.details:
        print_details(con, result, a.filter, a.max_body)
    if a.json:
        con.print(f"[green]Full report written to {a.json}[/]")


if __name__ == "__main__":
    main()
