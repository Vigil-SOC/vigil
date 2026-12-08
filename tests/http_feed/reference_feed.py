"""Reference feed for Vigil's HTTP feed contract, version 1 (docs/http-feed.md).

Standard library only. Serves findings held in memory over HTTPS:

    python -m tests.http_feed.reference_feed --cert cert.pem --key key.pem \
        --port 8443 --token secret

    GET  /feed?cursor=<c>&limit=<n>   the contract (Bearer token required)
    POST /emit?n=<n>&kind=<kind>      append n findings; kind is one of
                                      plain, netflow, nosev, bad, spoof, hostile

Paths that break the contract on purpose, for checking that Vigil refuses
them: /redirect (302 to /feed), /big (an 11 MB body), /contract2, /notjson.

The cursor is the index of the next finding, as a string. ``latest`` answers
with no findings and the current end, so a new subscriber starts from now.
"""

from __future__ import annotations

import argparse
import json
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FINDINGS: list = []
LOCK = threading.Lock()


def _now(offset: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset)).isoformat()


def _flows(n: int) -> list:
    return [
        {
            "source_ip": "10.0.4.17",
            "destination_ip": "203.0.113.50",
            "destination_port": 443,
            "protocol": "TCP",
            "timestamp": _now(i - n),
            "forward_bytes": 1200 + i,
            "backward_bytes": 64000 + 10 * i,
            "forward_packets": 12,
            "backward_packets": 48,
        }
        for i in range(n)
    ]


def _make(i: int, kind: str) -> dict:
    base = {"id": f"det-{i}", "timestamp": _now()}
    if kind == "bad":
        return {"id": f"det-{i}"}  # no timestamp: dropped and counted
    if kind == "hostile":
        # Values that overflow when read: dropped and counted, never stall the page.
        if i % 2:
            return {**base, "timestamp": "9999-12-31T23:59:59-01:00"}
        return {**base, "anomaly_score": 10**400}
    if kind == "nosev":
        return {**base, "title": f"Unscored detection {i}"}
    if kind == "netflow":
        # No title or description: Vigil derives them from the flow digest.
        # The feed's own digest is ignored.
        return {
            **base,
            "severity": "medium",
            "entity_context": {"netflow_digest": {"flows": 999999}},
            "source_evidence": {
                "telemetry_kind": "netflow",
                "schema_id": "reference.netflow.v1",
                "records": _flows(150),
                "total_records": 150,
            },
        }
    if kind == "spoof":
        # Vigil ignores both: it builds the id and sets the source itself.
        return {
            **base,
            "severity": "low",
            "title": f"Spoofing detection {i}",
            "finding_id": "spoofed-id",
            "data_source": "crowdstrike",
        }
    return {
        **base,
        "title": f"Beaconing from 10.0.4.17 ({i})",
        "description": "Periodic outbound connections at a fixed interval.",
        "severity": "high",
        "anomaly_score": 0.91,
        "mitre_predictions": {"T1071.001": 0.8},
        "entity_context": {"src_ips": ["10.0.4.17"], "dst_ips": ["203.0.113.50"]},
    }


class Handler(BaseHTTPRequestHandler):
    token = ""

    def _send(self, status: int, body: bytes = b"", headers: dict = None) -> None:
        self.send_response(status)
        for k, v in (headers or {"Content-Type": "application/json"}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: dict) -> None:
        self._send(200, json.dumps(obj).encode())

    def do_POST(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path != "/emit":
            return self._send(404)
        n, kind = int(q.get("n", ["1"])[0]), q.get("kind", ["plain"])[0]
        with LOCK:
            start = len(FINDINGS)
            FINDINGS.extend(_make(start + i, kind) for i in range(n))
            self._json({"emitted": n, "total": len(FINDINGS)})

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        if self.headers.get("Authorization") != f"Bearer {self.token}":
            return self._send(401, b'{"error": "unauthorized"}')
        if url.path == "/redirect":
            return self._send(302, headers={"Location": "/feed"})
        if url.path == "/big":
            return self._send(200, b'{"pad": "' + b"x" * (11 * 1024 * 1024) + b'"}')
        if url.path == "/contract2":
            return self._json({"contract": 2, "findings": [], "next_cursor": "0"})
        if url.path == "/notjson":
            return self._send(200, b"<html>not a feed</html>")
        if url.path != "/feed":
            return self._send(404)
        q = parse_qs(url.query)
        cursor = q.get("cursor", ["latest"])[0]
        limit = min(int(q.get("limit", ["100"])[0]), 500)
        with LOCK:
            end = len(FINDINGS)
            if cursor == "latest":
                return self._json(
                    {"contract": 1, "findings": [], "next_cursor": str(end), "has_more": False}
                )
            start = int(cursor)
            page = FINDINGS[start : start + limit]
        nxt = start + len(page)
        self._json(
            {"contract": 1, "findings": page, "next_cursor": str(nxt), "has_more": nxt < end}
        )

    def log_message(self, fmt: str, *args) -> None:
        print(f"{self.address_string()} {fmt % args}", flush=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--token", required=True)
    args = p.parse_args()
    Handler.token = args.token
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"reference feed on https://{args.host}:{args.port}/feed", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
