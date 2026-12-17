#!/usr/bin/env python3
"""Minimal standalone DMZ web service for VANTAGE dmz-web01 (zero third-party dependencies)."""

from __future__ import annotations

import argparse
import http.server
import json
import ssl
from datetime import UTC, datetime


class VantageDmzHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path in ("/", "/healthz"):
            body = json.dumps(
                {
                    "service": "vantage-dmz-portal",
                    "host": "dmz-web01",
                    "status": "ok",
                    "timestamp_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        print(f"[dmz-web01] {self.address_string()} - {format % args}")


def main() -> None:
    parser = argparse.ArgumentParser(description="VANTAGE DMZ portal HTTPS/HTTP server")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--cert", help="Path to TLS certificate PEM")
    parser.add_argument("--key", help="Path to TLS private key PEM")
    args = parser.parse_args()

    httpd = http.server.ThreadingHTTPServer((args.bind, args.port), VantageDmzHandler)
    if args.cert and args.key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"VANTAGE DMZ web service listening on {args.bind}:{args.port}")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
