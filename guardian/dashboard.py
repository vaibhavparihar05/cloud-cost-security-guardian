"""Local dashboard server (Python standard library only, zero dependencies).

Serves the HTML report at / and the machine-readable result at
/api/findings. Binds to 127.0.0.1 by default: this is a local viewing tool,
not a hardened public web service, and it should not be exposed to the
internet as-is.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from .models import ScanResult
from .report import to_html


def make_server(result: ScanResult, host: str = "127.0.0.1",
                port: int = 8765) -> HTTPServer:
    html_body = to_html(result).encode()
    json_body = json.dumps(result.to_dict(), indent=2).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - stdlib naming
            if self.path in ("/", "/index.html"):
                body, ctype = html_body, "text/html; charset=utf-8"
            elif self.path == "/api/findings":
                body, ctype = json_body, "application/json"
            elif self.path == "/healthz":
                body, ctype = b'{"status": "ok"}', "application/json"
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"not found")
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep the console quiet
            pass

    return HTTPServer((host, port), Handler)


def serve(result: ScanResult, host: str = "127.0.0.1", port: int = 8765) -> None:
    server = make_server(result, host, port)
    print(f"Dashboard: http://{host}:{port}/  (Ctrl+C to stop)")
    print(f"JSON API:  http://{host}:{port}/api/findings")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
