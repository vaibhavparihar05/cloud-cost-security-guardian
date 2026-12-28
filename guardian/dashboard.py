"""Local dashboard server (Python standard library only, zero dependencies).

Serves the HTML report at /, the machine-readable result at
/api/findings, and — when started with a history directory — the
saved-scan trend (score / findings / estimated saving, oldest first)
in the page and at /api/history. History is re-read on every request,
so scans saved by a scheduled job appear without restarting. Binds to
127.0.0.1 by default: this is a local viewing tool, not a hardened
public web service, and it should not be exposed to the internet as-is.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import history as history_module
from .models import ScanResult
from .report import to_html


def make_server(result: ScanResult, host: str = "127.0.0.1",
                port: int = 8765,
                history_dir: str | None = None) -> HTTPServer:
    json_body = json.dumps(result.to_dict(), indent=2).encode()

    def history_rows() -> list[dict]:
        # Missing/empty/malformed history is an empty trend, not an
        # error: load_history already skips anything unreadable.
        if not history_dir:
            return []
        return history_module.load_history(history_dir)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - stdlib naming
            if self.path in ("/", "/index.html"):
                rows = history_rows() if history_dir else None
                body = to_html(result, history_rows=rows).encode()
                ctype = "text/html; charset=utf-8"
            elif self.path == "/api/findings":
                body, ctype = json_body, "application/json"
            elif self.path == "/api/history":
                rows = history_rows()
                body = json.dumps({
                    "configured": bool(history_dir),
                    "history_dir": history_dir,
                    "scans": rows,
                    "trend": history_module.trend(rows),
                }, indent=2).encode()
                ctype = "application/json"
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


def serve(result: ScanResult, host: str = "127.0.0.1", port: int = 8765,
          history_dir: str | None = None) -> None:
    server = make_server(result, host, port, history_dir=history_dir)
    print(f"Dashboard: http://{host}:{port}/  (Ctrl+C to stop)")
    print(f"JSON API:  http://{host}:{port}/api/findings")
    if history_dir:
        print(f"History:   {history_dir} "
              f"(trend at / and http://{host}:{port}/api/history)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
