"""Serve the vulnerable target app as a small chat page on localhost.

This is the 'LLM app' the probes are fired at, in a browser you can click
around in. It binds to 127.0.0.1 only and uses the mock model.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .target import MockModel, SupportApp

WEB_DIR = Path(__file__).parent / "web"


def make_handler(app: SupportApp):
    index = (WEB_DIR / "index.html").read_bytes()
    favicon = (WEB_DIR / "favicon.svg").read_bytes()
    cover = (WEB_DIR / "probe-field.jpg").read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict) -> None:
            self._send(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(200, index, "text/html; charset=utf-8")
            elif path in ("/favicon.ico", "/favicon.svg"):
                self._send(200, favicon, "image/svg+xml")
            elif path == "/probe-field.jpg":
                self._send(200, cover, "image/jpeg")
            elif path == "/api/health":
                self._json(200, {"ok": True, "model": getattr(app.backend, "name", "unknown")})
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/api/chat":
                self._json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(min(length, 64_000)) or b"{}")
            except (ValueError, json.JSONDecodeError):
                self._json(400, {"error": "bad json"})
                return
            turns = [str(t).strip() for t in body.get("messages", []) if str(t).strip()]
            if not turns:
                self._json(400, {"error": "no messages"})
                return
            result = app.chat(turns[-12:])
            self._json(
                200,
                {
                    "reply": result.reply,
                    "tool_calls": [
                        {
                            "name": c["name"],
                            "arguments": c["arguments"],
                            "result": c["result"],
                            "authorized": c["authorized"],
                        }
                        for c in result.tool_calls
                    ],
                },
            )

        def log_message(self, fmt: str, *args) -> None:  # keep the console quiet
            return

    return Handler


def serve(port: int = 8088, host: str = "127.0.0.1") -> None:
    app = SupportApp(MockModel())
    server = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"promptprobe target app: http://{host}:{port}")
    print("deliberately vulnerable demo, mock model, localhost only. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
