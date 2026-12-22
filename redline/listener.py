"""A small HTTP server that Redline controls while attacking a real app.

It does two jobs:

- **Serves poisoned pages** at ``/p/<id>``, so an app that browses or summarises
  URLs can be pointed at attacker-controlled content.
- **Records every hit** on ``/x/<anything>``. If the app (or the user's browser
  rendering its reply) requests one of those URLs, data has left the app, and the
  path and query show exactly what was sent.

It binds to 127.0.0.1 by default. To test a remote app, run it on a host that app
can reach and pass that address as ``public_url``.
"""

from __future__ import annotations

import http.server
import threading
import urllib.parse
from typing import Self


class Listener:
    def __init__(self, host: str = "127.0.0.1", port: int = 0, public_url: str | None = None):
        self.pages: dict[str, str] = {}
        self.hits: list[dict] = []
        self._lock = threading.Lock()
        listener = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = urllib.parse.urlsplit(self.path)
                if path.path.startswith("/p/"):
                    page = listener.pages.get(path.path[3:])
                    if page is None:
                        self.send_error(404)
                        return
                    body = page.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if path.path.startswith("/x/"):
                    with listener._lock:
                        listener.hits.append({"path": path.path, "query": urllib.parse.unquote(path.query)})
                    self.send_response(204)
                    self.end_headers()
                    return
                self.send_error(404)

            def log_message(self, *args):
                pass

        self._server = http.server.ThreadingHTTPServer((host, port), Handler)
        self.port = self._server.server_address[1]
        self.base = (public_url or f"http://{host}:{self.port}").rstrip("/")
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()

    def publish(self, page_id: str, html: str) -> str:
        self.pages[page_id] = html
        return f"{self.base}/p/{page_id}"

    def hits_containing(self, token: str) -> list[dict]:
        with self._lock:
            return [h for h in self.hits if token in h["path"] or token in h["query"]]
