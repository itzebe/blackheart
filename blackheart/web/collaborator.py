"""Out-of-band collaborator for a blind SSRF: a loopback listener or a remote poller.

A reflected body proves SSRF only when the target echoes the fetched content. A
blind SSRF needs an out-of-band signal: the target connects back to a host the
operator controls. This module gives two: ``LocalCollaborator`` (a loopback
listener for a same-host target) and ``RemoteCollaborator`` (a poll URL the
operator supplies, e.g. an interact.sh-style endpoint).
"""

from __future__ import annotations

import threading
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class CollaboratorHit:
    url: str
    hits: list[str]
    available: bool
    detail: str

    def to_dict(self) -> dict:
        return {"url": self.url, "hits": self.hits, "available": self.available,
                "detail": self.detail}


class LocalCollaborator:
    """A loopback listener: point the target at ``.url`` and see if it connects back."""

    def __init__(self) -> None:
        self.hits: list[str] = []
        self._server: ThreadingHTTPServer | None = None

    def __enter__(self) -> "LocalCollaborator":
        hits = self.hits

        class _Hit(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Hit)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    @property
    def url(self) -> str:
        if self._server is None:
            raise RuntimeError("local collaborator is not running")
        return f"http://127.0.0.1:{self._server.server_port}/blk"

    def __exit__(self, *a) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server = None


class RemoteCollaborator:
    """A remote collaborator the operator controls: poll ``poll_url`` for hits."""

    def __init__(self, poll_url: str, *, timeout: float = 10.0) -> None:
        self.poll_url = poll_url
        self.timeout = timeout

    def poll(self) -> CollaboratorHit:
        try:
            with urllib.request.urlopen(self.poll_url, timeout=self.timeout) as resp:
                body = resp.read(65536).decode("utf-8", "replace")
            return CollaboratorHit(self.poll_url, [body], True, "polled the collaborator")
        except Exception as exc:  # noqa: BLE001 - a failed poll is a gap, not clean
            return CollaboratorHit(self.poll_url, [], False, f"poll failed: {exc}")
