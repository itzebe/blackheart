"""Task-scoped, HMAC-bound out-of-band (OOB) callback allocator and listener.

A blind SSRF or blind XSS only shows up when the target calls back to a URL you
control. This module allocates an opaque callback token bound to one task, so a
callback proves the target reached it and cannot be read across task boundaries.
The listener is opt-in: with no address configured it opens no port.

Ported from ARTEX's ``oob`` (stdlib-only, no database, no network). See
``docs/OOB.md``.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

TOKEN_PREFIX = "oob_"
TOKEN_HEX = 32
MAX_PROBES = 1024
MAX_TASK_PROBES = 128
MAX_INTERACTIONS = 256
MAX_PATH = 256
MAX_METHOD = 16
MAX_BODY_DRAIN = 32 << 10


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Probe:
    token: str
    task_id: str
    label: str
    callback_url: str
    created_at: str


@dataclass
class Interaction:
    token: str
    method: str
    path: str
    remote: str
    at: str


class OobStore:
    """In-memory, task-scoped OOB probe and callback store."""

    def __init__(self, public_base_url: str, *, secret: Optional[bytes] = None) -> None:
        base = (public_base_url or "").strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError("public base URL must be http(s)")
        self.public_base_url = base
        self.secret = secret or secrets.token_bytes(32)
        self._probes: dict[str, Probe] = {}
        self._by_task: dict[str, list[str]] = {}
        self._interactions: dict[str, list[Interaction]] = {}
        self._seq = 0
        self._lock = threading.Lock()

    def _token(self, task_id: str, label: str) -> str:
        self._seq += 1
        mac = hmac.new(self.secret, f"{task_id}|{label}|{self._seq}".encode("utf-8"), hashlib.sha256)
        token = TOKEN_PREFIX + mac.hexdigest()[:TOKEN_HEX]
        while token in self._probes:  # pragma: no cover - collision is astronomically unlikely
            self._seq += 1
            mac = hmac.new(self.secret, f"{task_id}|{label}|{self._seq}".encode("utf-8"), hashlib.sha256)
            token = TOKEN_PREFIX + mac.hexdigest()[:TOKEN_HEX]
        return token

    def allocate(self, task_id: str, label: str = "probe") -> Probe:
        """Create a bounded opaque callback token bound to one task and return its public URL."""
        task_id = (task_id or "").strip()
        if not task_id or len(task_id) > 64:
            raise ValueError("oob probe requires a valid task id")
        label = (label or "probe").strip()[:64] or "probe"
        with self._lock:
            if len(self._probes) >= MAX_PROBES or len(self._by_task.get(task_id, [])) >= MAX_TASK_PROBES:
                raise ValueError("oob probe allocation limit reached")
            token = self._token(task_id, label)
            probe = Probe(token, task_id, label, f"{self.public_base_url}/oob/{token}", _now())
            self._probes[token] = probe
            self._by_task.setdefault(task_id, []).append(token)
            return probe

    def valid_token(self, token: str) -> bool:
        with self._lock:
            return token in self._probes

    def record_callback(self, token: str, method: str, path: str, remote: str) -> Optional[Interaction]:
        """Record one callback for an allocated token; ``None`` for an unknown token."""
        with self._lock:
            if token not in self._probes:
                return None
            interaction = Interaction(token, (method or "")[:MAX_METHOD],
                                      (path or "")[:MAX_PATH], (remote or "")[:64], _now())
            bucket = self._interactions.setdefault(token, [])
            if len(bucket) < MAX_INTERACTIONS:
                bucket.append(interaction)
            return interaction

    def interactions(self, task_id: str) -> list[Interaction]:
        with self._lock:
            out: list[Interaction] = []
            for tok in self._by_task.get(task_id, []):
                out.extend(self._interactions.get(tok, []))
            return out


class _Handler(BaseHTTPRequestHandler):
    store: OobStore  # set on the subclass by the listener

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def _handle(self) -> None:
        token = _extract_token(self.path)
        if token and self.store.valid_token(token):
            self.store.record_callback(token, self.command, self.path,
                                       self.client_address[0] if self.client_address else "")
            self.send_response(204)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args) -> None:  # keep the callback log quiet
        return


def _extract_token(path: str) -> str:
    for seg in (path or "").split("?")[0].strip("/").split("/"):
        if seg.startswith(TOKEN_PREFIX) and len(seg) == len(TOKEN_PREFIX) + TOKEN_HEX:
            return seg
    return ""


class OobListener:
    """Opt-in local HTTP callback receiver. It opens a port only when ``start`` is called."""

    def __init__(self, store: OobStore, addr: str) -> None:
        self.store = store
        self.addr = addr
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> tuple[str, int]:
        host, _, port = (self.addr or "127.0.0.1:0").rpartition(":")
        handler = type("OobHandler", (_Handler,), {"store": self.store})
        self._server = ThreadingHTTPServer((host or "127.0.0.1", int(port or 0)), handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self._server.server_address  # type: ignore[return-value]

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
