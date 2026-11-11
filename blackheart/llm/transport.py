"""HTTP transport for the LLM layer (mission Part 2).

The layer talks to providers through a tiny :class:`Transport` interface so that
the same adapter code can run against the real network, a deterministic fixture
(used by the simulation and the test suite), or a local server -- with no
third-party dependency. Only the Python standard library is used.

Two implementations:

  * :class:`UrllibTransport` -- real HTTPS via ``urllib.request``. It never
    retries (retry policy lives in the client) and never logs a credential.
  * :class:`MockTransport` -- a programmable in-process transport. A test or the
    zero-key demonstration registers a handler that maps a request to a canned
    response, including error responses, so fallback and error classification can
    be exercised without a network.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Optional, Protocol


@dataclass
class HttpResponse:
    status: int
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""          # set for a transport-level failure (no HTTP status)

    def json(self) -> dict:
        if not self.body:
            return {}
        try:
            return json.loads(self.body)
        except json.JSONDecodeError:
            return {}

    def header(self, name: str, default: str = "") -> str:
        lower = {k.lower(): v for k, v in self.headers.items()}
        return lower.get(name.lower(), default)


class TransportError(Exception):
    """A transport-level failure that never reached an HTTP status code."""

    def __init__(self, kind: str, message: str) -> None:
        self.kind = kind          # "timeout" | "unavailable" | "unknown"
        super().__init__(message)


class Transport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: Optional[dict] = None,
        timeout: float = 60.0,
    ) -> HttpResponse: ...


class UrllibTransport:
    """Real HTTP using the standard library. No credentials are ever logged."""

    def __init__(self, user_agent: str = "blackheart/1.0 (+multi-model)") -> None:
        self.user_agent = user_agent

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: Optional[dict] = None,
        timeout: float = 60.0,
    ) -> HttpResponse:
        data = None
        hdrs = {"User-Agent": self.user_agent, "Accept": "application/json"}
        hdrs.update(headers)
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https, operator-configured)
                return HttpResponse(
                    status=resp.status,
                    body=resp.read().decode("utf-8", "replace"),
                    headers=dict(resp.headers.items()),
                )
        except urllib.error.HTTPError as exc:
            # A non-2xx status is a normal HTTP response the adapter classifies.
            try:
                text = exc.read().decode("utf-8", "replace")
            except Exception:  # pragma: no cover - body already consumed
                text = ""
            return HttpResponse(status=exc.code, body=text,
                                headers=dict(exc.headers.items()) if exc.headers else {})
        except TimeoutError as exc:
            raise TransportError("timeout", str(exc)) from exc
        except urllib.error.URLError as exc:
            reason = str(exc.reason)
            kind = "timeout" if "timed out" in reason.lower() else "unavailable"
            raise TransportError(kind, reason) from exc
        except OSError as exc:
            raise TransportError("unavailable", str(exc)) from exc


# A mock handler maps a request to a response. Returning a dict is treated as a
# successful 200 JSON body; returning an HttpResponse is used verbatim.
MockHandler = Callable[[str, str, dict, Optional[dict]], "HttpResponse | dict | Exception"]


class MockTransport:
    """Programmable in-process transport for tests and the zero-key demo.

    ``handler(method, url, headers, body)`` returns:
      * a ``dict``  -> 200 with that JSON body,
      * an ``HttpResponse`` -> used as-is (to simulate 4xx/5xx),
      * an ``Exception`` -> raised (to simulate a transport failure).

    Every request is recorded in ``calls`` so a test can assert what was sent.
    """

    def __init__(self, handler: MockHandler) -> None:
        self.handler = handler
        self.calls: list[dict] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: Optional[dict] = None,
        timeout: float = 60.0,
    ) -> HttpResponse:
        self.calls.append({"method": method, "url": url, "headers": dict(headers),
                           "body": body, "timeout": timeout})
        result = self.handler(method, url, headers, body)
        if isinstance(result, Exception):
            raise result
        if isinstance(result, HttpResponse):
            return result
        return HttpResponse(status=200, body=json.dumps(result))
