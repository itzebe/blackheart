"""A real HTTP/API backend: read-only requests against an authorized endpoint.

The third backend, and the first that reaches the network. It is deliberately
minimal and read-only: a research probe can *inspect* an HTTP surface (status,
headers, a bounded body) so an API or web target can be reasoned about, but it
cannot send a state-changing request through this adapter. Anything that mutates
must go through a backend that declares ``transactions`` -- and none of the paths
here do, so the tool can never be turned into an unintended mutator by a
hypothesis.

Safety properties this adapter enforces itself, on top of the central gate:

  * scheme must be ``http``/``https`` -- no ``file://``, ``ftp://``, or a bare host;
  * no redirects are followed (a redirect to an out-of-scope host would otherwise
    let the target widen the scope on BLACKHEART's behalf);
  * the response body is capped, so a hostile endpoint cannot exhaust memory;
  * the ``Authorization``/``Cookie`` headers are never forwarded from the
    environment -- a probe cannot be used to leak a credential the operator holds.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .adapter import (
    AdapterState,
    Capabilities,
    ExecutionAdapter,
    Observation,
    ProbeRequest,
    ProbeResult,
)

#: Headers that must never be inherited from the environment into a probe.
_NEVER_FORWARD = frozenset({"authorization", "cookie", "proxy-authorization"})

#: Methods this adapter allows. Read-only by construction.
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class HttpServiceAdapter(ExecutionAdapter):
    """Inspect an authorized HTTP/API endpoint, read-only, without following redirects."""

    name = "http-service"

    declared = Capabilities(
        target_types=("http-service", "web-application", "remote-service"),
        # `execute` here means "perform one read-only request against the real
        # target" -- which is what makes this backend's evidence tier real-execution.
        operations=("inspect", "enumerate", "capture", "execute"),
        network=True,
        state_control=False,
        transactions=False,
        snapshot_rollback=False,
        evidence_capture=True,
        evidence_tier="real-execution",
        limitations=[
            "read-only: GET/HEAD/OPTIONS only, never a state-changing request",
            "does not follow redirects (would let a target widen scope)",
            "response body capped; large or streaming endpoints are truncated",
            "no authenticated probing: never forwards ambient credentials",
        ],
        required_permissions=["network reachability to the authorized host"],
        safety_constraints=[
            "http/https only; redirects not followed; body capped",
            "Authorization/Cookie headers never inherited from the environment",
        ],
    )

    #: Anything larger than this is treated as an unreproducible artefact and the
    #: body is truncated so memory stays bounded.
    MAX_BODY_BYTES = 512_000

    def __init__(self, *, timeout_s: float = 15.0, allow_hosts: tuple[str, ...] = ()):
        self._timeout = timeout_s
        #: Optional host allowlist. Empty means "any host the gate authorizes"; a
        #: non-empty list narrows further, which is useful for a strict engagement.
        self._allow_hosts = tuple(h.lower() for h in allow_hosts)
        super().__init__()

    # -- probe --------------------------------------------------------- #

    def _probe(self) -> ProbeResult:
        # No external binary needed; the only dependency is the stdlib, which is
        # always present. Confirm urllib can build an opener, so a broken TLS/SSL
        # environment surfaces at probe time rather than mid-engagement.
        try:
            urllib.request.build_opener()
        except Exception as exc:
            return ProbeResult(
                state=AdapterState.MISCONFIGURED,
                detail=f"urllib opener unavailable: {type(exc).__name__}: {exc}",
            )
        confirmed = Capabilities(
            target_types=self.declared.target_types,
            operations=self.declared.operations,
            tools={"urllib": True},
            network=True,
            state_control=False,
            transactions=False,
            snapshot_rollback=False,
            evidence_capture=True,
            evidence_tier="real-execution",
            limitations=list(self.declared.limitations),
            required_permissions=list(self.declared.required_permissions),
            safety_constraints=list(self.declared.safety_constraints),
        )
        if self._allow_hosts:
            confirmed.safety_constraints.append(
                f"restricted to hosts: {', '.join(self._allow_hosts)}"
            )
        return ProbeResult(state=AdapterState.READY, detail="stdlib urllib available",
                           confirmed=confirmed)

    # -- execute ------------------------------------------------------- #

    def _validate_url(self, url: str) -> tuple[str, str] | None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return None
        if not parts.netloc:
            return None
        host = (parts.hostname or "").lower()
        if not host:
            return None
        if self._allow_hosts and host not in self._allow_hosts:
            return None
        return parts.scheme, host

    @staticmethod
    def _host_of(value: str) -> str:
        return (urllib.parse.urlsplit(value).hostname or "").lower()

    def _execute(self, request: ProbeRequest, caps: Capabilities) -> Observation:
        url = request.params.get("url") or request.target
        method = str(request.params.get("method", "GET")).upper()
        if method not in _READ_METHODS:
            return Observation(
                adapter=self.name, target=request.target, operation=request.operation,
                ok=False, evidence_tier=caps.evidence_tier,
                error=f"method '{method}' is not allowed; this backend is read-only",
            )
        validated = self._validate_url(url)
        if validated is None:
            return Observation(
                adapter=self.name, target=request.target, operation=request.operation,
                ok=False, evidence_tier=caps.evidence_tier,
                error=f"url '{url}' is not an acceptable http(s) target for this backend",
            )
        # The authorization gate checked `request.asset_id`, but the request is
        # actually issued to `url`. If they name different hosts, an authorized
        # asset would be used to reach an unauthorized one (SSRF / scope bypass).
        # Bind the fetched host to the authorized asset's host, and fail closed.
        authorized_host = self._host_of(request.asset_id)
        if authorized_host and validated[1] != authorized_host:
            return Observation(
                adapter=self.name, target=request.target, operation=request.operation,
                ok=False, evidence_tier=caps.evidence_tier,
                error=(f"refusing to fetch '{validated[1]}': the authorized asset is "
                       f"'{authorized_host}'; a probe may not widen scope"),
            )

        req = urllib.request.Request(url, method=method)
        # Never inherit a credential from the environment into a probe.
        for header in list(req.headers):
            if header.lower() in _NEVER_FORWARD:
                del req.headers[header]

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a: Any, **kw: Any):  # noqa: D401
                return None  # refusing to follow is the safe answer

        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(req, timeout=self._timeout) as resp:
                body = resp.read(self.MAX_BODY_BYTES)
                status = resp.status
                headers = dict(resp.headers.items())
        except urllib.error.HTTPError as exc:
            return Observation(
                adapter=self.name, target=request.target, operation=request.operation,
                ok=True, evidence_tier=caps.evidence_tier,
                facts={"url": url, "method": method, "status": exc.code,
                       "headers": dict(exc.headers.items())},
                raw=f"HTTP {exc.code}",
                limitation=f"server returned HTTP {exc.code}",
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return Observation(
                adapter=self.name, target=request.target, operation=request.operation,
                ok=False, evidence_tier=caps.evidence_tier,
                error=f"request failed: {type(exc).__name__}: {exc}",
                limitation="endpoint unreachable or timed out",
            )

        truncated = len(body) >= self.MAX_BODY_BYTES
        return Observation(
            adapter=self.name, target=request.target, operation=request.operation,
            ok=True, evidence_tier="real-execution",
            raw=body.decode("utf-8", "replace"),
            facts={
                "url": url, "method": method, "status": status,
                "headers": headers, "body_sha256": hashlib.sha256(body).hexdigest(),
                "body_bytes": len(body), "truncated": truncated,
            },
            limitation="response body truncated" if truncated else "",
        )
