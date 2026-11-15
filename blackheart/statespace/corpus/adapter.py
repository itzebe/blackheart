"""Drive a *real* third-party corpus application through the runtime engine.

This reuses the existing :class:`~blackheart.statespace.runtime.base.BaseExecutionAdapter`
and :class:`~blackheart.statespace.runtime.base.RuntimeTarget` unchanged: the
corpus adapter is just another ``ExecutionAdapter`` whose operations happen to hit
a real application's HTTP API instead of a BLACKHEART harness app. That reuse is
the point -- the same explorer, verifier, budgets, scope gate, and provenance
apply, so a result here is comparable to a Mission-02 result.

Two differences from the harness adapter are deliberate and important:

  * the **operation path is a template** (``/users/v1/{username}/password``); the
    adapter fills it from the step's ``params`` so the engine's normal parameter
    search selects *which* object is acted on -- this is how a BOLA/IDOR sequence
    is expressed without special-casing; and
  * the **state oracle is remote** (the app's own observable endpoints), parsed by
    the spec, so an invariant is evaluated against the application's real state.

Every request still goes through the loopback-only, no-redirect, fail-closed scope
gate in the base adapter. Nothing here weakens it.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from ...invariants.engine import InvariantSpec, OpSpec
from ..model import SystemModel
from ..runtime.authz import LocalScope, is_forbidden_address, is_loopback_host
from ..runtime.base import BaseExecutionAdapter
from ..runtime.interface import ExecRecord, ExecutionError, ScopeError
from .spec import CorpusAppSpec


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ScopeError(f"corpus target redirected to {newurl!r}; refusing to follow")


class CorpusHttpAdapter(BaseExecutionAdapter):
    """A real corpus application as an executable target."""

    transport = "http"

    def __init__(self, spec: CorpusAppSpec, scope: LocalScope, *,
                 timeout: float = 10.0, budget=None) -> None:
        super().__init__(scope, budget=budget, timeout=timeout)
        parsed = urllib.parse.urlsplit(spec.base_url)
        if parsed.scheme not in ("http", "https"):
            raise ExecutionError(f"unsupported scheme {parsed.scheme!r}")
        self.spec = spec
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.base_url = spec.base_url.rstrip("/")
        self.name = spec.name
        self._opener = urllib.request.build_opener(_NoRedirect)
        self._invariants = [
            InvariantSpec(i.inv_id, i.statement, i.predicate, i.severity)
            for i in spec.invariants
        ]
        self._tokens: dict[str, str] = {}   # actor -> bearer token captured at login

    # -- lifecycle ------------------------------------------------------- #

    def load(self) -> None:
        self._authorize(host=self.host, port=self.port, kind="http")
        if is_forbidden_address(self.host):
            raise ScopeError(f"refusing forbidden address {self.host!r}")
        if not is_loopback_host(self.host):
            raise ScopeError(f"refusing non-loopback host {self.host!r}")
        self._loaded = True
        self._loaded_meta = {"host": self.host, "port": self.port, "upstream": self.spec.upstream,
                             "pinned": self.spec.pinned, "variant": self.spec.variant}

    def close(self) -> None:
        self._loaded = False

    # -- declared model (what the engine may see) ------------------------ #

    def model(self) -> SystemModel:
        m = SystemModel(
            target=self.spec.name,
            summary=self.spec.summary,
            revision=self.spec.pinned,
            evidence=[f"{self.spec.upstream}@{self.spec.pinned}"],
            intended_behaviours=list(self.spec.intended_behaviours),
        )
        for name, roles in self.spec.roles.items():
            m.add_actor(name, roles=tuple(roles), unprivileged=("admin" not in roles))
        for op in self.spec.ops:
            m.add_operation(op.name, op.roles, asset=op.path, sensitive=op.sensitive,
                            guard=op.guard, guard_roles=op.guard_roles,
                            entry_point=f"{op.method} {op.path}", source=op.source)
            if op.guard:
                m.add_transition(op.name, op.guard, op.guard_roles, operation=op.name)
        for inv in self.spec.invariants:
            m.add_invariant(inv.inv_id, inv.statement, applies_to=("api",),
                            severity_if_broken=inv.severity)
        m.assets.extend(sorted({o.path for o in self.spec.ops}))
        return m

    def identities(self) -> list[str]:
        return list(self.spec.roles)

    def operations(self) -> list[str]:
        return [o.name for o in self.spec.ops]

    def invariants(self) -> list[Any]:
        return self._invariants

    # -- state ----------------------------------------------------------- #

    def snapshot(self) -> dict[str, Any]:
        """Read the application's real state.

        On any failure the state is marked unobserved (``{"_observed": False}``)
        rather than returned as an empty dict: an unread state is unknown, and an
        unknown state must never be scored as a violation (fail-open).
        """
        if not self._loaded:
            return {"_observed": False}
        try:
            body = self._request("GET", self.spec.state_path, actor="admin", params={})
        except (ExecutionError, ScopeError):
            return {"_observed": False}
        if not isinstance(body, dict) or "_raw" in body:
            return {"_observed": False}
        parsed = self.spec.state_parser(body)
        if not parsed:
            return {"_observed": False}
        parsed["_observed"] = True
        return parsed

    def reset(self) -> None:
        self._authorize(host=self.host, port=self.port, kind="http")
        self._tokens.clear()
        for method, path in self.spec.reset_paths:
            self._request(method, path, actor="", params={})
        self.spec.bootstrap(self)

    # -- dispatch -------------------------------------------------------- #

    def _headers_for(self, actor: str) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        token = self._tokens.get(actor)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _fill_path(self, template: str, actor: str, params: dict[str, Any]) -> str:
        path = template
        for key in ("username", "book_title", "obj", "id", "account", "user", "target"):
            if "{" + key + "}" in path:
                val = params.get(key, actor)
                path = path.replace("{" + key + "}", urllib.parse.quote(str(val)))
        return path

    def login(self, actor: str, username: str, password: str, *,
              login_path: str = "/users/v1/login") -> str:
        """Authenticate an actor and cache the bearer token (test creds only)."""
        body = self._request("POST", login_path, actor="", params={"username": username,
                                                                   "password": password})
        token = ""
        if isinstance(body, dict):
            token = body.get("auth_token", "") or body.get("token", "")
        if token:
            self._tokens[actor] = token
        return token

    def _request(self, method: str, path: str, *, actor: str,
                 params: dict[str, Any], extra_headers: Optional[dict] = None) -> Any:
        url = self.base_url + (path if path.startswith("/") else "/" + path)
        data = None
        headers = self._headers_for(actor)
        if extra_headers:
            headers.update(extra_headers)
        if method == "GET":
            if params:
                url += "?" + urllib.parse.urlencode(params)
        else:
            data = json.dumps(params).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw, status = resp.read(), resp.status
        except urllib.error.HTTPError as exc:
            raw, status = (exc.read() if hasattr(exc, "read") else b""), exc.code
        except (socket.timeout, TimeoutError) as exc:
            raise ExecutionError(f"request timed out after {self.timeout}s: {exc}") from exc
        except urllib.error.URLError as exc:
            raise ExecutionError(f"target unreachable: {exc.reason}") from exc
        except ScopeError:
            raise
        except OSError as exc:
            raise ExecutionError(f"transport error: {exc}") from exc
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            return {"_raw": raw.decode("utf-8", "replace")[:2000], "_status": status}

    def _dispatch(self, operation: str, actor: str, params: dict[str, Any]) -> ExecRecord:
        op = self.spec.op(operation)
        if op is None:
            raise ExecutionError(f"operation {operation!r} is not in the corpus model")
        path = self._fill_path(op.path, actor, params)
        # inject an optional bearer token param (a hypothesis may act "as" an actor)
        send = {k: v for k, v in params.items() if not k.startswith("_")}
        try:
            body = self._request(op.method, path, actor=actor, params=send)
            # A "create an identity" operation leaves the caller holding a session
            # for the identity it just created (the app authenticates it on
            # register). Model that: the acting identity now speaks with the new
            # account's credentials -- which is exactly the privilege-escalation
            # chain (self-register a privileged account, then act as it).
            if operation in self.spec.post_login_ops and self.spec.login_path:
                username = params.get("username")
                password = params.get("password")
                if username and password:
                    self.login(actor, str(username), str(password),
                               login_path=self.spec.login_path)
        except ScopeError:
            raise
        status = body.get("_status", 200) if isinstance(body, dict) and "_status" in body else 200
        accepted = 200 <= status < 300
        partial = bool(isinstance(body, dict) and (body.get("error") or body.get("partial")))
        step_status = ("partial_failure" if (accepted and partial)
                       else "ok" if accepted
                       else "rejected" if status < 500 else "error")
        return ExecRecord(
            index=-1, actor=actor, operation=operation, params=dict(params),
            provenance="executed", transport=self.transport,
            status=step_status, accepted=accepted, http_status=status,
            error="" if accepted else str(body.get("message", body) if isinstance(body, dict) else ""),
            response=body if isinstance(body, dict) else {"body": body},
        )

    # -- OpSpec view so the explorer's actor/param logic works unchanged -- #

    def op_specs(self) -> list[OpSpec]:
        m = self.model()
        specs = []
        for op in self.spec.ops:
            actors = [a.name for a in m.actors_for(m.operation(op.name))] if m.operation(op.name) \
                else list(self.spec.roles)
            specs.append(OpSpec(op.name, actors, dict(op.param_domain), weight=1,
                                description=op.path))
        return specs
