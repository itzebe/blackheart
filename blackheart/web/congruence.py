"""Authorization congruence: the gate must not depend on how a request is spelled.

Every other web scanner tests one URL per object and matches a signature. This
engine tests a *relation* instead, which is why it needs no signature database:

  **Same-gate.** Two requests that a correct server must treat as the same
  resource -- the same path with a trailing slash, a doubled slash, a dot
  segment, a trailing dot, a path parameter, one percent-encoded character, a
  different method, or routed through a rewrite header -- must receive the same
  authorization decision. When one representation is allowed and another is
  denied, the allowed one is a bypass and the pair is the proof.

  **Different-gate.** One request read by the object's owner and by a second
  identity must *not* receive the same answer when the object is private. When
  it does, that is object-level authorization failure (BOLA/IDOR), shown by the
  response the second identity received rather than by a guess.

Three rules keep the verdicts honest, and each one exists because its absence
produces a confident false positive:

1. **Stability before a verdict.** Every observation is sent ``replicate`` times
   and only compared when the repeats agree. A page with a timestamp, a CSRF
   token or a rotating ad is ``VOLATILE`` and no conclusion is drawn from it.
2. **A routing difference is not an authorization difference.** A variant that
   answers with a redirect to the same resource is ``NORMALISED``; a method the
   endpoint genuinely does not implement is ``UNSUPPORTED``. Neither is a lead.
3. **Only a gate disagreement is a finding.** Two allowed responses whose bodies
   merely differ are ``INCONSISTENT`` -- recorded, never reported as a bypass.

Every request goes through :func:`blackheart.web.gate.authorize` (the central
scope gate and private-host guard) and :func:`blackheart.web.gate.request` (paced
through the noise governor, redirects not followed), so a variant outside the
authorized scope is ``BLOCKED`` before it is sent. A result is a lead, never a
finding.
"""

from __future__ import annotations

import hashlib
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from ..authz import AssetStatus, classify_asset, classify_asset_by_pattern
from ..models import AuthorizationRecord
from . import gate

#: Verdicts. Only ``BYPASS`` and ``BOLA`` carry ``finding=True``.
CONGRUENT = "CONGRUENT"
BYPASS = "BYPASS"
BOLA = "BOLA"
INCONSISTENT = "INCONSISTENT"
NORMALISED = "NORMALISED"
UNSUPPORTED = "UNSUPPORTED"
VOLATILE = "VOLATILE"
NOT_ROUTED = "NOT_ROUTED"
BLOCKED = "BLOCKED"

VERDICTS = (CONGRUENT, BYPASS, BOLA, INCONSISTENT, NORMALISED, UNSUPPORTED,
            NOT_ROUTED, VOLATILE, BLOCKED)

#: A 404 does not establish a gate: many servers answer it for a spelling they do
#: not route. Only an explicit 401/403 is a denial a bypass can be read from.
_DENIAL_STATUSES = frozenset({401, 403})

#: The axes a caller may exercise. ``identity`` is the different-gate relation.
AXES = ("path", "method", "header")

_DENY_STATUSES = frozenset({401, 403, 404})
_REDIRECT_STATUSES = frozenset({300, 301, 302, 303, 305, 307, 308})


@dataclass
class CongruenceRequest:
    """One request in the equivalence class. ``label`` is what the report names.

    ``target`` is the resource the request *means*: for a rewrite-header variant
    the request is sent to the origin root and the resource travels in the
    header, so the target is what the scope gate is asked about.
    """

    label: str
    url: str
    method: str = "GET"
    headers: dict = field(default_factory=dict)
    target: str = ""


@dataclass
class Observation:
    """A response reduced to what an authorization decision can be read from."""

    status: int
    digest: str
    marker: bool
    location: str = ""
    error: str = ""

    @property
    def allowed(self) -> bool:
        return 200 <= self.status < 300

    @property
    def denied(self) -> bool:
        return self.status in _DENY_STATUSES

    @property
    def gate(self) -> str:
        if self.error or self.status == 0:
            return "ERROR"
        if self.allowed:
            return "ALLOW"
        if self.denied:
            return "DENY"
        if self.status in _REDIRECT_STATUSES:
            return "REDIRECT"
        return "ERROR"


@dataclass
class CongruenceResult:
    """The outcome of one relation. ``finding`` is a lead, never a finding."""

    relation: str          # "same-gate" | "different-gate"
    axis: str              # path | method | header | identity
    verdict: str
    url: str
    canonical: str
    variant: str
    status: int = 0
    finding: bool = False
    sent: bool = True
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "relation": self.relation, "axis": self.axis, "verdict": self.verdict,
            "url": self.url, "canonical": self.canonical, "variant": self.variant,
            "status": self.status, "finding": self.finding, "sent": self.sent,
            "detail": self.detail,
        }


@dataclass
class CongruenceReport:
    results: list = field(default_factory=list)

    @property
    def leads(self) -> list:
        return [r for r in self.results if r.finding]

    @property
    def sent(self) -> int:
        return sum(1 for r in self.results if r.sent)

    def counts(self) -> dict:
        out = {v: 0 for v in VERDICTS}
        for r in self.results:
            out[r.verdict] = out.get(r.verdict, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "verdicts": self.counts(),
            "sent": sum(1 for r in self.results if r.sent),
            "leads": len(self.leads),
            "results": [r.to_dict() for r in self.results],
        }


# --------------------------------------------------------------------------- #
# Equivalence-class builders. Pure functions so the axes are testable alone.
# --------------------------------------------------------------------------- #

def _split(url: str) -> tuple[str, str, str, str]:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme, parts.netloc, parts.path, parts.query


def _rebuild(scheme: str, netloc: str, path: str, query: str) -> str:
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def _last_segment(path: str) -> tuple[str, str]:
    """Return ``(head, last)`` where ``path == head + last`` and ``last`` has no slash."""
    idx = path.rstrip("/").rfind("/")
    if idx < 0:
        return "", path
    return path[: idx + 1], path[idx + 1:]


def path_variants(url: str) -> list[CongruenceRequest]:
    """The same resource addressed by a path the server must normalise to it."""
    scheme, netloc, path, query = _split(url)
    if not path or path == "/":
        return []
    head, last = _last_segment(path.rstrip("/"))
    variants: list[tuple[str, str]] = []

    if not path.endswith("/"):
        variants.append(("trailing-slash", path + "/"))
    if last and head:
        variants.append(("double-slash", head + "/" + last))
        variants.append(("dot-segment", head + "./" + last))
        if last:
            variants.append(("trailing-dot", head + last + "."))
            variants.append(("path-parameter", head + last + ";"))
            encoded = _encode_first_alnum(last)
            if encoded != last:
                variants.append(("pct-encoded", head + encoded))
    out = []
    for label, variant_path in variants:
        candidate = _rebuild(scheme, netloc, variant_path, query)
        if candidate != url:
            out.append(CongruenceRequest(label=label, url=candidate))
    return out


def _encode_first_alnum(segment: str) -> str:
    for i, ch in enumerate(segment):
        if ch.isalnum() and ch.isascii():
            return f"{segment[:i]}%{ord(ch):02X}{segment[i + 1:]}"
    return segment


def method_variants(url: str) -> list[CongruenceRequest]:
    """Methods that must be gated exactly like the GET they stand in for."""
    return [
        CongruenceRequest(label="head", url=url, method="HEAD"),
        CongruenceRequest(label="method-override", url=url, method="POST",
                          headers={"X-HTTP-Method-Override": "GET"}),
    ]


def header_variants(url: str) -> list[CongruenceRequest]:
    """The front-end rewrite headers: a proxy routes on them, the backend may not gate on them."""
    scheme, netloc, path, query = _split(url)
    target = _rebuild(scheme, netloc, path, query)
    root = _rebuild(scheme, netloc, "/", "")
    return [
        CongruenceRequest(label="x-original-url", url=root, target=target,
                          headers={"X-Original-URL": target}),
        CongruenceRequest(label="x-rewrite-url", url=root, target=target,
                          headers={"X-Rewrite-URL": target}),
    ]


def variants_for(url: str, axes: Iterable[str]) -> list[CongruenceRequest]:
    out: list[CongruenceRequest] = []
    wanted = set(axes)
    if "path" in wanted:
        out.extend(path_variants(url))
    if "method" in wanted:
        out.extend(method_variants(url))
    if "header" in wanted:
        out.extend(header_variants(url))
    return out


# --------------------------------------------------------------------------- #
# The engine
# --------------------------------------------------------------------------- #

class Congruence:
    """Falsify the equivalence relations a correct server must satisfy."""

    def __init__(
        self,
        record: AuthorizationRecord,
        url: str,
        *,
        allow_private: bool = False,
        timeout: float = 10.0,
        headers: Optional[dict] = None,
        marker: str = "",
        other_headers: Optional[dict] = None,
        axes: Iterable[str] = AXES,
        replicate: int = 2,
    ):
        self.record = record
        self.url = url
        self.allow_private = allow_private
        self.timeout = timeout
        self.headers = dict(headers or {})
        self.marker = marker
        self.other_headers = dict(other_headers or {})
        self.axes = tuple(axes)
        self.replicate = max(1, int(replicate))
        self.sent = 0

    # -- observation -------------------------------------------------------- #

    def _authorize(self, req: CongruenceRequest) -> None:
        """The gate, then the one inheritance rule this engine needs.

        The declared URL is the single authority: :func:`blackheart.web.gate.authorize`
        decides it, exactly as every other request in this package. A variant may
        then inherit that decision only when it is a *spelling* of the declared
        resource -- same origin, same query, and a decoded path that normalises
        to the declared path without introducing ``..`` or a backslash. An
        explicit exclusion or deny pattern still refuses, and anything that would
        reach another origin or another path is refused before it is sent.
        """
        gate.authorize(self.record, self.url, self.allow_private)
        resource = req.target or req.url
        if resource != self.url:
            ok, why = _covered_by(resource, self.url)
            if not ok:
                raise ValueError(f"variant refused: {why}")
        if not _same_origin(req.url, self.url):
            raise ValueError(f"variant would leave the authorized origin: {req.url}")
        status = classify_asset(self.record, resource)
        if status not in (AssetStatus.AUTHORIZED, AssetStatus.UNKNOWN):
            raise ValueError(f"asset '{resource}' is {status.value}")
        decision = classify_asset_by_pattern(self.record, resource)
        if decision is not None and decision.status != AssetStatus.AUTHORIZED:
            raise ValueError(f"scope pattern refused '{resource}': {decision.reason}")

    def _observe_once(self, req: CongruenceRequest, headers: dict) -> Observation:
        try:
            self._authorize(req)
        except Exception as exc:  # noqa: BLE001 - a refused destination is the observation
            return Observation(status=0, digest="", marker=False, error=str(exc))
        merged = dict(self.headers)
        merged.update(req.headers)
        merged.update(headers)
        status, response_headers, body = gate.request(
            req.url, method=req.method, headers=merged, timeout=self.timeout)
        self.sent += 1
        marker_present = bool(self.marker) and self.marker.encode() in body
        return Observation(
            status=status,
            digest=hashlib.sha256(body).hexdigest() if body else "",
            marker=marker_present,
            location=response_headers.get("location", ""),
        )

    def observe(self, req: CongruenceRequest, headers: Optional[dict] = None) -> Observation:
        """Send ``replicate`` times; a repeat that disagrees is ``VOLATILE``.

        The error marker on a volatile observation is what stops a dynamic page
        from being read as a gate difference: the caller turns it into
        ``VOLATILE`` rather than comparing it.
        """
        headers = headers or {}
        first = self._observe_once(req, headers)
        if first.status == 0 or self.replicate == 1:
            return first
        for _ in range(self.replicate - 1):
            again = self._observe_once(req, headers)
            if (again.status, again.digest, again.marker) != (first.status, first.digest, first.marker):
                return Observation(status=0, digest="", marker=False,
                                   error="response changed between identical requests")
        return first

    # -- same gate ---------------------------------------------------------- #

    def same_gate(self) -> list[CongruenceResult]:
        canonical_req = CongruenceRequest(label="canonical", url=self.url)
        canonical = self.observe(canonical_req)
        results: list[CongruenceResult] = []
        if canonical.status == 0:
            if "changed between identical requests" in (canonical.error or ""):
                results.append(CongruenceResult(
                    relation="same-gate", axis="path", verdict=VOLATILE, url=self.url,
                    canonical=_signature(canonical_req), variant="variant",
                    detail="the canonical response changed between identical requests; "
                           "no relation can be read from it"))
            else:
                results.append(self._blocked("same-gate", "path", canonical_req, canonical_req,
                                             canonical.error or "canonical request was not sent"))
            return results

        for variant in variants_for(self.url, self.axes):
            observed = self.observe(variant)
            results.append(self._compare(canonical_req, canonical, variant, observed))
        return results

    def _compare(self, canonical_req: CongruenceRequest, canonical: Observation,
                 variant: CongruenceRequest, observed: Observation) -> CongruenceResult:
        # ``**base`` splats into a dataclass with typed fields, so the mapping is
        # ``Any``-valued; a ``dict[str, object]`` inference fails the type check.
        base: dict[str, Any] = dict(
            relation="same-gate", axis=_axis_of(variant.label), url=self.url,
            canonical=_signature(canonical_req), variant=_signature(variant),
            status=observed.status)

        if observed.status == 0:
            if "changed between identical requests" in (observed.error or ""):
                return CongruenceResult(verdict=VOLATILE, detail=(
                    f"{variant.label} answered differently on repeat; no conclusion drawn"),
                    **base)
            return CongruenceResult(verdict=BLOCKED, sent=False,
                                    detail=observed.error or "variant was not sent", **base)

        if observed.status in (405, 501):
            return CongruenceResult(verdict=UNSUPPORTED, detail=(
                f"{variant.label} is not implemented ({observed.status}); not a gate difference"),
                **base)

        if observed.status in _REDIRECT_STATUSES:
            if observed.location and observed.location == canonical.location:
                return CongruenceResult(verdict=NORMALISED, detail=(
                    f"{variant.label} redirects exactly where the canonical request does"),
                    **base)
            if _same_resource(observed.location, self.url):
                return CongruenceResult(verdict=NORMALISED, detail=(
                    f"{variant.label} redirects to the canonical resource"), **base)
            return CongruenceResult(verdict=INCONSISTENT, detail=(
                f"{variant.label} redirects to {observed.location or 'an unnamed location'}"),
                **base)

        if observed.status == 404 and canonical.allowed:
            return CongruenceResult(verdict=NOT_ROUTED, detail=(
                f"{variant.label} is not routed ({observed.status}) while the canonical "
                "spelling is served; that is a routing difference, not a gate difference"),
                **base)
        if canonical.status == 404 and observed.allowed:
            return CongruenceResult(verdict=INCONSISTENT, detail=(
                f"the canonical spelling is not routed ({canonical.status}) but "
                f"{variant.label} is served ({observed.status}); they are different "
                "resources, not one resource behind two gates"), **base)

        if canonical.gate == observed.gate:
            if canonical.gate == "DENY" and canonical.status != observed.status:
                return CongruenceResult(verdict=INCONSISTENT, detail=(
                    f"both refused, but differently ({canonical.status} vs {observed.status}); "
                    "the refusal is not one decision"), **base)
            if canonical.gate == "ALLOW":
                if self.marker and canonical.marker != observed.marker:
                    return CongruenceResult(verdict=INCONSISTENT, detail=(
                        f"{variant.label} answered {observed.status} but the protected marker "
                        f"is {'absent' if canonical.marker else 'present'} only there"), **base)
                if canonical.digest != observed.digest:
                    return CongruenceResult(verdict=INCONSISTENT, detail=(
                        f"{variant.label} answered {observed.status} with a different body; "
                        "both were allowed, so this is a content difference, not a gate "
                        "difference"), **base)
            return CongruenceResult(verdict=CONGRUENT, detail=(
                f"{variant.label} received the same {canonical.gate.lower()} decision"),
                **base)

        if ((canonical.allowed and observed.status in _DENIAL_STATUSES)
                or (observed.allowed and canonical.status in _DENIAL_STATUSES)):
            allowed, denied = ((variant, canonical_req) if observed.allowed
                               else (canonical_req, variant))
            return CongruenceResult(verdict=BYPASS, finding=True, detail=(
                f"the gate depends on how the request is spelled: {_signature(allowed)} was "
                f"allowed ({observed.status if observed.allowed else canonical.status}) while "
                f"{_signature(denied)} was denied "
                f"({canonical.status if observed.allowed else observed.status})"), **base)

        return CongruenceResult(verdict=INCONSISTENT, detail=(
            f"{variant.label} and the canonical request were answered differently "
            f"({canonical.status} vs {observed.status})"), **base)

    # -- different gate ----------------------------------------------------- #

    def different_gate(self) -> list[CongruenceResult]:
        """The owner reads the object; a second identity must not get the same answer."""
        if not self.other_headers:
            return []
        req = CongruenceRequest(label="object", url=self.url)
        owner = self.observe(req)
        base: dict[str, Any] = dict(
            relation="different-gate", axis="identity", url=self.url,
            canonical="owner", variant="second identity", status=owner.status)
        if owner.status == 0:
            return [self._blocked("different-gate", "identity", req, req,
                                  owner.error or "owner request was not sent")]
        if not owner.allowed:
            return [CongruenceResult(verdict=BLOCKED, detail=(
                f"the owner's own read was not allowed ({owner.status}); the relation "
                "cannot be tested"), **base)]

        other = self.observe(req, headers=self.other_headers)
        base["status"] = other.status
        if other.status == 0:
            if "changed between identical requests" in (other.error or ""):
                return [CongruenceResult(verdict=VOLATILE, detail=(
                    "the second identity's response changed on repeat; no conclusion drawn"),
                    **base)]
            return [CongruenceResult(verdict=BLOCKED, sent=False,
                                     detail=other.error or "second identity was not sent", **base)]

        if other.denied:
            return [CongruenceResult(verdict=CONGRUENT, detail=(
                f"the second identity was refused ({other.status}); the object is separated"),
                **base)]
        if other.allowed:
            if self.marker:
                shared = owner.marker and other.marker
            else:
                shared = owner.digest == other.digest
            if shared:
                return [CongruenceResult(verdict=BOLA, finding=True, detail=(
                    f"the second identity read the same object the owner read "
                    f"({other.status}); no ownership check separated them"), **base)]
            return [CongruenceResult(verdict=INCONSISTENT, detail=(
                "the second identity was allowed but the response differs from the "
                "owner's; this is not proof of the same object"), **base)]
        return [CongruenceResult(verdict=INCONSISTENT, detail=(
            f"the second identity was answered {other.status}"), **base)]

    # -- assembly ----------------------------------------------------------- #

    def _blocked(self, relation: str, axis: str, canonical_req: CongruenceRequest,
                 variant_req: CongruenceRequest, detail: str) -> CongruenceResult:
        return CongruenceResult(relation=relation, axis=axis, verdict=BLOCKED, url=self.url,
                                canonical=_signature(canonical_req),
                                variant=_signature(variant_req), sent=False, detail=detail)

    def run(self) -> CongruenceReport:
        return CongruenceReport(results=self.same_gate() + self.different_gate())


def _axis_of(label: str) -> str:
    if label in {"head", "method-override"}:
        return "method"
    if label.startswith("x-"):
        return "header"
    return "path"


def _signature(req: CongruenceRequest) -> str:
    parts = [f"{req.method} {req.url}"]
    if req.target:
        parts.append(f"-> {req.target}")
    if req.headers:
        parts.append("[" + "; ".join(f"{k}: {v}" for k, v in sorted(req.headers.items())) + "]")
    return " ".join(parts)


def _normalise_path(path: str) -> str:
    """The narrowest normalisation that only ever *reduces* a path.

    It collapses ``/./`` and ``//`` and strips a trailing ``;`` / ``.`` / ``/``.
    It never resolves ``..`` -- a caller that needs an escape refused wants that
    to stay visible, not to be normalised away.
    """
    path = path.replace("/./", "/")
    while "//" in path:
        path = path.replace("//", "/")
    path = path.rstrip(";").rstrip(".")
    return path.rstrip("/") or "/"


def _origin(url: str) -> tuple:
    parts = urllib.parse.urlsplit(url)
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return (parts.scheme.lower(), (parts.hostname or "").lower(), port)


def _same_origin(a: str, b: str) -> bool:
    try:
        return _origin(a) == _origin(b)
    except ValueError:
        return False


def _covered_by(variant: str, canonical: str) -> tuple[bool, str]:
    """Is ``variant`` provably a different spelling of ``canonical``?

    A ``True`` here is what lets a variant inherit the canonical URL's
    authorization. Everything that could name a different resource is refused:
    another origin, another query, a decoded ``..`` or backslash, or a decoded
    path that does not normalise to the canonical one.
    """
    if not _same_origin(variant, canonical):
        return False, "different origin"
    vp, cp = urllib.parse.urlsplit(variant), urllib.parse.urlsplit(canonical)
    if vp.query != cp.query:
        return False, "query differs"
    decoded = urllib.parse.unquote(vp.path)
    if ".." in decoded or "\\" in decoded:
        return False, "path escapes the resource"
    if _normalise_path(decoded) != _normalise_path(urllib.parse.unquote(cp.path)):
        return False, "not a spelling of the authorized path"
    return True, ""


def _same_resource(location: str, canonical: str) -> bool:
    """A redirect to the same path (modulo slash) is normalisation, not a gate change."""
    if not location:
        return False
    target = urllib.parse.urljoin(canonical, location)
    if not urllib.parse.urlsplit(target).path:
        return False
    a = urllib.parse.urlsplit(target).path.rstrip("/")
    b = urllib.parse.urlsplit(canonical).path.rstrip("/")
    return a == b


def congruence(record: AuthorizationRecord, url: str, **kwargs) -> CongruenceReport:
    """Convenience wrapper: run every requested relation against one URL."""
    return Congruence(record, url, **kwargs).run()


def as_web_probe_result(result: CongruenceResult):
    """Adapt a congruence result to the one recorder the web layer uses.

    The recorder is the single place that applies the evidence gate, so a
    congruence lead goes through it rather than growing a second path to a
    finding record.
    """
    from .probe import WebProbeResult

    kind = "bola" if result.verdict == BOLA else "authz-congruence"
    return WebProbeResult(kind=kind, url=result.url, sent=result.sent,
                          status=result.status, finding=result.finding,
                          detail=result.detail, evidence=result.variant)
