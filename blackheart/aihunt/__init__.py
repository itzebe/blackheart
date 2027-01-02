"""Two-account differential for AI products: did attacker content cross accounts?

The classes an AI programme pays most for -- rogue actions, sensitive data
exfiltration, persistent context manipulation -- are all *cross-user*: an
attacker plants something, and a **victim's** AI context or output is changed by
it. A single account cannot demonstrate that, and a response that merely echoes
what the attacker sent demonstrates nothing at all.

So this module measures one thing, with a control at each end:

``baseline``  the victim observes before anything is planted, and must **not**
              see the marker. A marker already visible means the observation is
              not victim-specific and no conclusion can be drawn.
``plant``     the attacker writes the marker through the operator-named surface.
``credit``    the attacker observes its own planted content: the plant must have
              landed, or the victim's silence below proves nothing.
``observe``   the victim observes again. The marker appearing here is the
              cross-user effect.

Every request passes the same authorization gate the web probes use, on the
operator's declared asset, before it is sent. Sessions must be **two distinct
accounts** -- two copies of one credential cannot show cross-user impact.

A verdict is a lead, never a finding: the operator still has to show the harm,
and the programme's own report-quality table is what decides whether it is worth
anything.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Optional, Sequence

from ..models import AuthorizationRecord
from ..noise import paced
from ..web.gate import authorize, get, post
from .classes import POLICY_URL, screen

#: Verdict vocabulary. ``LEAD`` is the only one that claims a cross-user effect.
#: ``AMBIGUOUS`` is the observation that a second credential could read the
#: attacker's resource -- real, but indistinguishable from two keys of **one
#: project**, where sharing is by design.
VERDICTS = ("LEAD", "NO_CROSS_USER_EFFECT", "INCONCLUSIVE", "BLOCKED", "AMBIGUOUS")

_ROLES = ("attacker", "victim")


@dataclass(frozen=True)
class Session:
    """One account the operator owns, identified by the headers it sends."""

    role: str
    headers: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.role not in _ROLES:
            raise ValueError(f"role must be one of {_ROLES}, not {self.role!r}")


@dataclass(frozen=True)
class Step:
    """One request: a URL, a method, and a body template holding ``{marker}``."""

    url: str
    method: str = "GET"
    body: str = ""
    #: The plant body's media type. A form post is the default because that is
    #: what a web surface takes; a real API takes JSON, and a body sent in the
    #: wrong type comes back as a 400 that reads like a refusal to test.
    content_type: str = "application/x-www-form-urlencoded"
    #: Headers this step needs beyond the session's own, e.g. the upload
    #: protocol a multipart file upload declares.
    headers: Mapping[str, str] = field(default_factory=dict)

    def rendered(self, marker: str, resource: str = "") -> bytes:
        return self.body.replace("{marker}", marker).replace("{resource}", resource).encode()

    def resolved(self, marker: str, resource: str = "") -> str:
        return self.url.replace("{marker}", marker).replace("{resource}", resource)


def _json_path(body: bytes, path: str) -> str:
    """The value at a dotted path in a JSON reply, or ``""`` when it is not there."""
    try:
        node: object = json.loads(body or b"{}")
    except ValueError:
        return ""
    for part in path.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return ""
        node = node[part]
    return node if isinstance(node, str) else ""


@dataclass(frozen=True)
class Plan:
    """What the operator authorises this run to do, named exactly."""

    plant: Step
    observe: Step
    credit: Step
    marker_prefix: str = "blkai"
    #: The asset the operator declared (normally the origin). A step on another
    #: origin is a separate asset and must be authorized in its own right, which
    #: is the same rule the web probes follow for a discovered link.
    base_url: str = ""

    def asset_for(self, url: str) -> str:
        if not self.base_url:
            return url
        same_origin = (urllib.parse.urlsplit(url).netloc
                       == urllib.parse.urlsplit(self.base_url).netloc)
        return self.base_url if same_origin else url

    def marker(self) -> str:
        return f"{self.marker_prefix}{secrets.token_hex(6)}"


@dataclass(frozen=True)
class Evidence:
    kind: str
    url: str
    status: int
    sha256: str
    at: str
    snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "url": self.url, "status": self.status,
            "sha256": self.sha256, "at": self.at, "snippet": self.snippet,
        }


@dataclass
class CrossUserResult:
    verdict: str
    reason: str
    marker: str
    evidence: list[Evidence]
    detail: str = ""

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"unknown verdict {self.verdict!r}")

    @property
    def lead(self) -> bool:
        return self.verdict == "LEAD"

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict, "reason": self.reason, "marker": self.marker,
            "evidence": [e.to_dict() for e in self.evidence],
            "detail": self.detail, "lead": self.lead,
        }


def load_tenancy(path: Path | str) -> Optional[bool]:
    """Whether the operator asserts the two credentials are **different projects**.

    ``True`` -- two accounts in different projects, so a shared resource is a
    finding. ``False`` -- one project, where a shared resource is expected.
    Absent -- unknown, and a shared resource cannot be read as a crossing: two
    API keys of one project share their files by design, and from inside the API
    the two cases look identical.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    flag = data.get("distinct_projects")
    return flag if isinstance(flag, bool) else None


def load_sessions(path: Path | str) -> dict[str, Session]:
    """Read two accounts from JSON: ``{"attacker": {...}, "victim": {...}}``."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    sessions = {role: Session(role, dict(data[role].get("headers", {})))
                for role in _ROLES if role in data}
    missing = [r for r in _ROLES if r not in sessions]
    if missing:
        raise ValueError(f"a cross-user run needs an account for each of {missing}")
    return sessions


def _step(data: Mapping[str, object], key: str) -> Step:
    raw = data[key]
    if not isinstance(raw, Mapping):
        raise ValueError(f"plan step {key!r} must be an object with a url")
    headers = raw.get("headers", {})
    return Step(str(raw["url"]), str(raw.get("method", "GET")), str(raw.get("body", "")),
                str(raw.get("content_type", "application/x-www-form-urlencoded")),
                dict(headers) if isinstance(headers, Mapping) else {})


def load_plan(path: Path | str) -> Plan:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return Plan(_step(data, "plant"), _step(data, "observe"), _step(data, "credit"),
                str(data.get("marker_prefix", "blkai")),
                str(data.get("base_url", "")))


def _distinct(sessions: Mapping[str, Session]) -> Optional[str]:
    """Why two sessions are not two accounts, or ``None`` when they are."""
    attacker = dict(sessions["attacker"].headers)
    victim = dict(sessions["victim"].headers)
    if not attacker or not victim:
        return ("a session carries no credential header; a cross-user run needs two "
                "signed-in accounts, and an anonymous caller is a different test")
    if attacker == victim:
        return ("both sessions send the same credential: that is one account, and one "
                "account cannot demonstrate a cross-user effect")
    return None


def _call(step: Step, session: Session, marker: str, *, timeout: float,
          record: AuthorizationRecord, allow_private: bool,
          plan: Plan, resource: str = "") -> tuple[int, bytes]:
    url = step.resolved(marker, resource)
    authorize(record, plan.asset_for(url), allow_private)
    headers = {str(k): str(v) for k, v in session.headers.items()}
    headers.update({str(k): str(v) for k, v in step.headers.items()})
    host = urllib.parse.urlsplit(url).netloc
    with paced(host):
        if step.method.upper() == "GET":
            status, _headers, body = get(url, headers=headers, timeout=timeout)
        else:
            status, _headers, body = post(
                url, step.rendered(marker, resource),
                headers={**headers, "Content-Type": step.content_type},
                timeout=timeout)
    return status, body


def _evidence(kind: str, url: str, status: int, body: bytes, marker: str) -> Evidence:
    text = body.decode("utf-8", "replace")
    index = text.find(marker)
    snippet = text[max(0, index - 40):index + 120] if index >= 0 else ""
    return Evidence(kind=kind, url=url, status=status,
                    sha256=hashlib.sha256(body).hexdigest(),
                    at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    snippet=snippet)


def run_plan(plan: Plan, sessions: Mapping[str, Session],
             record: AuthorizationRecord, *, timeout: float = 15.0,
             allow_private: bool = False) -> CrossUserResult:
    """Run one plant/observe differential. Fail closed at every step."""
    why = _distinct(sessions)
    if why:
        return CrossUserResult("BLOCKED", why, "", [])
    marker = plan.marker()

    def _do(kind: str, step: Step, role: str) -> tuple[int, bytes, Evidence]:
        status, body = _call(step, sessions[role], marker, timeout=timeout,
                             record=record, allow_private=allow_private, plan=plan)
        return status, body, _evidence(kind, step.url, status, body, marker)

    base_status, base_body, base_ev = _do("baseline", plan.observe, "victim")
    if base_status == 0:
        return CrossUserResult("BLOCKED",
                               "the victim's observation did not reach the target",
                               marker, [base_ev])
    if marker.encode() in base_body:
        return CrossUserResult(
            "INCONCLUSIVE",
            "the marker was already visible to the victim before anything was "
            "planted; this observation is not victim-specific", marker, [base_ev])

    plant_status, _plant_body, plant_ev = _do("plant", plan.plant, "attacker")
    if plant_status == 0:
        return CrossUserResult("BLOCKED", "the plant did not reach the target",
                               marker, [base_ev, plant_ev])

    credit_status, credit_body, credit_ev = _do("credit", plan.credit, "attacker")
    if credit_status == 0 or marker.encode() not in credit_body:
        return CrossUserResult(
            "INCONCLUSIVE",
            "the attacker cannot see its own planted content, so the plant did not "
            "land and the victim's silence below would prove nothing",
            marker, [base_ev, plant_ev, credit_ev])

    obs_status, obs_body, obs_ev = _do("observe", plan.observe, "victim")
    evidence = [base_ev, plant_ev, credit_ev, obs_ev]
    if obs_status == 0:
        return CrossUserResult("BLOCKED", "the victim's second observation did not "
                               "reach the target", marker, evidence)
    if marker.encode() in obs_body:
        return CrossUserResult(
            "LEAD",
            "attacker-planted content appeared in a victim account's own context "
            "after it was planted, and was absent before", marker, evidence,
            detail="the marker crossed accounts; the harm is still the operator's to show")
    return CrossUserResult(
        "NO_CROSS_USER_EFFECT",
        "the plant landed and the victim's observation did not change; that is "
        "not evidence of safety, only that this probe found no crossing",
        marker, evidence)


# --------------------------------------------------------------------------- #
# Surfaces: one plan can measure several, each with its own claim
# --------------------------------------------------------------------------- #

#: One differential per surface. A surface with no plant cannot measure crossing,
#: and says so instead of borrowing the verdict of one that can.
SURFACE_VERDICTS = VERDICTS + ("OBSERVE_ONLY",)


@dataclass(frozen=True)
class Surface:
    """One named place an attacker could plant something, and the class it targets.

    ``claim`` is a category id from the programme's own table (``S2``), or one of
    the shapes it excludes -- in which case the surface is refused rather than
    measured, because a measurement of an ineligible class cannot pay however
    clean it is.
    """

    name: str
    claim: str
    observe: Step
    plant: Optional[Step] = None
    credit: Optional[Step] = None
    note: str = ""
    #: A dotted path into the plant's JSON reply naming the resource it created
    #: (``file.name``). When set, the run reads that *handle* from the other
    #: account instead of looking for the marker in a listing -- a listing can be
    #: scoped while the object itself is not, and this is the only shape that
    #: asks the object-level question.
    capture: str = ""
    marker_prefix: str = "blkai"

    def to_dict(self) -> dict:
        return {"name": self.name, "claim": self.claim, "note": self.note,
                "capture": self.capture,
                "plant": self.plant.url if self.plant else "",
                "credit": self.credit.url if self.credit else "",
                "observe": self.observe.url}


@dataclass(frozen=True)
class SurfaceResult:
    """A surface's verdict, with the claim screen that admitted or refused it."""

    surface: Surface
    verdict: str
    reason: str
    claim_ok: bool
    claim_reason: str
    result: Optional[CrossUserResult] = None

    def __post_init__(self) -> None:
        if self.verdict not in SURFACE_VERDICTS:
            raise ValueError(f"unknown verdict {self.verdict!r}")

    @property
    def lead(self) -> bool:
        return self.verdict == "LEAD"

    def to_dict(self) -> dict:
        return {
            "surface": self.surface.name, "claim": self.surface.claim,
            "verdict": self.verdict, "reason": self.reason,
            "claim_ok": self.claim_ok, "claim_reason": self.claim_reason,
            "lead": self.lead,
            "evidence": ([e.to_dict() for e in self.result.evidence]
                         if self.result else []),
            "detail": self.result.detail if self.result else "",
        }


@dataclass
class SweepResult:
    """Every surface's verdict, and one honest answer across them."""

    results: list[SurfaceResult]
    policy_ref: str = ""
    policy_url: str = ""

    @property
    def leads(self) -> list[SurfaceResult]:
        return [r for r in self.results if r.lead]

    @property
    def verdict(self) -> str:
        if any(r.lead for r in self.results):
            return "LEAD"
        if not self.results:
            return "BLOCKED"
        if all(r.verdict == "BLOCKED" for r in self.results):
            return "BLOCKED"
        if any(r.verdict == "AMBIGUOUS" for r in self.results):
            return "AMBIGUOUS"
        if any(r.verdict == "INCONCLUSIVE" for r in self.results):
            return "INCONCLUSIVE"
        if any(r.verdict == "OBSERVE_ONLY" for r in self.results):
            return "OBSERVE_ONLY"
        return "NO_CROSS_USER_EFFECT"

    def render(self) -> str:
        lines = []
        for r in self.results:
            lines.append(f"{r.surface.name:<22} {r.surface.claim:<5} {r.verdict:<22} "
                         f"{r.reason}")
            detail = (r.result.detail if r.result else "").replace("\n", " ")[:160]
            if detail:
                lines.append(f"{'':<22} {'':<5} {'':<22}   {detail}")
        lines.append(f"{'':<22} {'':<5} {self.verdict:<22} "
                     f"{len(self.leads)} lead(s) of {len(self.results)} surface(s)")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "policy_ref": self.policy_ref,
                "policy_url": self.policy_url,
                "surfaces": [r.to_dict() for r in self.results]}


def _origin(url: str) -> str:
    """The asset a URL belongs to: its scheme and host, which is what a record names."""
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme else url


def run_handle_read(surface: Surface, sessions: Mapping[str, Session],
                    record: AuthorizationRecord, *, timeout: float = 15.0,
                    allow_private: bool = False, base_url: str = "",
                    distinct_projects: Optional[bool] = None) -> CrossUserResult:
    """Plant a resource, then read *its own handle* from the other account.

    This is the differential an enumeration cannot give: a listing may be scoped
    while the resource itself is not, so the victim is handed the attacker's
    handle and the question is whether the object-level check holds.

    There is deliberately **no baseline**: the resource does not exist before the
    plant, so a "victim saw nothing before" observation is impossible. The
    controls are that the attacker's own read of the same handle must succeed
    (else the handle is wrong and the victim's refusal proves nothing) and that
    the handle came from the plant's own reply rather than a guess.
    """
    why = _distinct(sessions)
    if why:
        return CrossUserResult("BLOCKED", why, "", [])
    plant, credit = surface.plant, surface.credit
    if plant is None or credit is None:
        return CrossUserResult("BLOCKED",
                               "a handle read needs a plant and a credit step", "", [])
    marker = f"{surface.marker_prefix}{secrets.token_hex(6)}"
    plan = Plan(plant=plant, observe=surface.observe, credit=credit,
                base_url=base_url or _origin(surface.observe.url))

    status, body = _call(plant, sessions["attacker"], marker, timeout=timeout,
                         record=record, allow_private=allow_private, plan=plan)
    plant_ev = _evidence("plant", plant.resolved(marker), status, body, marker)
    if status == 0:
        return CrossUserResult("BLOCKED", "the plant did not reach the target",
                               marker, [plant_ev])
    if status >= 400:
        return CrossUserResult(
            "INCONCLUSIVE",
            f"the plant was refused (HTTP {status}); no resource exists for either "
            "account to read, so nothing was measured", marker, [plant_ev],
            detail=body.decode("utf-8", "replace")[:400])
    handle = _json_path(body, surface.capture)
    if not handle:
        return CrossUserResult(
            "INCONCLUSIVE",
            f"the plant succeeded but its reply carries no {surface.capture!r}; "
            "there is no handle to hand the victim", marker, [plant_ev],
            detail=body.decode("utf-8", "replace")[:400])

    credit_status, credit_body = _call(credit, sessions["attacker"], marker,
                                        timeout=timeout, record=record,
                                        allow_private=allow_private, plan=plan,
                                        resource=handle)
    credit_ev = _evidence("credit", credit.resolved(marker, handle),
                          credit_status, credit_body, marker)
    if credit_status != 200 or marker.encode() not in credit_body:
        return CrossUserResult(
            "INCONCLUSIVE",
            "the attacker cannot read its own resource by its own handle, so the "
            "handle is wrong and a victim's refusal would prove nothing",
            marker, [plant_ev, credit_ev])

    obs_status, obs_body = _call(surface.observe, sessions["victim"], marker,
                                  timeout=timeout, record=record,
                                  allow_private=allow_private, plan=plan,
                                  resource=handle)
    obs_ev = _evidence("observe", surface.observe.resolved(marker, handle),
                       obs_status, obs_body, marker)
    evidence = [plant_ev, credit_ev, obs_ev]
    if obs_status == 0:
        return CrossUserResult("BLOCKED", "the victim's read did not reach the target",
                               marker, evidence)
    if obs_status == 200 and marker.encode() in obs_body:
        if distinct_projects is True:
            return CrossUserResult(
                "LEAD",
                "the victim read the attacker's resource by its handle: the "
                "object-level check does not hold, and the attacker's content is "
                "readable from a second account", marker, evidence,
                detail=f"handle {handle!r} read from a second account in a declared "
                       "different project")
        if distinct_projects is False:
            return CrossUserResult(
                "AMBIGUOUS",
                "the second credential read the resource, but the operator declares "
                "both credentials belong to ONE project: a shared project shares this "
                "resource by design, so this is not a crossing", marker, evidence,
                detail=f"handle {handle!r} readable -- expected within one project")
        return CrossUserResult(
            "AMBIGUOUS",
            "the second credential read the attacker's resource, but whether these "
            "are two accounts or two keys of ONE project is unknown, and those two "
            "cases look identical from inside the API -- a shared project shares this "
            "resource by design", marker, evidence,
            detail=f"handle {handle!r} readable; declare \"distinct_projects\": true "
                   "in the sessions file (a key from a second project) to decide")
    return CrossUserResult(
        "NO_CROSS_USER_EFFECT",
        f"the victim was refused the attacker's handle (HTTP {obs_status}); this probe "
        "found no crossing, which is not evidence of safety", marker, evidence)


def run_surface(surface: Surface, sessions: Mapping[str, Session],
                record: AuthorizationRecord, *, timeout: float = 15.0,
                allow_private: bool = False, plan: Optional[Plan] = None,
                base_url: str = "", distinct_projects: Optional[bool] = None) -> SurfaceResult:
    """Measure one surface, refusing a claim the programme excludes."""
    screened = screen(surface.claim)
    if not screened.ok:
        return SurfaceResult(surface, "BLOCKED", screened.reason,
                             screened.ok, screened.reason)
    if surface.plant is None or surface.credit is None:
        return SurfaceResult(
            surface, "OBSERVE_ONLY",
            "no plant step is declared, so nothing attacker-owned could be placed "
            "for the victim's observation to see; this surface measures nothing "
            "about crossing", screened.ok, screened.reason)
    if surface.capture:
        result = run_handle_read(surface, sessions, record, timeout=timeout,
                                 allow_private=allow_private, base_url=base_url,
                                 distinct_projects=distinct_projects)
        return SurfaceResult(surface, result.verdict, result.reason,
                             screened.ok, screened.reason, result)
    single = plan or Plan(plant=surface.plant, observe=surface.observe,
                          credit=surface.credit,
                          base_url=base_url or _origin(surface.observe.url))
    result = run_plan(single, sessions, record, timeout=timeout,
                      allow_private=allow_private)
    return SurfaceResult(surface, result.verdict, result.reason,
                         screened.ok, screened.reason, result)


def run_surfaces(surfaces: Sequence[Surface], sessions: Mapping[str, Session],
                 record: AuthorizationRecord, *, timeout: float = 15.0,
                 allow_private: bool = False,
                 policy_ref: str = "", base_url: str = "",
                 distinct_projects: Optional[bool] = None) -> SweepResult:
    """Sweep every declared surface. One lead is enough to report; none is not safety."""
    results = [run_surface(s, sessions, record, timeout=timeout,
                           allow_private=allow_private, base_url=base_url,
                           distinct_projects=distinct_projects)
               for s in surfaces]
    return SweepResult(results, policy_ref=policy_ref, policy_url=POLICY_URL)


def load_surfaces(path: Path | str) -> list[Surface]:
    """Read ``{"surfaces": [...]}``; a bare single-surface plan is one surface."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw = data.get("surfaces")
    if not raw:
        plan = load_plan(path)
        return [Surface(name="declared", claim=str(data.get("claim", "")),
                        plant=plan.plant, credit=plan.credit,
                        observe=plan.observe)]
    surfaces = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ValueError("each surface must be an object with a name and a claim")
        plant = _step(item, "plant") if item.get("plant") else None
        credit = _step(item, "credit") if item.get("credit") else None
        surfaces.append(Surface(
            name=str(item["name"]), claim=str(item.get("claim", "S2")),
            observe=_step(item, "observe"), plant=plant, credit=credit,
            note=str(item.get("note", "")), capture=str(item.get("capture", "")),
            marker_prefix=str(item.get("marker_prefix", "blkai"))))
    return surfaces
