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
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Optional

from ..models import AuthorizationRecord
from ..noise import paced
from ..web.gate import authorize, get, post

#: Verdict vocabulary. ``LEAD`` is the only one that claims a cross-user effect.
VERDICTS = ("LEAD", "NO_CROSS_USER_EFFECT", "INCONCLUSIVE", "BLOCKED")

_ROLES = ("attacker", "victim")


@dataclass(frozen=True)
class Session:
    """One account the operator owns, identified by the headers it sends."""

    role: str
    headers: Mapping[str, str] = field(default_factory=dict)
    #: The account this session belongs to, as the operator names it. A distinct
    #: credential is not a distinct account: two API keys of one cloud project
    #: send different headers and share every resource. Naming the account lets
    #: the run refuse a pair the operator has declared to be one account; it
    #: cannot prove two unnamed keys are two projects, so the doc says so.
    account: str = ""

    def __post_init__(self) -> None:
        if self.role not in _ROLES:
            raise ValueError(f"role must be one of {_ROLES}, not {self.role!r}")


@dataclass(frozen=True)
class Step:
    """One request: a URL, a method, and a body template holding ``{marker}``."""

    url: str
    method: str = "GET"
    body: str = ""
    #: The request content type for a write. The form-encoded default matches the
    #: ordinary web probes; a JSON API (the Gemini API is one) names
    #: ``application/json`` here, because a form body is refused as malformed and
    #: the plant is then recorded as "did not land" rather than tested.
    content_type: str = ""

    def rendered(self, marker: str) -> bytes:
        return self.body.replace("{marker}", marker).encode()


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


def load_sessions(path: Path | str) -> dict[str, Session]:
    """Read two accounts from JSON: ``{"attacker": {...}, "victim": {...}}``."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    sessions = {role: Session(role, dict(data[role].get("headers", {})),
                              str(data[role].get("account", "")))
                for role in _ROLES if role in data}
    missing = [r for r in _ROLES if r not in sessions]
    if missing:
        raise ValueError(f"a cross-user run needs an account for each of {missing}")
    return sessions


def _step(data: Mapping[str, object], key: str) -> Step:
    raw = data[key]
    if not isinstance(raw, Mapping):
        raise ValueError(f"plan step {key!r} must be an object with a url")
    return Step(str(raw["url"]), str(raw.get("method", "GET")),
                str(raw.get("body", "")), str(raw.get("content_type", "")))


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
    attacker_account = sessions["attacker"].account.strip()
    victim_account = sessions["victim"].account.strip()
    if attacker_account and attacker_account == victim_account:
        return (f"both sessions name account {attacker_account!r}: two credentials of one "
                "account cannot demonstrate a cross-user effect")
    return None


def _call(step: Step, session: Session, marker: str, *, timeout: float,
          record: AuthorizationRecord, allow_private: bool,
          plan: Plan) -> tuple[int, bytes]:
    authorize(record, plan.asset_for(step.url), allow_private)
    headers = {str(k): str(v) for k, v in session.headers.items()}
    host = urllib.parse.urlsplit(step.url).netloc
    with paced(host):
        if step.method.upper() == "GET":
            status, _headers, body = get(step.url, headers=headers, timeout=timeout)
        else:
            status, _headers, body = post(
                step.url, step.rendered(marker),
                headers={**headers,
                         "Content-Type": (step.content_type
                                          or "application/x-www-form-urlencoded")},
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
             allow_private: bool = False, credit_timeout: float = 10.0,
             credit_poll: float = 1.0) -> CrossUserResult:
    """Run one plant/observe differential. Fail closed at every step.

    ``credit_timeout`` bounds a short poll of the attacker's own view. A write can
    land and not be listed a millisecond later (the Files API does exactly this),
    and a landed plant read as "did not land" would abort a run that could have
    answered the question. The poll only ever *confirms* the plant; it never
    creates one, and a timeout keeps the honest `INCONCLUSIVE`.
    """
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

    deadline = time.monotonic() + max(0.0, credit_timeout)
    while True:
        credit_status, credit_body, credit_ev = _do("credit", plan.credit, "attacker")
        if credit_status != 0 and marker.encode() in credit_body:
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(max(0.0, credit_poll))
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
