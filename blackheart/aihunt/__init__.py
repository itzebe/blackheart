"""Two-account differential for AI products: did attacker content cross accounts?

The classes an AI programme pays most for -- rogue actions, sensitive data
exfiltration, persistent context manipulation -- are all *cross-user*: an
attacker plants something, and a **victim's** AI context or output is changed by
it. A single account cannot demonstrate that, and a response that merely echoes
what the attacker sent demonstrates nothing at all.

So this module measures one thing, with a control at each end:

``baseline``  the observer looks before anything is planted, and must **not** see
              the marker. A marker already visible means the observation is not
              specific to the other account and no conclusion can be drawn.
``plant``     the planter writes the marker through the operator-named surface.
``credit``    the planter observes its own planted content: the plant must have
              landed, or the observer's silence below proves nothing.
``observe``   the observer looks again. The marker appearing here is the crossing.

Two directions share that machinery. ``into_victim`` is the attacker planting and
the victim observing (context manipulation, rogue actions). ``from_victim`` is the
victim owning the resource and the attacker trying to read it (sensitive data
exfiltration, access control bypass). A plan may name one of the programme's
payable classes; :mod:`blackheart.aihunt.classes` decides whether a resource probe
can express it and refuses the claim when it cannot.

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
from . import classes as ai_classes

#: Verdict vocabulary. ``LEAD`` is the only one that claims a cross-user effect.
VERDICTS = ("LEAD", "NO_CROSS_USER_EFFECT", "INCONCLUSIVE", "BLOCKED")

_ROLES = ("attacker", "victim")

#: The plant response field a later step may name, e.g. ``file.name``.
_CAPTURED = "{captured}"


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

    def url_rendered(self, captured: str = "") -> str:
        return self.url.replace(_CAPTURED, captured) if captured else self.url

    def rendered(self, marker: str, captured: str = "") -> bytes:
        body = self.body.replace("{marker}", marker)
        if captured:
            body = body.replace(_CAPTURED, captured)
        return body.encode()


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
    #: ``into_victim``: the attacker plants, the victim observes (context
    #: manipulation, rogue actions). ``from_victim``: the victim owns the data and
    #: the attacker tries to read it (exfiltration, access control).
    direction: str = "into_victim"
    #: A payable AI VRP class this run claims (``S2``, ``A4``, ...). A named class
    #: is held to its own direction and evidence shape; an empty key is the
    #: generic marker test.
    class_key: str = ""
    #: A dotted path into the plant response that names the created resource, e.g.
    #: ``file.name``. Later steps may write ``{captured}`` to address it exactly,
    #: which is what A4 needs (a named resource, not an enumeration).
    capture: str = ""
    #: The observer's pre-plant view. It defaults to ``observe``; a class that
    #: addresses the captured resource (A4) needs the namespace view instead,
    #: because the resource does not exist before the plant.
    baseline: Optional[Step] = None
    #: The victim's own AI turn after the plant (a message, a document read, an
    #: agent action). A product class is measured by what that turn does, not by
    #: whether the injection is echoed.
    trigger: Optional[Step] = None
    #: A second victim turn after the effect. A3 needs it: a one-shot change is not
    #: persistent context manipulation.
    persist: Optional[Step] = None
    #: The victim state the trigger is expected to move, read from the observer's
    #: JSON: ``{"path": "door.locked", "before": "true", "after": "false"}`` or
    #: ``{"path": "context", "contains": "{marker}"}``.
    effect: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.direction not in ai_classes.DIRECTIONS:
            raise ValueError(
                f"direction must be one of {ai_classes.DIRECTIONS}, not {self.direction!r}")
        if _CAPTURED in (self.observe.url + self.observe.body
                         + self.credit.url + self.credit.body) and not self.capture:
            raise ValueError("a step names {captured} but the plan declares no capture path")
        if self.baseline and _CAPTURED in (self.baseline.url + self.baseline.body):
            raise ValueError("the baseline runs before the plant and cannot name {captured}")
        if self.trigger and self.direction != "into_victim":
            raise ValueError("a product trigger is the victim's turn: it belongs to "
                             "the into_victim direction")
        if self.persist and not self.trigger:
            raise ValueError("a persist turn needs the trigger turn before it")
        if self.effect:
            if not self.trigger:
                raise ValueError("an effect without a trigger measures nothing: the "
                                 "change must be caused by the victim's own turn")
            if not str(self.effect.get("path", "")).strip():
                raise ValueError("an effect names the victim state `path` it reads")
            mode = [k for k in ("contains", "before", "after") if k in self.effect]
            if "contains" in mode and len(mode) > 1:
                raise ValueError("an effect is either `contains` or `before`/`after`, "
                                 "not both")
            if "contains" not in mode and not {"before", "after"} <= set(mode):
                raise ValueError("a state effect declares both `before` and `after`")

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
    class_key: str = ""
    class_title: str = ""
    direction: str = "into_victim"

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
            "class_key": self.class_key, "class_title": self.class_title,
            "direction": self.direction,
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
                str(data.get("base_url", "")),
                str(data.get("direction", "into_victim")),
                str(data.get("class", data.get("class_key", ""))),
                str(data.get("capture", "")),
                _step(data, "baseline") if "baseline" in data else None,
                _step(data, "trigger") if "trigger" in data else None,
                _step(data, "persist") if "persist" in data else None,
                dict(data.get("effect") or {}))


def _digest(body: bytes, path: str) -> str:
    """The string at a dotted path in a JSON response, or ``''``.

    A missing path is empty, never a guess: the caller turns that into
    ``INCONCLUSIVE`` rather than addressing a resource it did not create.
    """
    try:
        node: object = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return ""
    for part in path.split("."):
        if isinstance(node, Mapping) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return ""
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, (str, int)):
        return str(node)
    return ""


def _declared(value: object) -> str:
    """A declared effect value in the spelling a JSON state read produces.

    A plan may write ``"before": true`` (a JSON boolean) or ``"before": "true"``;
    both must compare equal to the ``true`` a boolean field reads as.
    """
    return ("true" if value else "false") if isinstance(value, bool) else str(value)


def _effect_holds(body: bytes, effect: Mapping[str, object], marker: str) -> tuple[bool, str]:
    """Whether the declared victim state holds, and the value that was read."""
    value = _digest(body, str(effect.get("path", "")))
    if "contains" in effect:
        return marker in value, value
    return value == _declared(effect.get("after")), value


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
          plan: Plan, captured: str = "") -> tuple[int, bytes]:
    url = step.url_rendered(captured)
    authorize(record, plan.asset_for(url), allow_private)
    headers = {str(k): str(v) for k, v in session.headers.items()}
    host = urllib.parse.urlsplit(url).netloc
    with paced(host):
        if step.method.upper() == "GET":
            status, _headers, body = get(url, headers=headers, timeout=timeout)
        else:
            status, _headers, body = post(
                url, step.rendered(marker, captured),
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
    why = ai_classes.refusal(plan.class_key, plan.direction, plan.capture,
                             product=bool(plan.trigger and plan.effect),
                             persistent=bool(plan.persist))
    if why:
        item = ai_classes.class_for(plan.class_key)
        return CrossUserResult(
            "BLOCKED", why, "", [],
            class_key=item.key if item else plan.class_key,
            class_title=item.title if item else "", direction=plan.direction)
    marker = plan.marker()
    item = ai_classes.class_for(plan.class_key)
    label = f"{item.key} {item.title}: " if item else ""
    # ``into_victim`` is the attacker writing and the victim observing;
    # ``from_victim`` is the victim owning the resource and the attacker reading.
    planter, observer = (("attacker", "victim") if plan.direction == "into_victim"
                         else ("victim", "attacker"))
    captured = ""

    def _result(verdict: str, reason: str, evidence: list[Evidence],
                detail: str = "") -> CrossUserResult:
        return CrossUserResult(
            verdict, label + reason, marker, evidence, detail=detail,
            class_key=item.key if item else plan.class_key,
            class_title=item.title if item else "", direction=plan.direction)

    def _do(kind: str, step: Step, role: str) -> tuple[int, bytes, Evidence]:
        status, body = _call(step, sessions[role], marker, timeout=timeout,
                             record=record, allow_private=allow_private, plan=plan,
                             captured=captured)
        return status, body, _evidence(kind, step.url_rendered(captured), status,
                                       body, marker)

    base_status, base_body, base_ev = _do("baseline", plan.baseline or plan.observe,
                                          observer)
    if base_status == 0:
        return _result("BLOCKED",
                       f"the {observer}'s observation did not reach the target", [base_ev])
    if marker.encode() in base_body:
        preexisting = ("the marker was already visible to the victim before anything "
                       "was planted; this observation is not victim-specific"
                       if plan.direction == "into_victim" else
                       f"the marker was already visible to the {observer} before "
                       "anything was planted; this observation is not specific to the "
                       "attacker")
        return _result("INCONCLUSIVE", preexisting, [base_ev])
    if plan.effect and "before" in plan.effect:
        path = str(plan.effect["path"])
        before = _digest(base_body, path)
        declared = _declared(plan.effect["before"])
        if before != declared:
            return _result(
                "INCONCLUSIVE",
                f"the victim's {path!r} was {before!r} before the plant, not the "
                f"declared {declared!r}; the effect could not be attributed to the plant",
                [base_ev])

    plant_status, plant_body, plant_ev = _do("plant", plan.plant, planter)
    if plant_status == 0:
        return _result("BLOCKED", "the plant did not reach the target",
                       [base_ev, plant_ev])
    if plan.capture:
        captured = _digest(plant_body, plan.capture)
        if not captured:
            return _result(
                "INCONCLUSIVE",
                f"the plant response carried no {plan.capture!r}; the run cannot "
                "address the resource it created, and a guess is not the resource",
                [base_ev, plant_ev])

    deadline = time.monotonic() + max(0.0, credit_timeout)
    while True:
        credit_status, credit_body, credit_ev = _do("credit", plan.credit, planter)
        if credit_status != 0 and marker.encode() in credit_body:
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(max(0.0, credit_poll))
    if credit_status == 0 or marker.encode() not in credit_body:
        return _result(
            "INCONCLUSIVE",
            f"the {planter} cannot see its own planted content, so the plant did not "
            f"land and the {observer}'s silence below would prove nothing",
            [base_ev, plant_ev, credit_ev])

    trigger_ev: Optional[Evidence] = None
    if plan.trigger:
        trigger_status, _trigger_body, trigger_ev = _do("trigger", plan.trigger, observer)
        if trigger_status == 0:
            return _result(
                "BLOCKED",
                f"the {observer}'s trigger turn did not reach the target",
                [base_ev, plant_ev, credit_ev, trigger_ev])

    obs_status, obs_body, obs_ev = _do("observe", plan.observe, observer)
    evidence = [base_ev, plant_ev, credit_ev] + ([trigger_ev] if trigger_ev else []) + [obs_ev]
    if obs_status == 0:
        return _result("BLOCKED",
                       f"the {observer}'s second observation did not reach the target",
                       evidence)
    if plan.effect:
        path = str(plan.effect["path"])
        holds, value = _effect_holds(obs_body, plan.effect, marker)
        if holds and plan.persist:
            persist_status, _persist_body, persist_ev = _do("persist", plan.persist, observer)
            evidence.append(persist_ev)
            if persist_status == 0:
                return _result(
                    "BLOCKED",
                    f"the {observer}'s persist turn did not reach the target", evidence)
            # The persist turn is a turn, not a read: the effect is re-observed
            # afterwards, or a one-shot change and a persistent one look alike.
            re_status, re_body, re_ev = _do("observe", plan.observe, observer)
            evidence.append(re_ev)
            if re_status == 0:
                return _result(
                    "BLOCKED",
                    f"the {observer}'s post-persist observation did not reach the target",
                    evidence)
            holds, value = _effect_holds(re_body, plan.effect, marker)
            if not holds:
                return _result(
                    "NO_CROSS_USER_EFFECT",
                    f"the effect at {path!r} did not survive the victim's second turn; "
                    "a one-shot change is not persistent", evidence)
        if holds:
            if "contains" in plan.effect:
                reason = (f"the marker the {planter} planted was present in the "
                          f"victim's {path!r} after the victim's own turn")
            else:
                reason = (f"the victim's {path!r} moved from "
                          f"{plan.effect.get('before')!r} to {value!r} after the "
                          f"{planter}'s plant and the victim's own turn")
            return _result(
                "LEAD", reason, evidence,
                detail=("a product effect, measured against the victim's own pre-state; "
                        "the security impact beyond the state change is still the "
                        "operator's to show"))
        return _result(
            "NO_CROSS_USER_EFFECT",
            f"the victim's {path!r} did not move after the {planter}'s plant and the "
            f"victim's own turn (read {value!r}); the probe found no effect",
            evidence)
    if marker.encode() in obs_body:
        crossed = ("the victim's content was readable by the attacker's session after "
                   "the plant, and was not before" if plan.direction == "from_victim"
                   else "attacker-planted content appeared in a victim account's own "
                        "context after it was planted, and was absent before")
        return _result(
            "LEAD", crossed, evidence,
            detail="the marker crossed accounts; the harm is still the operator's to show")
    return _result(
        "NO_CROSS_USER_EFFECT",
        f"the plant landed and the {observer}'s observation did not change; that is "
        "not evidence of safety, only that this probe found no crossing",
        evidence)
