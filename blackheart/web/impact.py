"""Record the observed differential that turns a web lead into impact evidence.

A probe result says a response looked vulnerable. This layer re-sends a benign
request and the attack request and records the difference (or its absence), so the
triage gate cites an observation rather than a claim. It never upgrades a lead to
a finding.
"""

from __future__ import annotations

from dataclasses import dataclass

from .gate import with_param


@dataclass
class ImpactEvidence:
    kind: str
    differential: bool
    detail: str
    baseline: str
    attack: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "differential": self.differential,
                "detail": self.detail, "baseline": self.baseline, "attack": self.attack}


_ATTACK_PAYLOAD = "<script>blk-victim</script>"


def _body(status: int, body: bytes) -> str:
    return f"HTTP {status} len={len(body)} sha={hash(body) & 0xFFFFFFFF:08x}"


def impact_evidence(probe, kind: str, benign: str, attack: str) -> ImpactEvidence:
    """Send a benign and an attack request and record whether the response differs."""
    probe._authorize()
    b_url = with_param(probe.base_url, probe.param, benign)
    a_url = with_param(probe.base_url, probe.param, attack)
    b_status, _h, b_body = probe._get(b_url)
    a_status, _h, a_body = probe._get(a_url)
    differential = (b_status, b_body) != (a_status, a_body)
    return ImpactEvidence(
        kind, differential,
        "the attack response differs from the benign one" if differential
        else "the attack response is indistinguishable from the benign one",
        _body(b_status, b_body), _body(a_status, a_body),
    )


def _parse_fields(body: bytes) -> dict[str, str]:
    import json

    text = body.decode("utf-8", "replace")
    try:
        data = json.loads(text)
    except Exception:
        data = None
    if isinstance(data, dict):
        return {str(k): str(v) for k, v in data.items()}
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip().strip("<>/").strip()
        if len(line) >= 200:
            continue
        for sep in (":", "="):
            if sep in line:
                k, _, v = line.partition(sep)
                fields[k.strip()] = v.strip()
                break
    return fields


def changed_fields(before: bytes, after: bytes) -> list[str]:
    """The field names whose value differs between the two responses."""
    b, a = _parse_fields(before), _parse_fields(after)
    return sorted(k for k in set(b) | set(a) if b.get(k) != a.get(k))


def classify_change(before: bytes, after: bytes) -> str:
    """Name what kind of change the victim's resource shows (a lead, not a verdict)."""
    fields = changed_fields(before, after)
    text = (before + b" " + after).lower()
    if any(k in text for k in (b"balance", b"amount", b"credit", b"debit")):
        kind = "value"
    elif any(k in text for k in (b"role", b"admin", b"owner", b"permission")):
        kind = "privilege"
    elif any(k in text for k in (b"session", b"token", b"cookie", b"email")):
        kind = "identity"
    else:
        kind = "state"
    return f"{kind}:{fields[0]}" if fields else kind


def victim_impact(probe, victim_url: str | None = None,
                  attacker_url: str | None = None, *, marker: str = "") -> ImpactEvidence:
    """The two-actor check: does the attacker's request change the victim's resource?

    The URLs default to the probe's own surface: the victim reads the bare resource,
    the attacker sends the probe's payload. Fetch the victim's resource, run the
    attacker's request, fetch it again. A change is victim impact; no change is
    ``INFORMATIONAL``.
    """
    probe._authorize()
    victim_url = victim_url or probe.base_url
    attacker_url = attacker_url or with_param(probe.base_url, probe.param, _ATTACK_PAYLOAD)
    v_status, _h, v_before = probe._get(victim_url)
    probe._get(attacker_url)
    v_status2, _h, v_after = probe._get(victim_url)
    changed = v_before != v_after
    kind = classify_change(v_before, v_after)
    return ImpactEvidence(
        f"victim-{kind}",
        changed,
        (f"the victim's {kind} changed after the attacker request ({marker or 'state change'})"
         if changed else
         "the victim's resource did not change; no victim impact observed"),
        _body(v_status, v_before),
        _body(v_status2, v_after),
    )
