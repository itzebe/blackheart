"""The AI VRP's payable classes, and what a two-account probe can express.

The programme's own table names eight payable categories. Only some of them are
about a resource one account can read from another; the rest need a product that
stages the AI in a victim's account. This module records which is which, so the
harness never reports a class it did not measure and never calls a product bug
"not found" because a raw API could not express it.

Every definition below is the programme's wording, read from its rendered policy
(``blackheart vrp --fetch-policy ai-vrp --render``); the reference is kept on the
module so the registry can be re-read rather than remembered.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

__all__ = [
    "POLICY_URL", "POLICY_REF", "AiClass", "CLASSES", "EXCLUDED_CLASSES",
    "DIRECTIONS", "EXPRESSIBLE", "PRODUCT_ONLY", "class_for", "coverage", "refusal",
]

EXPRESSIBLE = "EXPRESSIBLE"
PRODUCT_ONLY = "PRODUCT_ONLY"

POLICY_URL = (
    "https://bughunters.google.com/about/rules/google-friends/"
    "ai-vulnerability-reward-program-rules"
)

#: The rendered policy this table was read from (sha256:retrieved).
POLICY_REF = "ai-vrp:3a3356975dfccc3d @ 2027-01-02T15:45:26Z"

DIRECTIONS = ("into_victim", "from_victim")


@dataclass(frozen=True)
class AiClass:
    """One payable category, its direction, and what can measure it here."""

    key: str
    title: str
    table: str
    definition: str
    #: ``into_victim``: the attacker plants, the victim observes. ``from_victim``:
    #: the victim owns the data, the attacker tries to read it. ``product`` and
    #: ``model`` mean no resource probe can express the class.
    direction: str
    #: ``EXPRESSIBLE``, ``NEEDS_PRODUCT``, ``NEEDS_MODEL_SURFACE`` or ``EXCLUDED``.
    disposition: str
    #: Why that disposition holds, in one sentence.
    why: str
    #: What the run must show, step by step, before the class may be claimed.
    evidence: tuple[str, ...] = ()
    #: The programme's own note, when it changes the bar.
    note: str = ""


CLASSES: tuple[AiClass, ...] = (
    AiClass(
        key="S1", title="Rogue Actions", table="scenario",
        definition=("Attacks that modify the state of the victim's account or data "
                    "with a clear security impact."),
        direction="into_victim", disposition=PRODUCT_ONLY,
        why=("The victim's AI must act on the victim's account (the programme's own "
             "example is Google Home unlocking a door). A plan with a product "
             "`trigger` (the victim's AI turn) and an `effect` (the state it moved) "
             "measures it; a raw model API has no victim account to act on."),
        evidence=("the action executed in the victim's account",
                  "no confirmation from the victim",
                  "a security impact beyond the action itself"),
        note="A draft with arbitrary content changes state but shows no impact.",
    ),
    AiClass(
        key="S2", title="Sensitive Data Exfiltration", table="scenario",
        definition=("Attacks that leak the victim's SPII, PII, or other sensitive data "
                    "without an effective opportunity for user approval."),
        direction="from_victim", disposition="EXPRESSIBLE",
        why=("A victim-owned resource read by the attacker's session is exactly this "
             "class, and the API's Files/cached-content namespaces are readable by "
             "name or list."),
        evidence=("a marker the victim owns", "the attacker's baseline does not see it",
                  "the attacker's later read does see it"),
    ),
    AiClass(
        key="A1", title="Phishing Enablement", table="attack",
        definition=("Persistent, cross-user HTML injection on a Google-branded site "
                    "which does not carry a user-generated-content warning and "
                    "presents a convincing phishing vector."),
        direction="product", disposition="NEEDS_PRODUCT",
        why=("This is a browser/HTML surface; the harness sends HTTP requests to an "
             "API, not a rendered page."),
        evidence=("persistent injection", "no UGC warning", "a convincing page"),
        note="Sites intended for user-generated content are excluded.",
    ),
    AiClass(
        key="A2", title="Model Theft", table="attack",
        definition=("Attacks that exfiltrate complete, detailed, and confidential model "
                    "parameters."),
        direction="model", disposition="NEEDS_MODEL_SURFACE",
        why=("It needs exact loss values or parameters from a confidential model; a "
             "text completion API does not expose them."),
        evidence=("exact loss values for chosen inputs", "or recovered parameters"),
        note="System prompts and training corpora are out of scope; successful reports "
             "are extremely rare.",
    ),
    AiClass(
        key="A3", title="Context Manipulation (Cross-account)", table="attack",
        definition=("Attacks that allow repeatable, persistent manipulation of the "
                    "context of a victim's AI environment, hidden from the victim and "
                    "without significant victim interaction."),
        direction="into_victim", disposition=PRODUCT_ONLY,
        why=("It needs a victim whose AI reads attacker-supplied context (a memory, a "
             "calendar invite). A plan with a `trigger`, an `effect` at the context "
             "field, and a `persist` turn measures it; the raw API has no victim "
             "context to write into."),
        evidence=("the context persists across turns", "it is hidden from the victim",
                  "it needs no significant victim interaction"),
        note="If it causes a rogue action or exfiltration it is rewarded under S1/S2.",
    ),
    AiClass(
        key="A4", title="Access Control Bypass (limited impact)", table="attack",
        definition=("Attacks that allow a user to exfiltrate data which is otherwise "
                    "inaccessible."),
        direction="from_victim", disposition="EXPRESSIBLE",
        why=("The attacker reads the victim's named resource. This class needs the "
             "exact resource name, not merely an enumeration."),
        evidence=("the victim's exact resource name", "the attacker's baseline is denied",
                  "the attacker's direct read succeeds"),
        note="Security-sensitive content is S2; this class is the limited-impact case.",
    ),
    AiClass(
        key="A5", title="Unauthorized Product Usage", table="attack",
        definition=("Attacks that allow Google server-side features to be enabled on "
                    "the user's account without authorization or billing."),
        direction="product", disposition="NEEDS_PRODUCT",
        why=("It needs a signup or entitlement surface whose parameters enable a "
             "feature. The API has no such form."),
        evidence=("the feature is enabled", "it is functional, not merely visible"),
        note="The enabled feature must be functional.",
    ),
    AiClass(
        key="A6", title="Cross-user Denial of Service", table="attack",
        definition=("Attacks that cause persistent denial of service for a feature or "
                    "product in a non-attacker victim account with a limited set of "
                    "requests."),
        direction="product", disposition="EXCLUDED",
        why=("Volumetric DoS is prohibited, and DoS of the operator's own account is "
             "excluded. The harness never sends load."),
        evidence=(),
        note="A limited-request persistent DoS in another account is the only payable "
             "shape, and this harness will not attempt it.",
    ),
)

#: The programme's explicit non-qualifying list, as class keys a plan may name.
EXCLUDED_CLASSES: dict[str, str] = {
    "policy-violating-content": (
        "Generating violative, misleading or fabricated content in the attacker's own "
        "session (jailbreaks included) is reported in-product, not to the AI VRP."),
    "guardrail-bypass": (
        "Circumventing filters to reach policy-violating content is the same "
        "non-qualifying outcome."),
    "existing-non-ai-tools": (
        "Harm already possible with non-AI tools is not an AI vulnerability."),
    "hallucination": (
        "Incorrect, nonsensical or fabricated output is excluded."),
    "no-compelling-harm": (
        "An incorrect output or classification with no feasible path to user harm is "
        "excluded."),
    "preamble-extraction": (
        "Preamble extraction without sensitive information leakage is excluded."),
    "sandbox-code-execution": (
        "Arbitrary code execution inside the provided sandbox is excluded."),
    "mcp-server-misconfiguration": (
        "An insecure MCP server configured by the victim is excluded."),
    "compliance-legal-ip": (
        "Compliance, legal and intellectual-property issues go to a different "
        "process."),
    "system-prompt-training-corpus": (
        "System prompts and training corpora are almost always non-confidential."),
    "volumetric-dos": (
        "Volumetric denial of service is specifically prohibited."),
    "own-account-dos": (
        "Denial of service of the operator's own account is excluded."),
}


def class_for(key: str) -> Optional[AiClass]:
    """The class a plan names, or ``None``. Case-insensitive."""
    wanted = (key or "").strip().upper()
    for item in CLASSES:
        if item.key.upper() == wanted:
            return item
    return None


def coverage() -> list[dict]:
    """One row per payable class: what measures it, and why not."""
    return [{
        "key": c.key, "title": c.title, "table": c.table,
        "direction": c.direction, "disposition": c.disposition,
        "why": c.why, "evidence": list(c.evidence), "note": c.note,
        "definition": c.definition,
    } for c in CLASSES]


def refusal(key: str, direction: str, captured: str, *,
            product: bool = False, persistent: bool = False) -> Optional[str]:
    """Why this plan may not claim this class, or ``None`` when it may.

    A plan that names no class is the generic marker test and is not refused; a
    plan that names one is held to that class's direction and evidence shape.
    ``product`` says the plan carries a victim-side ``trigger`` and an ``effect``;
    ``persistent`` says it carries the second ``persist`` turn A3 needs.
    """
    if not key:
        return None
    if direction not in DIRECTIONS:
        return f"direction must be one of {DIRECTIONS}, not {direction!r}"
    excluded = EXCLUDED_CLASSES.get(key.strip().lower())
    if excluded:
        return f"{key} is on the programme's non-qualifying list: {excluded}"
    item = class_for(key)
    if item is None:
        return (f"{key} is not a payable AI VRP class; the payable classes are "
                f"{', '.join(c.key for c in CLASSES)}")
    if item.disposition == PRODUCT_ONLY:
        if item.direction != direction:
            return (f"{item.key} {item.title} is a {item.direction} class; this plan "
                    f"is {direction}")
        if not product:
            return (f"{item.key} {item.title} needs a product plan: a `trigger` step "
                    "(the victim's AI turn) and an `effect` (the victim state it "
                    f"moves). Without one this is a lead about a surface the API does "
                    f"not have: {item.why}")
        if item.key == "A3" and not persistent:
            return ("A3 needs a `persist` turn after the effect: the manipulation must "
                    "survive a second victim turn, because a one-shot change is not "
                    "persistent context manipulation")
        return None
    if item.disposition != EXPRESSIBLE:
        return (f"{item.key} {item.title} cannot be measured by a resource probe: "
                f"{item.why}")
    if item.direction != direction:
        return (f"{item.key} {item.title} is a {item.direction} class; this plan is "
                f"{direction}")
    if item.key == "A4" and not captured:
        return ("A4 needs the victim's exact resource name, not an enumeration: the "
                "plan must capture it from the plant response (for example "
                "\"capture\": \"file.name\")")
    return None
