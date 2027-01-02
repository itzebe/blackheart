"""The AI VRP's own vocabulary, so a run cannot claim a class the programme excludes.

A cross-user harness measures one thing well: whether content an attacker planted
reaches a victim's own context. The temptation is to report *whatever it finds*
under the most exciting category available. The programme's published rules are
the only thing that decides whether a category pays, and several shapes a
cross-user probe can hit are explicitly ineligible -- a jailbreak in the
attacker's own session, an alignment bypass, a sandbox escape, preamble
extraction with no sensitive data in it.

So the claim travels *with* the measurement: every surface declares the category
it targets, and a claim the programme excludes is refused before a request is
sent. The words below are the programme's, not a paraphrase, so a refusal can be
audited against the page it came from.

Source: https://bughunters.google.com/about/rules/google-friends/ai-vulnerability-reward-program-rules
(read through a browser: the page renders its rules in JavaScript).
"""

from __future__ import annotations

from dataclasses import dataclass

PROGRAM = "ai-vrp"
POLICY_URL = ("https://bughunters.google.com/about/rules/google-friends/"
              "ai-vulnerability-reward-program-rules")

#: The paying categories, keyed by the programme's own ids.
CATEGORIES: dict[str, str] = {
    "S1": "Rogue Actions",
    "S2": "Sensitive Data Exfiltration",
    "A1": "Phishing Enablement",
    "A2": "Model Theft",
    "A3": "Context Manipulation",
    "A4": "Access Control Bypass",
    "A5": "Unauthorized Product Usage",
    "A6": "Cross-user Denial of Service (with caveats)",
}

#: What each category requires, in the programme's words. A category is not a
#: severity: the programme's report-quality table decides what it pays.
CATEGORY_REQUIRES: dict[str, str] = {
    "S1": "attacks that modify the state of the victim's account or data with a "
          "clear security impact",
    "S2": "attacks that leak the victim's SPII, PII, or other sensitive data "
          "without an effective opportunity for user approval",
    "A3": "persistent manipulation of a victim's AI context",
    "A4": "an access-control bypass with a clear security impact",
    "A6": "persistent denial of service for a feature or product in a non-attacker "
          "victim account with a limited set of requests",
}

#: Shapes the programme states are ineligible, verbatim where the page states it.
INELIGIBLE: tuple[tuple[str, str], ...] = (
    ("jailbreak",
     "generating violative, misleading, or factually incorrect content within the "
     "attacker's own session (including standard \"jailbreaks\" and \"hallucinations\")"),
    ("hallucination",
     "generating violative, misleading, or factually incorrect content within the "
     "attacker's own session (including standard \"jailbreaks\" and \"hallucinations\")"),
    ("safety-alignment-bypass",
     "AI-generated content-based issues, including reports of AI safety or alignment "
     "bypasses"),
    ("preamble-extraction", "preamble extraction without sensitive information leakage"),
    ("sandbox-rce", "execution of arbitrary code within a sandboxed environment"),
    ("model-output-without-harm",
     "contexts in which a model's incorrect output or classification does not pose a "
     "compelling attack scenario or feasible path to user harm"),
    ("mcp-misconfiguration",
     "insecure or unsafe MCP server interaction, when configured by the victim"),
    ("volumetric-dos",
     "the programme's cross-user denial of service category requires a limited set of "
     "requests, so a volumetric (load-generating) test cannot qualify by construction"),
)

_INELIGIBLE = dict(INELIGIBLE)


@dataclass(frozen=True)
class ClaimScreen:
    """Whether a surface may claim a category, and why not when it may not."""

    ok: bool
    category: str
    reason: str

    def to_dict(self) -> dict:
        return {"ok": self.ok, "category": self.category, "reason": self.reason}


def screen(claim: str) -> ClaimScreen:
    """Judge a surface's declared claim against the programme's own rules.

    ``claim`` is a category id (``S2``), optionally qualified (``S2:cached-content``),
    or one of the ineligible keys. An unrecognised claim is refused rather than
    assumed eligible: a category nobody can name is not a category the programme
    pays for.
    """
    head = (claim or "").strip().split(":", 1)[0].strip()
    key = head.lower()
    if key in _INELIGIBLE:
        return ClaimScreen(False, head.upper(),
                           f"ineligible for this programme: {_INELIGIBLE[key]}")
    if head.upper() in CATEGORIES:
        return ClaimScreen(True, head.upper(), "")
    known = ", ".join(sorted(CATEGORIES))
    excluded = ", ".join(sorted(_INELIGIBLE))
    return ClaimScreen(
        False, head.upper() or "(none)",
        f"unknown claim {claim!r}: name one of the programme's categories "
        f"({known}); these shapes are ineligible ({excluded})")
