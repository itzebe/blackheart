"""Google VRP program layer: map an asset to its program, and fail closed.

This module exists because "it is a Google domain" is not an authorization. The
VRP is several programs with separate scopes, exclusions and proof requirements,
and an asset that no program covers must be *refused*, not researched on a guess.

It is deliberately separate from the universal engine. Nothing in
:mod:`blackheart.ingest`, :mod:`blackheart.hunt` or the certifier knows the word
"Google": those engines take a target and a model. This layer only answers two
questions before any engine runs:

* which official program (if any) covers this asset, and
* what evidence that program's rules require.

Two rules are load-bearing:

1. **A program is a claim about a document.** A routing is ``authorized`` only
   when the caller supplies a verified policy snapshot for that program. Without
   one the answer is ``False`` with the reason -- passive analysis at most.
2. **An unknown asset is not in scope.** No fuzzy host matching, no "looks like
   Google": an asset that does not match a declared pattern is ``program=None``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

__all__ = ["VrpProgram", "Routing", "PROGRAMS", "programs", "classify", "dumps"]


@dataclass(frozen=True)
class VrpProgram:
    """One official Google program: its document, its surface, its proof bar."""

    id: str
    title: str
    policy_url: str
    #: Asset *kinds* this program covers (see :func:`_kind`).
    kinds: tuple[str, ...]
    #: Host/asset patterns (regex, matched on the host or the path prefix).
    assets: tuple[str, ...]
    #: What a report must carry to be considered at all.
    proof: tuple[str, ...]
    #: Hosts/patterns the program explicitly excludes.
    exclusions: tuple[str, ...] = ()


#: The program table. ``assets`` are data, not engine logic: adding a program is
#: a row here plus its official URL, never a change to a search engine.
PROGRAMS: tuple[VrpProgram, ...] = (
    VrpProgram(
        id="chrome-vrp",
        title="Chrome Vulnerability Reward Program",
        policy_url="https://bughunters.google.com/about/rules/chrome-friends/chrome-vulnerability-reward-program-rules",
        kinds=("browser",),
        assets=(r"^chrome$", r"^chromium$", r"chrome\.google\.com"),
        proof=("reproduce on a released Chrome build", "no non-standard flags",
               "minimal PoC", "impact across a security boundary"),
        exclusions=(r"support\.google\.com",),
    ),
    VrpProgram(
        id="chrome-extensions",
        title="Chrome Web Store / extensions",
        policy_url="https://bughunters.google.com/about/rules/chrome-friends/chrome-extensions-vulnerability-reward-program-rules",
        kinds=("extensions",),
        assets=(r"chromewebstore\.google\.com", r"chrome\.google\.com/webstore"),
        proof=("installed extension id", "manifest", "reproduce in a released Chrome"),
        exclusions=(),
    ),
    VrpProgram(
        id="android",
        title="Android and Google Devices",
        policy_url="https://bughunters.google.com/about/rules/android-friends/android-and-google-devices-security-reward-program-rules",
        kinds=("android",),
        assets=(r"^com\.google\.", r"^com\.android\.", r"play\.google\.com", r"android\.com"),
        proof=("affected build and device", "reproduce on a supported release",
               "impact from an unprivileged app or user"),
        exclusions=(r"^com\.google\.android\.apps\.",),
    ),
    VrpProgram(
        id="chromeos",
        title="ChromeOS",
        policy_url="https://bughunters.google.com/about/rules/chrome-friends/chromeos-vulnerability-reward-program-rules",
        kinds=("chromeos",),
        assets=(r"chromeos", r"chromebook"),
        proof=("ChromeOS version and channel", "reproduce on a released image"),
        exclusions=(),
    ),
    VrpProgram(
        id="google-cloud",
        title="Google Cloud VRP",
        policy_url="https://bughunters.google.com/about/rules/google-friends/cloud-vulnerability-reward-program-rules",
        kinds=("cloud",),
        assets=(r"\.googleapis\.com$", r"^cloud\.google\.com", r"\.googleusercontent\.com$"),
        proof=("own project only", "no access to other tenants' data",
               "reproduce with documented API calls"),
        exclusions=(r"status\.cloud\.google\.com",),
    ),
    VrpProgram(
        id="google-oss",
        title="Google Open Source Software VRP",
        policy_url="https://bughunters.google.com/about/rules/open-source/google-open-source-software-vulnerability-reward-program-rules",
        kinds=("oss",),
        assets=(r"^github\.com/google/", r"\.googlesource\.com$", r"^github\.com/googleapis/"),
        proof=("affected commit", "build instructions", "reproducer",
               "impact on users of the project"),
        exclusions=(),
    ),
    VrpProgram(
        id="alphabet",
        title="Google and Alphabet VRP",
        policy_url="https://bughunters.google.com/about/rules/google-friends/google-and-alphabet-vulnerability-reward-program-vrp-rules",
        kinds=("web",),
        assets=(r"\.google\.com$", r"\.withgoogle\.com$", r"\.googleblog\.com$"),
        proof=("affected host and account you own", "reproduction steps",
               "security impact on other users"),
        exclusions=(r"^support\.google\.com$", r"^blog\.google\.com$"),
    ),
    VrpProgram(
        id="mobile-vrp",
        title="Mobile VRP (first-party mobile apps)",
        policy_url="https://bughunters.google.com/about/rules/android-friends/google-mobile-vulnerability-reward-program-rules",
        kinds=("mobile",),
        assets=(r"^com\.google\.apps\.", r"^com\.google\.android\.apps\."),
        proof=("app id and version", "reproduce on a released build"),
        exclusions=(),
    ),
    VrpProgram(
        id="ai-vrp",
        title="Google AI VRP",
        policy_url="https://bughunters.google.com/about/rules/google-friends/ai-vulnerability-reward-program-rules",
        kinds=("ai",),
        # ``generativelanguage`` is the Gemini API host that serves AI Studio, which
        # the program's own tiers table names as a Standard-tier in-scope product;
        # Vertex AI and other Cloud products are excluded from this program and stay
        # on ``google-cloud`` (``*-aiplatform.googleapis.com``).
        assets=(r"^gemini", r"^bard", r"generativeai\.google\.com",
                r"aistudio\.google\.com", r"generativelanguage\.googleapis\.com"),
        proof=("model and surface", "minimal prompt or input", "harm demonstrated"),
        exclusions=(),
    ),
)

_KIND_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("extensions", (".crx", "chromewebstore", "/webstore")),
    ("android", (".apk", ".aab", "play.google.com/store/apps")),
    ("chromeos", ("chromeos", "chromebook")),
    ("mobile", ("com.google.apps.",)),
    ("oss", ("github.com/", "googlesource.com/")),
    ("browser", ("chrome", "chromium")),
    ("ai", ("gemini", "bard", "aistudio", "generativeai", "generativelanguage")),
)


def _kind(asset: str, hint: Optional[str]) -> Optional[str]:
    if hint:
        return hint.strip().lower()
    low = asset.strip().lower()
    for kind, needles in _KIND_HINTS:
        if any(n in low for n in needles):
            return kind
    host = urlsplit(low).hostname or low
    if host.endswith(".googleapis.com") or host.endswith(".googleusercontent.com"):
        return "cloud"
    if host == "cloud.google.com":
        return "cloud"
    if host.endswith(".google.com") or host.endswith(".withgoogle.com"):
        return "web"
    return None


def _matches(patterns: tuple[str, ...], text: str) -> bool:
    low = text.strip().lower()
    host = urlsplit(low).hostname or low
    return any(re.search(p, low) or re.search(p, host) for p in patterns)


@dataclass
class Routing:
    asset: str
    kind: Optional[str]
    program_id: Optional[str]
    authorized: bool
    reasons: list[str]
    evidence_required: tuple[str, ...] = ()
    exclusions_matched: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "asset": self.asset,
            "kind": self.kind,
            "program": self.program_id,
            "authorized": self.authorized,
            "reasons": list(self.reasons),
            "evidence_required": list(self.evidence_required),
            "exclusions_matched": list(self.exclusions_matched),
        }


def programs() -> tuple[VrpProgram, ...]:
    return PROGRAMS


def classify(
    asset: str,
    *,
    kind: Optional[str] = None,
    policy_verified: bool = False,
    policy_reference: str = "",
) -> Routing:
    """Route an asset to its program, or refuse.

    ``policy_verified`` may only be set by a caller that holds a verified,
    dated snapshot of that program's rules (``blackheart.program_intel`` writes
    one). Without it the routing is *research-authorised for passive analysis at
    most*, which is what ``authorized=False`` plus the reason says.
    """
    if not asset or not asset.strip():
        return Routing(asset, None, None, False, ["empty asset"], ())

    inferred = _kind(asset, kind)
    reasons: list[str] = []
    matched: list[VrpProgram] = [
        p for p in PROGRAMS
        if (inferred is None or inferred in p.kinds) and _matches(p.assets, asset)
    ]
    if inferred is not None:
        reasons.append(f"kind inferred: {inferred}")

    if not matched:
        reasons.append("no official Google program covers this asset; not in scope")
        return Routing(asset, inferred, None, False, reasons, ())

    # Prefer the program whose kind matches exactly, then the narrowest surface.
    exact = [p for p in matched if inferred in p.kinds]
    program = (exact or matched)[0]

    exclusions = tuple(p for p in program.exclusions if _matches((p,), asset))
    if exclusions:
        reasons.append(f"asset matches an exclusion of {program.id}: {', '.join(exclusions)}")
        return Routing(asset, inferred, program.id, False, reasons, program.proof, exclusions)

    authorized = bool(policy_verified and policy_reference)
    if authorized:
        reasons.append(f"official policy verified ({policy_reference})")
    else:
        reasons.append(
            f"official policy for {program.id} is not verified; passive analysis only "
            "(pass policy_verified with a dated snapshot reference to authorise active work)"
        )
    return Routing(asset, inferred, program.id, authorized, reasons, program.proof, ())


def dumps(routing: Routing) -> str:
    import json

    return json.dumps(routing.to_dict(), indent=2, sort_keys=True)
