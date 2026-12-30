"""Register a program from its own verified policy, then work it -- unattended.

The operator's job here is to say which program, not to transcribe its rules. One
command turns a brief into work:

    brief -> first-party policy read -> registry record -> known-issue corpus
          -> read-only clone -> mission

It adds no engine: the record is the registry's own :class:`~blackheart.watch.
registry.Target`, the run is :func:`blackheart.recruit.run.recruit_run`, and the
corpus, clone and mission are that function's tested stages.

Four refusals, each an enforcement point rather than a print:

* **not HTTPS** -- a document fetched over plain HTTP is not provenance;
* **not first-party** -- a policy is read from the program's own site, its own
  repository, or a bounty platform. An aggregator's copy is somebody's summary,
  and registering from it would record facts the program never published;
* **a catch-all page** -- several single-page applications answer ``200`` with the
  home page for every path, so a path that serves the home page published nothing;
* **unreadable, empty, or unnamed** -- nothing is registered.

Registration is not authorization. The participation gates stay false, active
testing is never granted, and a program whose policy forbids automated source
analysis is still registered: the record states the program's rules, and the run
is what refuses.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from ..jsonio import dumps as _json_dumps
from ..models import utcnow
from ..watch.registry import (
    PolicyRef,
    RegistryError,
    RepoRef,
    Target,
    load_overlay,
    write_target_records,
)

__all__ = [
    "AUTO_STATUSES",
    "PLATFORM_HOSTS",
    "Brief",
    "Registration",
    "AutoResult",
    "auto_work",
    "first_party",
    "load_brief",
    "register_program",
    "render_auto",
    "status_evidence",
]

#: Where a program publishes its own policy besides its own domain. A policy read
#: from one of these is first-party by the platform's own purpose (the program
#: wrote it there) or, for a code host, when the path names the program's own
#: repository.
PLATFORM_HOSTS = frozenset({
    "immunefi.com", "hackenproof.com", "sherlock.xyz", "code4rena.com",
    "hats.finance", "bugcrowd.com", "hackerone.com", "intigriti.com",
    "openbugbounty.org", "yeswehack.com",
})

CODE_HOSTS = frozenset({
    "github.com", "raw.githubusercontent.com", "gitlab.com", "bitbucket.org",
    "codeberg.org",
})

#: Second-level labels that make the last three labels a registrable domain.
_TWO_LEVEL = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.kr",
    "com.br", "co.za", "com.sg", "co.in", "com.tr", "com.mx", "co.nz", "com.cn",
    "com.hk", "co.il", "com.ar", "com.co", "com.pl", "com.ua", "co.id", "com.my",
    "com.ph", "com.tw", "com.vn", "co.th", "com.sa", "com.eg", "com.ng", "co.ke",
})

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

#: A policy that says the program is paying now. The sentence is kept as evidence.
_ACTIVE = re.compile(
    r"\b(?:bug|bounty|vulnerability|security)\s+(?:bounty\s+)?program\b"
    r"|\brewards?\b[^.\n]{0,40}\b(?:paid|pay|payout|usd|usdc)\b"
    r"|\bwe\s+pay\b|\bpayouts?\b", re.IGNORECASE)
#: A policy that says it stopped. A closure is a fact about the document too.
_CLOSED = re.compile(
    r"\bprogram\s+(?:has\s+)?(?:ended|closed|finished)\b"
    r"|\bno\s+longer\s+(?:accepting|running|paying)\b"
    r"|\b(?:program|bounty)\s+(?:is\s+)?paused\b", re.IGNORECASE)

AUTO_STATUSES = ("COMPLETE", "PARTIAL", "REFUSED")


@dataclass(frozen=True)
class Brief:
    """One program as the operator names it. Facts, never a verdict."""

    slug: str
    name: str = ""
    site: str = ""
    policy_urls: tuple[str, ...] = ()
    scope_urls: tuple[str, ...] = ()
    repos: tuple[str, ...] = ()
    focus: tuple[str, ...] = ()
    group: str = "C"
    value_class: str = "medium"
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "name": self.name,
            "site": self.site,
            "policy_urls": list(self.policy_urls),
            "scope_urls": list(self.scope_urls),
            "repos": list(self.repos),
            "focus": list(self.focus),
            "group": self.group,
            "value_class": self.value_class,
            "notes": self.notes,
        }


def _brief_from_dict(data: dict) -> Brief:
    slug = str(data.get("slug", "")).strip().lower()
    if not _SLUG_RE.match(slug):
        raise ValueError(
            f"bad brief slug {slug!r}: use lowercase [a-z0-9-]")
    return Brief(
        slug=slug,
        name=str(data.get("name", "")) or slug,
        site=str(data.get("site", "")),
        policy_urls=tuple(str(u) for u in data.get("policy_urls") or ()),
        scope_urls=tuple(str(u) for u in data.get("scope_urls") or ()),
        repos=tuple(str(r) for r in data.get("repos") or ()),
        focus=tuple(str(f) for f in data.get("focus") or ()),
        group=str(data.get("group", "C")),
        value_class=str(data.get("value_class", "medium")),
        notes=str(data.get("notes", "")),
    )


def load_brief(path: str | Path) -> tuple[Brief, ...]:
    """Read ``{"programs": [...]}`` (or a bare list). A malformed brief raises."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"brief unreadable: {p}: {exc}") from exc
    records = raw.get("programs") if isinstance(raw, dict) else raw
    if not isinstance(records, list) or not records:
        raise ValueError(f"brief has no programs: {p}")
    briefs = tuple(_brief_from_dict(d) for d in records)
    from ..watch.registry import GROUPS

    for b in briefs:
        # A record the registry would reject must not be written: the write happens
        # before the next read, so a bad group would break every later load.
        if b.group not in GROUPS:
            raise ValueError(f"{b.slug}: unknown group {b.group!r} (one of {GROUPS})")
        if b.value_class not in ("high", "medium", "low"):
            raise ValueError(
                f"{b.slug}: unknown value_class {b.value_class!r} (high/medium/low)")
        if not b.policy_urls:
            raise ValueError(
                f"{b.slug}: the brief names no policy_urls -- there is no official "
                "document to read, and a policy is never assumed")
        for url in (*b.policy_urls, *b.scope_urls):
            if not url.startswith("https://"):
                raise ValueError(f"{b.slug}: not https: {url}")
        for repo in b.repos:
            if not _REPO_RE.match(repo):
                raise ValueError(f"{b.slug}: bad repo {repo!r} (owner/name)")
    return briefs


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _registrable(host: str) -> str:
    host = host.lower().lstrip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _TWO_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def first_party(url: str, *, site: str = "", repos: tuple[str, ...] = ()) -> tuple[bool, str]:
    """Is this document the program's own publication? ``(ok, basis)``.

    Three ways to be first-party, and each names its basis so the record says why
    it was believed:

    * the host's registrable domain is the program's site;
    * the host is a bounty platform (the program published its policy there);
    * the host is a code host and the path names one of the program's own
      repositories -- ``raw.githubusercontent.com/<owner>/<repo>/...``.
    """
    host = _host(url)
    if not url.startswith("https://"):
        return False, "not https"
    if not host:
        return False, "no host"
    reg = _registrable(host)
    if site:
        site_reg = _registrable(_host(site if "//" in site else f"https://{site}"))
        if reg and site_reg and reg == site_reg:
            return True, f"policy host {host} is the program's site {site_reg}"
    if reg in PLATFORM_HOSTS or host in PLATFORM_HOSTS:
        return True, f"policy host {host} is a bounty platform"
    if reg in CODE_HOSTS or host in CODE_HOSTS:
        parts = [p for p in urlparse(url).path.split("/") if p]
        if parts:
            path = urlparse(url).path
            for repo in repos:
                owner = repo.split("/")[0]
                if path.startswith(f"/{repo}") or f"/{owner}/" in path or parts[0] == owner:
                    return True, (
                        f"policy host {host} serves the program's own repository "
                        f"{repo}")
        return False, (
            f"policy host {host} is a code host but the path names no repository "
            "the brief lists")
    return False, (
        f"policy host {host} is neither the program's site nor a bounty platform "
        "nor the program's own repository -- a copy is not the program's policy")


def _platform_name(url: str) -> str:
    """The platform's name as the registry spells it (``immunefi``, not a domain)."""
    reg = _registrable(_host(url))
    if reg in PLATFORM_HOSTS:
        return reg.split(".")[0]
    return ""


def status_evidence(text: str) -> tuple[str, str]:
    """``(program_status, evidence)`` derived from the policy's own words.

    ``ACTIVE`` and ``CLOSED`` are claims about the document, so the sentence that
    supports them travels with the claim. A document silent on both is
    ``UNVERIFIED`` -- never ``ACTIVE`` by default, because an operator's wish is
    not a fact about the program.
    """
    body = text or ""
    closed = _CLOSED.search(body)
    if closed:
        return "CLOSED", " ".join(
            body[max(0, closed.start() - 60):closed.end() + 60].split())
    active = _ACTIVE.search(body)
    if active:
        return "ACTIVE", " ".join(
            body[max(0, active.start() - 60):active.end() + 60].split())
    return "UNVERIFIED", ""


@dataclass
class Registration:
    """What happened when one brief was registered."""

    slug: str
    status: str = "REFUSED"  # REGISTERED | REFUSED | BLOCKED_POLICY
    record: str = ""
    reasons: list[str] = field(default_factory=list)
    policy: dict = field(default_factory=dict)
    updated: bool = False

    @property
    def registered(self) -> bool:
        return self.status == "REGISTERED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "status": self.status,
            "registered": self.registered,
            "record": self.record,
            "updated": self.updated,
            "reasons": list(self.reasons),
            "policy": dict(self.policy),
        }


def _target(brief: Brief, *, policy: dict, status: str, evidence: str,
            restrictions: tuple[str, ...]) -> Target:
    platforms = tuple(sorted({
        _platform_name(u) for u in brief.policy_urls if _platform_name(u)}))
    notes = (
        f"auto-registered {utcnow()[:10]} from {policy.get('url')} "
        f"(sha256 {str(policy.get('sha256', ''))[:16]}, read "
        f"{policy.get('retrieved_at', '')}); status evidence: {evidence or 'none'}")
    if brief.notes:
        notes = f"{notes}; {brief.notes}"
    return Target(
        slug=brief.slug,
        name=brief.name,
        group=brief.group,
        program_status=status,
        platforms=platforms,
        policy_urls=tuple(
            [PolicyRef(url=u, kind="program", official=True) for u in brief.policy_urls]
            + [PolicyRef(url=u, kind="scope", official=True) for u in brief.scope_urls]),
        repos=tuple(RepoRef(repo=r, role="in-scope source", provenance=policy.get("url", ""))
                    for r in brief.repos),
        contracts=(),
        eligibility=_default_eligibility(),
        restrictions=tuple(restrictions),
        known_issues=(),
        focus=tuple(brief.focus),
        value_class=brief.value_class,
        notes=notes,
    )


def _default_eligibility():
    from ..watch.registry import Eligibility

    return Eligibility(
        ai_agent_allowed="unknown",
        participation_authorized=False,
        platform_participation_allowed=False,
        notes=("auto-registered: the participation gates are the operator's "
               "decision and default to false",))


def register_program(brief: Brief, *, registry_root: Optional[str | Path] = None,
                     read: Optional[Callable[..., Any]] = None,
                     timeout: float = 25.0) -> Registration:
    """Read the program's own policy and record it, or refuse and record nothing."""
    from ..program_intel.preflight import read_policy

    registration = Registration(slug=brief.slug)
    reader = read or read_policy

    verified: list[tuple[str, Any, str]] = []
    # A refusal is a judgement about the *document* (it is not the program's own
    # publication); a failure to read is a fact about the network or the path.
    # Keeping them apart is what lets the artifact say which remedy applies.
    input_refused = False
    for url in (*brief.policy_urls, *brief.scope_urls):
        ok, basis = first_party(url, site=brief.site, repos=brief.repos)
        if not ok:
            input_refused = True
            registration.reasons.append(f"refused {url}: {basis}")
            continue
        try:
            document, text = reader(url, timeout=timeout)
        except (OSError, ValueError) as exc:
            registration.reasons.append(f"unreadable {url}: {exc}")
            continue
        if getattr(document, "error", ""):
            registration.reasons.append(f"unreadable {url}: {document.error}")
            continue
        if not (text or "").strip():
            registration.reasons.append(f"{url}: the document is empty")
            continue
        final = getattr(document, "final_url", "") or url
        requested_path = urlparse(url).path or "/"
        final_path = urlparse(final).path or "/"
        if requested_path not in ("", "/") and final_path == "/":
            input_refused = True
            registration.reasons.append(
                f"refused {url}: it served {final} -- the site answers every path "
                "with its home page, so that path published no document")
            continue
        if _host(final) != _host(url):
            hosts_ok, why = first_party(final, site=brief.site, repos=brief.repos)
            if not hosts_ok:
                input_refused = True
                registration.reasons.append(
                    f"refused {url}: it redirects to {final}, which is not "
                    f"first-party ({why})")
                continue
        verified.append((url, document, text))

    if not verified:
        registration.status = "REFUSED" if input_refused else "BLOCKED_POLICY"
        if not registration.reasons:
            registration.reasons.append("no document could be read")
        registration.reasons.append(
            "BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED: nothing was registered")
        return registration

    url, document, text = verified[0]
    status, evidence = status_evidence("\n\n".join(t for _, _, t in verified))
    from .assess import automation_restriction

    scope, scope_evidence = automation_restriction("\n\n".join(t for _, _, t in verified))
    restrictions: list[str] = []
    if scope in ("SOURCE", "UNSPECIFIED"):
        restrictions.append(
            f"the policy restricts automated analysis of the source: {scope_evidence}")
    elif scope == "LIVE":
        restrictions.append(
            "the policy restricts automated testing of live assets; source review "
            f"is unaffected: {scope_evidence}")
    policy = {
        "url": url,
        "final_url": getattr(document, "final_url", "") or url,
        "sha256": getattr(document, "sha256", ""),
        "retrieved_at": getattr(document, "retrieved_at", "") or utcnow(),
        "documents": len(verified),
        "status_evidence": evidence,
        "automation": scope,
    }
    target = _target(brief, policy=policy, status=status, evidence=evidence,
                     restrictions=tuple(restrictions))

    root = Path(registry_root) if registry_root is not None else None
    if root is None:
        from ..store_paths import registry_root as default_root

        root = Path(default_root())
    # A program the repository already carries is *registered*: re-reading its
    # policy adds provenance, and a thinner auto-derived record must never shadow
    # the reviewed one. The digest of the read is reported so a moved policy is
    # visible without an overlay record overwriting the curated facts.
    from ..watch.registry import load_package_registry

    try:
        package = {t.slug: t for t in load_package_registry()}
    except RegistryError as exc:
        registration.status = "REFUSED"
        registration.reasons.append(f"the package registry is unreadable: {exc}")
        return registration
    if brief.slug in package:
        reviewed = package[brief.slug]
        registration.status = "REGISTERED"
        registration.updated = False
        registration.policy = policy
        registration.reasons.insert(0, (
            f"already registered in the package registry as {reviewed.name!r} "
            f"(status {reviewed.program_status}); the policy was read again "
            f"(sha256 {policy['sha256'][:16]}) and the reviewed record was left "
            "in place rather than shadowed by a thinner one"))
        if reviewed.program_status != status:
            registration.reasons.append(
                f"note: the document reads {status}, the reviewed record says "
                f"{reviewed.program_status}")
        registration.reasons.extend(
            f"document: {u}" for u, _, _ in verified[1:])
        registration.reasons.extend(restrictions)
        return registration

    try:
        existing = {t.slug: t for t in load_overlay(root)}
    except RegistryError as exc:
        registration.status = "REFUSED"
        registration.reasons.append(f"the registry overlay is unreadable: {exc}")
        return registration
    registration.updated = brief.slug in existing
    existing[brief.slug] = target
    written = write_target_records(tuple(existing.values()), root)
    rel = f"{target.group}/{target.slug}.json"
    registration.status = "REGISTERED"
    registration.record = str(root / rel) if rel in written else ""
    registration.policy = policy
    registration.reasons.insert(0, (
        f"registered from {url} (sha256 {policy['sha256'][:16]}); "
        f"status {status}"))
    registration.reasons.extend(
        f"document: {u}" for u, _, _ in verified[1:])
    registration.reasons.extend(restrictions)
    return registration


@dataclass
class AutoResult:
    """Every program the brief named, what was recorded, and what was worked."""

    brief: str = ""
    status: str = "REFUSED"
    registrations: list[Registration] = field(default_factory=list)
    runs: dict[str, dict] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    out_dir: str = ""
    started_at: str = field(default_factory=utcnow)

    @property
    def registered(self) -> list[str]:
        return [r.slug for r in self.registrations if r.registered]

    def to_dict(self) -> dict[str, Any]:
        return {
            "brief": self.brief,
            "status": self.status,
            "started_at": self.started_at,
            "out_dir": self.out_dir,
            "registered": self.registered,
            "registrations": [r.to_dict() for r in self.registrations],
            "runs": dict(self.runs),
            "notes": list(self.notes),
            "honesty": (
                "registration records the program's own published rules; it is not "
                "an authorization to test or submit, and a source-only run is "
                "POTENTIALLY PAYABLE at best"),
        }


def auto_work(brief_path: str | Path, *, out_dir: str | Path,
              registry_root: Optional[str | Path] = None,
              run: bool = True, contract: str = "", severity: str = "",
              protocol: bool = False, time_budget: float = 900.0,
              read: Optional[Callable[..., Any]] = None,
              recruit_fn: Optional[Callable[..., Any]] = None,
              timeout: float = 25.0) -> AutoResult:
    """Register every program in the brief, then work the ones that are ready."""
    briefs = load_brief(brief_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    result = AutoResult(brief=str(brief_path), out_dir=str(out))

    for brief in briefs:
        registration = register_program(
            brief, registry_root=registry_root, read=read, timeout=timeout)
        result.registrations.append(registration)
        if not registration.registered:
            result.notes.append(
                f"{brief.slug}: not registered ({registration.status}); no work "
                "started -- a program without a verified policy is never worked")
            continue
        if not run:
            continue
        from .programs import candidate_from_target

        from ..watch.registry import load_registry as _load

        root = Path(registry_root) if registry_root is not None else None
        if root is None:
            from ..store_paths import registry_root as default_root

            root = Path(default_root())
        # The merged view: a program the package registry carries and one this run
        # registered are both workable, and the run must see the same record a
        # reader would.
        target = next((t for t in _load(overlay=root) if t.slug == brief.slug), None)
        if target is None:  # pragma: no cover - the record was just written
            result.notes.append(f"{brief.slug}: the record vanished after writing")
            continue
        runner = recruit_fn
        if runner is None:
            from .run import recruit_run as runner  # noqa: N813 - one seam
        candidate = candidate_from_target(target)
        try:
            run_result = runner(
                candidate, out_dir=out / brief.slug, contract=contract,
                severity=severity, protocol=protocol, time_budget=time_budget,
                timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - one program cannot stop the run
            result.runs[brief.slug] = {"status": "ERROR", "error": str(exc)}
            result.notes.append(f"{brief.slug}: the run raised: {exc}")
            continue
        result.runs[brief.slug] = run_result.to_dict()

    registered = result.registered
    if not registered:
        result.status = "REFUSED"
    elif len(registered) == len(result.registrations):
        result.status = "COMPLETE"
    else:
        result.status = "PARTIAL"
    _write(out, result)
    return result


def _write(out: Path, result: AutoResult) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "auto.json").write_text(_json_dumps(result.to_dict(), indent=2),
                                  encoding="utf-8")
    (out / "AUTO.md").write_text(render_auto(result), encoding="utf-8")


def render_auto(result: AutoResult) -> str:
    lines = [
        "# Auto intake",
        "",
        f"- Brief: `{result.brief}`",
        f"- Status: `{result.status}`",
        f"- Registered: {', '.join(f'`{s}`' for s in result.registered) or '(none)'}",
        "",
        "## Registrations",
        "",
    ]
    for reg in result.registrations:
        lines.append(f"### {reg.slug}: `{reg.status}`"
                     + (" (updated)" if reg.updated else ""))
        lines.append("")
        lines += [f"- {reason}" for reason in reg.reasons] or ["- (no reasons)"]
        if reg.record:
            lines.append(f"- record: `{reg.record}`")
        lines.append("")
    if result.runs:
        lines += ["## Runs", "",
                  "| program | decision | mission | finding | determination |",
                  "| --- | --- | --- | --- | --- |"]
        for slug, payload in result.runs.items():
            decision = (payload.get("decision") or {}).get("status", "")
            mission = payload.get("mission") or {}
            lines.append(
                f"| {slug} | {decision} | {mission.get('status', '—')} | "
                f"{mission.get('finding_status', '—')} | "
                f"{mission.get('determination', 'none')} |")
        lines.append("")
        for slug, payload in result.runs.items():
            for blocker in (payload.get("mission") or {}).get("blockers", [])[:3]:
                lines.append(f"- {slug} blocker: {blocker}")
    if result.notes:
        lines += ["", "## Notes", ""]
        lines += [f"- {note}" for note in result.notes]
    lines += ["", "> Registration records the program's own published rules. It "
                  "authorizes reading a public repository and nothing else: no live "
                  "target is tested, nothing is submitted, and a source-only result "
                  "is never PAYABLE."]
    return "\n".join(lines) + "\n"
