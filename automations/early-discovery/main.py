#!/usr/bin/env python3
"""Hourly early-discovery automation (OpenHands scheduled execution).

It runs the real engine. There is no second implementation here:

1. ``blackheart.watch.discover.run_discovery`` reads the public signals that
   exist *before* a target is popular (DeFiLlama's first listing, new GitHub
   repositories, operator-supplied contest feeds) and ranks the genuinely new
   ones.
2. A candidate is only handed to an engine when the operator has already put its
   repository or address in ``authorized.json``. Everything else is notify-only.
   Discovery never authorizes anything.
3. For an authorized repository it runs ``blackheart engage run`` (read-only
   clone, ``scan`` and ``ingest``) and records the engine's own verdict.
4. It writes ``NEW-CANDIDATES.md`` and ``LEADS.md`` and fires the completion
   callback. It never submits, never contacts a program and never sends a
   transaction.

A plugin-spec run fetches only this directory, so the engine is bootstrapped
from ``BLACKHEART_ROOT``, a local checkout, or a shallow clone of the public
repository. The ledger is kept in the automation KV store so a fresh sandbox
does not report the same candidate as new on every run.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
DEFAULT_REPO = "https://github.com/itzebe/blackheart.git"
LOCAL_STATE = HERE / "state"
LEDGER_KEY = "early-discovery-ledger"
REPORT_KEY = "early-discovery-latest-report"


# --------------------------------------------------------------------------- #
# Engine bootstrap
# --------------------------------------------------------------------------- #

def configured_ref() -> str:
    """The BLACKHEART ref the engine is bootstrapped from.

    It must match the plugin ref, or the automation would run the plugin against
    a different revision of the engine. The service writes the validated config
    to ``AUTOMATION_CONFIG_PATH``.
    """
    path = os.environ.get("AUTOMATION_CONFIG_PATH", "")
    if path and Path(path).is_file():
        try:
            config = json.loads(Path(path).read_text(encoding="utf-8"))
            ref = str(config.get("ref", "")).strip()
            if ref:
                return ref
        except (OSError, ValueError):
            pass
    return os.environ.get("BLACKHEART_REF", "main")


def bootstrap_engine() -> Path:
    """Return a directory that contains the ``blackheart`` package.

    The plugin runner fetches only the plugin directory, so the engine has to
    come from somewhere: an explicit checkout, a cache beside the plugin, or a
    shallow clone of the public repository at the configured ref.
    """
    candidates = []
    if os.environ.get("BLACKHEART_ROOT"):
        candidates.append(Path(os.environ["BLACKHEART_ROOT"]))
    candidates += [HERE / ".blackheart-src", HERE.parents[1]]
    for root in candidates:
        if (root / "blackheart" / "__init__.py").is_file():
            return root.resolve()
    dest = HERE / ".blackheart-src"
    repo = os.environ.get("BLACKHEART_REPO", DEFAULT_REPO)
    ref = configured_ref()
    attempt = subprocess.run(
        ["git", "clone", "--depth", "1", "--quiet", "--branch", ref, repo, str(dest)],
        capture_output=True, text=True,
    )
    if attempt.returncode != 0:
        subprocess.run(["git", "clone", "--depth", "1", "--quiet", repo, str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "1", "--quiet",
                        "origin", ref], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", "FETCH_HEAD"], check=True)
    return dest.resolve()


def get_secret(name: str) -> str:
    """Read a secret from the agent server, or return "" when unavailable."""
    key = os.environ.get("SESSION_API_KEY") or os.environ.get("OH_SESSION_API_KEYS_0", "")
    server = os.environ.get("AGENT_SERVER_URL", "").rstrip("/")
    if server:
        url = f"{server}/api/settings/secrets/{name}"
    else:
        api = os.environ.get("OPENHANDS_CLOUD_API_URL", "").rstrip("/")
        sandbox = os.environ.get("SANDBOX_ID", "")
        if not api or not sandbox:
            return ""
        url = f"{api}/api/v1/sandboxes/{sandbox}/settings/secrets/{name}"
    try:
        request = urllib.request.Request(url, headers={"X-Session-API-Key": key})
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.read().decode().strip()
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
# Automation KV store
# --------------------------------------------------------------------------- #

def kv_available() -> bool:
    return bool(os.environ.get("AUTOMATION_KV_TOKEN") and os.environ.get("AUTOMATION_API_URL"))


def kv_get(key: str):
    base = os.environ["AUTOMATION_API_URL"].rstrip("/")
    req = urllib.request.Request(
        f"{base}/v1/kv/{key}",
        headers={"Authorization": f"Bearer {os.environ['AUTOMATION_KV_TOKEN']}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.loads(response.read())["value"]
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def kv_set(key: str, value) -> None:
    base = os.environ["AUTOMATION_API_URL"].rstrip("/")
    req = urllib.request.Request(
        f"{base}/v1/kv/{key}",
        data=json.dumps(value).encode(),
        headers={
            "Authorization": f"Bearer {os.environ['AUTOMATION_KV_TOKEN']}",
            "Content-Type": "application/json",
        },
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=30) as response:
        response.read()


#: A single KV value has a server-side size limit (a full ledger exceeded it
#: with HTTP 413), so a blob is stored in small chunks.
KV_CHUNK = 4000


def kv_set_blob(key: str, text: str) -> None:
    chunks = [text[i:i + KV_CHUNK] for i in range(0, len(text), KV_CHUNK)] or [""]
    kv_set(f"{key}:meta", {"chunks": len(chunks)})
    for index, chunk in enumerate(chunks):
        kv_set(f"{key}:{index}", {"text": chunk})


def kv_get_blob(key: str) -> str | None:
    meta = kv_get(f"{key}:meta")
    if not isinstance(meta, dict):
        return None
    parts = []
    for index in range(int(meta.get("chunks", 0))):
        part = kv_get(f"{key}:{index}")
        if not isinstance(part, dict):
            return None
        parts.append(str(part.get("text", "")))
    return "".join(parts)


def fire_callback(status: str = "COMPLETED", error: str | None = None) -> None:
    url = os.environ.get("AUTOMATION_CALLBACK_URL", "")
    if not url:
        return
    body = {"status": status, "run_id": os.environ.get("AUTOMATION_RUN_ID", "")}
    if error:
        body["error"] = error
    try:
        urllib.request.urlopen(
            urllib.request.Request(
                url,
                data=json.dumps(body).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {os.environ.get('AUTOMATION_CALLBACK_API_KEY', '')}",
                },
            ),
            timeout=30,
        )
    except Exception as exc:  # a callback failure must not hide the result
        print(f"callback error: {exc}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# The visible digest: one rolling GitHub issue
# --------------------------------------------------------------------------- #

ISSUE_LABEL = "early-discovery"
ISSUE_TITLE = "Early discovery — latest"


def _github_request(method: str, url: str, token: str, payload=None, timeout: int = 30):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "blackheart-early-discovery",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode() or "null")


def publish_issue(digest: str, *, token: str, repo: str, request=None) -> str:
    """Create or update one rolling issue and return its URL.

    One issue, updated in place, is the durable surface the operator reads. A
    new issue every hour would bury the list in notifications.
    """
    call = request or _github_request
    api = f"https://api.github.com/repos/{repo}"
    base = f"{api}/issues"
    body = digest[:60000]
    try:
        call("GET", f"{api}/labels/{ISSUE_LABEL}", token)
    except Exception:  # noqa: BLE001 -- the label is created on first use
        call("POST", f"{api}/labels", token, {"name": ISSUE_LABEL, "color": "0e8a16"})
    existing = call("GET", f"{base}?state=open&labels={ISSUE_LABEL}&per_page=5", token)
    if isinstance(existing, list) and existing:
        issue = call("PATCH", f"{base}/{existing[0]['number']}", token, {"body": body})
    else:
        issue = call("POST", base, token, {
            "title": ISSUE_TITLE,
            "body": body,
            "labels": [ISSUE_LABEL],
        })
    return str(issue.get("html_url", ""))


# --------------------------------------------------------------------------- #
# Authorization and engine hand-off
# --------------------------------------------------------------------------- #

def load_authorized(path: str | Path) -> list[dict]:
    """Programs the operator has already authorized, from ``authorized.json``."""
    p = Path(path)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    programs = data.get("programs") if isinstance(data, dict) else data
    return [p for p in programs if isinstance(p, dict)] if isinstance(programs, list) else []


def load_auto_authorize(path: str | Path) -> dict:
    """The operator's standing scope for new candidates, if declared."""
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    auto = data.get("auto_authorize") if isinstance(data, dict) else None
    return auto if isinstance(auto, dict) else {}


def match_program(candidate, programs: list[dict], auto: dict | None = None) -> dict | None:
    """The authorized program a candidate belongs to, if any.

    An explicit program is an exact repository or address. An ``auto_authorize``
    scope is the operator's standing authorization for a class of candidates
    (venue, kind, TVL floor), and it still requires a repository or address
    before anything is opened. A name similarity is never a match.
    """
    from blackheart.watch.discover import canonical_repo

    candidate_repo = canonical_repo(candidate.repo_url) if candidate.repo_url else ""
    for program in programs:
        repo = canonical_repo(program.get("repo", "")) if program.get("repo") else ""
        if repo and candidate_repo and repo == candidate_repo:
            return program
        address = str(program.get("address", "")).lower()
        if address and candidate.address and address == candidate.address.lower():
            return program
    if not auto:
        return None
    venues = auto.get("venues") or []
    kinds = auto.get("kinds") or []
    if venues and candidate.venue not in venues:
        return None
    if kinds and candidate.kind not in kinds:
        return None
    try:
        floor = float(auto.get("min_tvl_usd") or 0.0)
    except (TypeError, ValueError):
        floor = 0.0
    if candidate.tvl_usd < floor:
        return None
    if auto.get("require_repo", True) and not (candidate.repo_url or candidate.address):
        return None
    return {
        "name": candidate.name,
        "repo": candidate.repo_url,
        "address": candidate.address,
        "policy_url": candidate.policy_url,
        "severity_floor": auto.get("severity_floor", "low"),
        "authorization": f"auto:{candidate.venue or candidate.source}",
        "auto": True,
    }


def run_engage(program: dict, candidate, *, repo_root: Path, workdir: Path, timeout: int) -> dict:
    """Run ``engage run`` (read-only clone + scan + ingest) for one program."""
    repo = candidate.repo_url or program.get("repo", "")
    if not repo:
        return {"ok": False, "skipped": "no repository", "program": program.get("name", "")}
    cmd = shlex.split(os.environ.get("BLACKHEART_CMD", f"{sys.executable} -m blackheart"))
    cmd += [
        "engage", "run",
        "--program", str(program.get("name", candidate.name)),
        "--repo", repo,
        "--workdir", str(workdir),
        "--json",
    ]
    env = dict(os.environ, PYTHONPATH=str(repo_root))
    try:
        proc = subprocess.run(
            cmd, cwd=repo_root, capture_output=True, text=True, timeout=timeout, env=env
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "program": program.get("name", ""), "error": str(exc)}
    return {
        "ok": proc.returncode == 0,
        "program": program.get("name", ""),
        "returncode": proc.returncode,
        "stdout": proc.stdout[-6000:],
        "stderr": proc.stderr[-2000:],
    }


# --------------------------------------------------------------------------- #
# Queue
# --------------------------------------------------------------------------- #

QUEUE_VERSION = 1


def load_queue(path: Path) -> dict:
    if not path.is_file():
        return {"version": QUEUE_VERSION, "items": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": QUEUE_VERSION, "items": []}
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return {"version": QUEUE_VERSION, "items": []}
    return data


def save_queue(path: Path, queue: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(queue, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def merge_queue(queue: dict, records) -> None:
    """Append new candidates once; a seen candidate keeps its status."""
    items = queue.setdefault("items", [])
    known = {str(item.get("key")) for item in items}
    for record in records:
        candidate = record.candidate
        key = candidate.dedupe_key
        if key in known:
            continue
        items.append({
            "key": key,
            "name": candidate.name,
            "url": candidate.url,
            "repo_url": candidate.repo_url,
            "address": candidate.address,
            "kind": candidate.kind,
            "venue": candidate.venue,
            "tvl_usd": candidate.tvl_usd,
            "policy_url": candidate.policy_url,
            "source": candidate.source,
            "first_seen": record.first_seen or datetime.now(timezone.utc).isoformat(),
            "status": "PENDING",
            "verdict": "",
            "updated_at": "",
        })
        known.add(key)


def _queue_candidate(item: dict) -> SimpleNamespace:
    return SimpleNamespace(
        name=item.get("name", ""),
        url=item.get("url", ""),
        repo_url=item.get("repo_url", ""),
        address=item.get("address", ""),
        kind=item.get("kind", ""),
        venue=item.get("venue", ""),
        tvl_usd=float(item.get("tvl_usd") or 0.0),
        policy_url=item.get("policy_url", ""),
        source=item.get("source", ""),
    )


def process_queue(queue: dict, programs: list[dict], auto: dict | None, *,
                  repo_root: Path, work: Path, timeout: int, max_runs: int) -> list[dict]:
    """Hand every pending, authorized candidate to the engine, once."""
    runs: list[dict] = []
    # A candidate the feed gives no repository for can never be opened; mark
    # every one up front so the queue reflects it even when the run cap stops
    # the engine early.
    for item in queue.get("items", []):
        if item.get("status") == "PENDING" and not (item.get("repo_url") or item.get("address")):
            item["status"] = "SKIPPED"
            item["verdict"] = "no repository or address in the feed"
            item["updated_at"] = datetime.now(timezone.utc).isoformat()
    for item in queue.get("items", []):
        if len(runs) >= max_runs:
            break
        if item.get("status") != "PENDING":
            continue
        candidate = _queue_candidate(item)
        program = match_program(candidate, programs, auto)
        if program is None:
            item["verdict"] = "awaiting authorization"
            item["updated_at"] = datetime.now(timezone.utc).isoformat()
            continue
        workdir = work / "engage" / str(program.get("name", "program")).replace(" ", "-")
        result = run_engage(
            program, candidate, repo_root=repo_root, workdir=workdir, timeout=timeout,
        )
        item["status"] = "SCANNED" if result.get("ok") else "FAILED"
        item["engine"] = result.get("program", "")
        item["verdict"] = "OK" if result.get("ok") else (
            result.get("error") or result.get("stderr") or result.get("stdout") or ""
        )[-400:]
        item["updated_at"] = datetime.now(timezone.utc).isoformat()
        runs.append(result)
    return runs


def render_queue(queue: dict) -> str:
    items = list(queue.get("items", []))
    pending = [item for item in items if item.get("status") == "PENDING"]
    done = [item for item in items if item.get("status") != "PENDING"]
    lines = [
        "# Early discovery — candidate queue",
        "",
        "> A candidate is a lead, never a finding and never an authorization.",
        "> Only repositories you listed in `authorized.json` (or matched by "
        "`auto_authorize`) were opened.",
        "> Opened by an authorized program or the declared scope; a candidate without "
        "one is listed, not opened.",
        "",
        f"Open: {len(pending)} · processed: {len(done)}",
        "",
    ]
    scanned = sum(1 for item in done if item.get("status") == "SCANNED")
    failed = sum(1 for item in done if item.get("status") == "FAILED")
    skipped = sum(1 for item in done if item.get("status") == "SKIPPED")
    lines += [f"Engine: {scanned} scanned · {failed} failed · {skipped} skipped", ""]

    def _cell(value: str) -> str:
        return value.replace("|", "/").replace("\n", " ")[:60]

    bounties = [item for item in items if item.get("kind") == "bug_bounty"]
    if bounties:
        lines += [f"## Bounty programs ({len(bounties)})", "",
                  "| status | name | venue | verdict |",
                  "| --- | --- | --- | --- |"]
        for item in bounties[:40]:
            lines.append(
                f"| {item.get('status', '?')} | [{item.get('name', '?')}]({item.get('url', '')}) "
                f"| {item.get('venue', '')} | {_cell(item.get('verdict') or '')} |"
            )
        if len(bounties) > 40:
            lines.append(f"\n_{len(bounties) - 40} more bounty programs in LEADS.json._")
        lines.append("")

    lines += ["## Open", "", "| status | name | venue | kind | first seen |",
              "| --- | --- | --- | --- | --- |"]
    for item in pending[:40]:
        lines.append(
            f"| {item.get('status', '?')} | [{item.get('name', '?')}]({item.get('url', '')}) "
            f"| {item.get('venue', '')} | {item.get('kind', '')} "
            f"| {str(item.get('first_seen', ''))[:10]} |"
        )
    lines += ["", "## Processed", "", "| status | name | venue | verdict |",
              "| --- | --- | --- | --- |"]
    for item in done[:40]:
        lines.append(
            f"| {item.get('status', '?')} | [{item.get('name', '?')}]({item.get('url', '')}) "
            f"| {item.get('venue', '')} | {_cell(item.get('verdict') or '')} |"
        )
    if len(pending) > 40 or len(done) > 40:
        lines.append(
            f"\n_{max(0, len(pending) - 40)} open and {max(0, len(done) - 40)} processed "
            "items omitted; the full queue is in LEADS.json._"
        )
    engine_runs = [item for item in done if item.get("status") in ("SCANNED", "FAILED")]
    if engine_runs:
        lines += ["", "## Engine runs", ""]
        for item in engine_runs:
            label = item.get("engine") or item.get("name", "?")
            lines.append(f"- {label}: {'OK' if item.get('status') == 'SCANNED' else 'FAILED'}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# Digest
# --------------------------------------------------------------------------- #

def render_digest(report, runs: list[dict], programs: list[dict]) -> str:
    lines = [
        "# Early discovery — new candidates",
        "",
        "> A candidate is a lead, never a finding and never an authorization.",
        "> Only repositories you listed in `authorized.json` were opened.",
        "",
    ]
    if not report.new:
        lines += ["No new candidates this cycle.", ""]
    else:
        lines += ["| rank | name | kind | venue | first seen |", "| ---: | --- | --- | --- | --- |"]
        for record in report.new:
            c = record.candidate
            link = c.url or c.repo_url or c.policy_url or ""
            lines.append(
                f"| {record.rank} | [{c.name}]({link}) | {c.kind} | {c.venue} | "
                f"{c.created_at[:10] or '?'} |"
            )
        lines.append("")

    authorized_new = [r for r in report.new if match_program(r.candidate, programs)]
    if authorized_new:
        lines += ["## Opened by an authorized program", ""]
        for record in authorized_new:
            program = match_program(record.candidate, programs)
            lines.append(f"- **{record.candidate.name}** → `{program.get('name', '')}`")
        lines.append("")

    if runs:
        lines += ["## Engine results", ""]
        for run in runs:
            state = "OK" if run.get("ok") else "FAILED"
            lines.append(f"- {run.get('program', '?')}: {state}")
            if run.get("error"):
                lines.append(f"  - {run['error']}")
        lines.append("")

    if report.gaps:
        lines += ["## Gaps (a source that did not read is not a clean sweep)", ""]
        for gap in report.gaps:
            lines.append(f"- {gap['source']}: {gap['reason']}")
        lines.append("")

    lines += [
        "## Next step",
        "",
        "Review the list, then promote any program you intend to work into",
        "`automations/autonomous-bounty/brief.json`. Submission is always human.",
        "",
    ]
    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized", default=str(HERE / "authorized.json"),
                        help="programs the operator has authorized (default: authorized.json)")
    parser.add_argument("--source", action="append", dest="sources",
                        help="limit to a built-in source (defillama, github)")
    parser.add_argument("--feed", action="append", default=[],
                        help="NAME=URL for a generic JSON feed")
    parser.add_argument("--feed-kind", default="bug_bounty")
    parser.add_argument("--feed-authorization", default="policy_required")
    parser.add_argument("--max-age-days", type=int, default=45)
    parser.add_argument("--min-tvl", type=float, default=100_000.0)
    parser.add_argument("--max-runs", type=int, default=3,
                        help="cap engine runs per cycle (default: 3)")
    parser.add_argument("--timeout", type=int, default=900,
                        help="engine timeout per program in seconds")
    parser.add_argument("--out", default="", help="report directory (default: local state)")
    parser.add_argument("--workdir", default="",
                        help="state/work root (default: KV temp or plugin-local state)")
    parser.add_argument("--no-network", action="store_true",
                        help="read local files only; a remote URL is refused")
    parser.add_argument("--dry-run", action="store_true",
                        help="discover and report but run no engine and write no state")
    parser.add_argument("--reseed", action="store_true",
                        help="re-report the current set once, to fill the queue")
    parser.add_argument("--no-publish", action="store_true",
                        help="do not create or update the rolling GitHub issue")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    issue_url = ""

    try:
        repo_root = bootstrap_engine()
        sys.path.insert(0, str(repo_root))
        from blackheart.watch.discover import (
            DEFAULT_SOURCES,
            DiscoveryConfig,
            SourceSpec,
            run_discovery,
            write_discovery,
        )

        if not os.environ.get("GITHUB_TOKEN"):
            token = get_secret("GITHUB_TOKEN")
            if token:
                os.environ["GITHUB_TOKEN"] = token

        if args.workdir:
            work = Path(args.workdir)
        elif kv_available() and not args.dry_run:
            work = Path(tempfile.mkdtemp(prefix="early-discovery-"))
        else:
            work = LOCAL_STATE
        state_dir = work / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        out_dir = Path(args.out) if args.out else work / "out"
        ledger_path = state_dir / "ledger.jsonl"

        if kv_available() and not args.dry_run:
            try:
                previous = kv_get_blob(LEDGER_KEY)
                if previous:
                    ledger_path.write_text(previous, encoding="utf-8")
            except Exception as exc:  # noqa: BLE001 -- persistence is best-effort
                print(f"ledger restore skipped: {exc}", file=sys.stderr)

        specs: list[SourceSpec] = list(DEFAULT_SOURCES)
        for feed in args.feed:
            venue, _, url = feed.partition("=")
            if not url:
                print(f"early-discovery: --feed needs NAME=URL, got {feed!r}", file=sys.stderr)
                return 2
            specs.append(SourceSpec(
                "feed", url, kind=args.feed_kind, venue=venue or "feed",
                authorization=args.feed_authorization,
            ))
        only = tuple(args.sources or ())
        if only:
            specs = [spec for spec in specs if spec.source in only]

        fetcher = None
        if args.no_network:
            from blackheart.watch.discover import DiscoveryError

            def _local_fetch(url: str) -> str:
                if url.startswith(("http://", "https://")):
                    raise DiscoveryError(f"--no-network refuses remote URL {url}")
                return Path(url).read_text(encoding="utf-8")

            fetcher = _local_fetch

        config = DiscoveryConfig(
            sources=tuple(specs),
            ledger_path=str(ledger_path),
            out_dir=str(out_dir),
            max_age_days=args.max_age_days,
            min_tvl_usd=args.min_tvl,
            live=not args.no_network,
            dry_run=args.dry_run,
            reseed=args.reseed,
        )
        report = run_discovery(config, fetch_text=fetcher)

        programs = load_authorized(args.authorized)
        auto = load_auto_authorize(args.authorized)
        queue_path = work / "state" / "queue.json"
        queue = load_queue(queue_path)
        merge_queue(queue, report.new)
        runs: list[dict] = []
        if not args.dry_run:
            runs = process_queue(
                queue, programs, auto,
                repo_root=repo_root, work=work, timeout=args.timeout,
                max_runs=args.max_runs,
            )
            save_queue(queue_path, queue)

        if not args.dry_run:
            write_discovery(report, out_dir)
            digest = render_queue(queue)
            (out_dir / "LEADS.md").write_text(digest, encoding="utf-8")
            leads = out_dir / "LEADS.json"
            leads.write_text(json.dumps({
                "cycle_id": report.cycle_id,
                "finished_at": report.finished_at,
                "counts": report.counts(),
                "new": [record.to_dict() for record in report.new],
                "queue": queue,
            }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            if kv_available():
                try:
                    kv_set_blob(LEDGER_KEY, ledger_path.read_text(encoding="utf-8"))
                    kv_set_blob(REPORT_KEY, json.dumps({
                        "cycle_id": report.cycle_id,
                        "finished_at": report.finished_at,
                        "counts": report.counts(),
                        "markdown": digest,
                    }, sort_keys=True))
                except Exception as exc:  # noqa: BLE001 -- persistence is best-effort
                    print(f"ledger save skipped: {exc}", file=sys.stderr)

            # The visible digest is the point of the run; a test passes
            # --no-publish so it never touches the operator's issue.
            if not args.no_publish:
                token = os.environ.get("GITHUB_TOKEN", "")
                issue_repo = os.environ.get("BLACKHEART_ISSUE_REPO", "itzebe/blackheart")
                if token:
                    try:
                        stamped = (f"_Updated {report.finished_at or report.cycle_id} UTC_\n\n"
                                   f"{digest}")
                        issue_url = publish_issue(stamped, token=token, repo=issue_repo)
                    except Exception as exc:  # noqa: BLE001 -- no visible digest is a gap
                        report.gaps.append({
                            "source": "github-issue",
                            "reason": f"digest not published: {exc}",
                        })
                        report.exit_code = max(report.exit_code, 2)
                else:
                    report.gaps.append({
                        "source": "github-issue",
                        "reason": "GITHUB_TOKEN unavailable; digest not published",
                    })
                    report.exit_code = max(report.exit_code, 2)

        if args.json:
            print(json.dumps({
                "cycle_id": report.cycle_id,
                "counts": report.counts(),
                "exit_code": report.exit_code,
                "runs": runs,
                "new": [r.to_dict() for r in report.new],
                "gaps": report.gaps,
            }, indent=2, sort_keys=True))
        else:
            # Keep stdout small: the runner forwards it in its completion
            # callback, and a full report is too large for that payload.
            print(f"early-discovery {report.cycle_id}: {report.counts()}")
            for record in report.new[:5]:
                print(f"  NEW {record.rank:3d} {record.candidate.name} "
                      f"({record.candidate.kind})")
            if len(report.new) > 5:
                print(f"  ... {len(report.new) - 5} more in LEADS.md")
            for gap in report.gaps:
                print(f"  GAP {gap['source']}: {gap['reason']}")
            for run in runs:
                print(f"  engine {run.get('program', '?')}: "
                      f"{'OK' if run.get('ok') else 'FAILED'}")
            if not args.dry_run:
                print(f"digest -> {issue_url or (out_dir / 'LEADS.md')}")
                print(f"leads -> {out_dir / 'LEADS.json'}")
        fire_callback("COMPLETED")
        return report.exit_code
    except Exception as exc:  # noqa: BLE001 -- always signal the run result
        print(f"ERROR: {exc}", file=sys.stderr)
        fire_callback("FAILED", str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
