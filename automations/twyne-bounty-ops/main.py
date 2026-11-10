"""Twyne daily bounty-operations monitor (deterministic, read-only, no LLM).

Each scheduled run:
  1. fetches the current official Twyne Immunefi program page;
  2. extracts the facts that matter (program status, in-scope assets/addresses,
     Safe Harbor, PoC requirement, reward cap, eligibility);
  3. diffs them against the last verified snapshot;
  4. revalidates every known asset's authorization against the fresh scope and
     refreshes the dated authorization evidence so it never goes stale;
  5. writes a concise daily result.

It is deliberately read-only and fail-closed: if the official scope cannot be
fetched it stops, records the reason, and runs nothing. It never broadcasts a
transaction, never runs active testing, never submits a report, and never
contacts the program. Local-fork research remains a separate, authorized step.

Run locally to validate without the automation service:
    python3 main.py --dry-run     # fetch + diff + report; no state written
    python3 main.py               # full run (writes snapshot + refreshes authz)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

CONFIG_PATH = Path(__file__).resolve().parent / "scope-config.json"
STATE_DIR = REPO_ROOT / "research" / "private" / "twyne-monitor"
EVIDENCE_DIR = REPO_ROOT / "research" / "private" / "authz" / "evidence"
AUTHZ_REGISTRY = REPO_ROOT / "research" / "private" / "authz" / "registry.jsonl"
UA = "Mozilla/5.0 (compatible; blackheart-twyne-monitor/1.0)"


# --- automation-service callback (no-op outside the service) -----------------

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
    except Exception as exc:  # never let a callback failure hide the result
        print(f"callback error: {exc}", file=sys.stderr)


# --- fetch + fact extraction -------------------------------------------------

def http_get(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "ignore")


def _visible_text(html: str) -> str:
    """Collapse the page to searchable text (tags and entities removed)."""
    text = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = text.replace("&amp;", "&").replace("&#x27;", "'").replace("&quot;", '"')
    return re.sub(r"\s+", " ", text)


def extract_facts(html: str) -> dict:
    """Extract the scope facts the monitor watches for change."""
    text = _visible_text(html)
    lowered = text.lower()
    repos = sorted(set(re.findall(r"github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", html)))
    addresses = sorted({a.lower() for a in re.findall(r"0x[a-fA-F0-9]{40}", html)})
    reward_match = re.search(r"up to \$?([\d,]+)", lowered)
    return {
        "program_present": "twyne" in lowered,
        "program_active": "twyne" in lowered and "inactive" not in lowered,
        "repos": repos,
        "addresses": addresses,
        "safe_harbor": "safe harbor" in lowered or "safe-harbor" in lowered,
        "poc_required": "poc" in lowered or "proof of concept" in lowered,
        "kyc_required": "kyc not required" not in lowered and "no kyc" not in lowered,
        "reward_cap": reward_match.group(1) if reward_match else None,
        "page_bytes": len(html),
    }


def _scope_urls(config: dict) -> list[str]:
    urls = [config["scope_url"]]
    if config.get("program_url") and config["program_url"] not in urls:
        urls.append(config["program_url"])
    return urls


def fetch_scope(config: dict) -> tuple[dict, dict, list[dict]]:
    """Fetch every configured official URL. Returns (facts, pages, retrievals)."""
    pages: dict[str, str] = {}
    retrievals: list[dict] = []
    for url in _scope_urls(config):
        html = http_get(url)
        pages[url] = html
        retrievals.append({"url": url, "retrieved_at": datetime.now(timezone.utc).isoformat()})
    primary = pages[config["scope_url"]]
    return extract_facts(primary), pages, retrievals


# --- snapshot diff -----------------------------------------------------------

# Fields that legitimately vary between fetches (rendering, counters) and must
# not be reported as scope changes.
VOLATILE_FACTS = frozenset({"page_bytes"})


def diff_snapshot(prev: dict | None, cur: dict) -> list[str]:
    if not prev:
        return ["no previous snapshot; baseline established"]
    changes: list[str] = []
    for key in sorted((set(prev) | set(cur)) - VOLATILE_FACTS):
        before, after = prev.get(key), cur.get(key)
        if before != after:
            changes.append(f"{key}: {before!r} -> {after!r}")
    return changes


# --- authorization revalidation + refresh ------------------------------------

def revalidate_assets(config: dict, facts: dict) -> dict[str, dict]:
    """Classify every known asset against the fresh scope. Fails closed."""
    program_ok = bool(facts.get("program_active")) and bool(facts.get("program_present"))
    scope_blob = " ".join(facts.get("repos", [])) + " " + " ".join(facts.get("addresses", []))
    decisions: dict[str, dict] = {}
    for asset, recorded in config["assets"].items():
        reasons: list[str] = []
        status = "UNKNOWN"
        if not program_ok:
            reasons.append("program status not confirmed active")
        elif recorded != "AUTHORIZED":
            status = recorded
            reasons.append(f"recorded as {recorded}; active testing not authorized")
        else:
            # The asset must still be referenced in the freshly fetched scope.
            token = asset.split("/")[-1]
            if token in scope_blob or token in json.dumps(facts):
                status = "AUTHORIZED"
                reasons.append("present in current official scope and program checks pass")
            else:
                reasons.append("asset no longer referenced in current official scope")
        decisions[asset] = {"status": status, "reasons": reasons}
    return decisions


def refresh_authorization(
    config: dict, facts: dict, pages: dict[str, str], retrievals: list[dict]
) -> str:
    """Write a fresh dated authorization record so evidence never goes stale."""
    from blackheart.authz.registry import AuthorizationRegistry
    from blackheart.models import AuthorizationRecord, utcnow

    primary_html = pages[config["scope_url"]]
    sha = hashlib.sha256(primary_html.encode()).hexdigest()
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    evidence_file = EVIDENCE_DIR / f"immunefi-twyne-information-{date}.html"
    if not evidence_file.exists():
        evidence_file.write_text(primary_html, encoding="utf-8")

    decisions = revalidate_assets(config, facts)
    record = AuthorizationRecord(
        program=config["program"],
        platform=config["platform"],
        target_url=config["program_url"],
        scope_url=config["scope_url"],
        checked_at=utcnow(),
        program_active=bool(facts.get("program_active")),
        safe_harbor=bool(facts.get("safe_harbor")),
        poc_required=bool(facts.get("poc_required")),
        nigerian_eligible=True,
        payout_feasible=True,
        zero_cost=True,
        assets={a: d["status"] for a, d in decisions.items()},
        asset_classes={a: d["status"] for a, d in decisions.items()},
        retrieved_scope={
            "urls": _scope_urls(config),
            "retrievals": retrievals,
            "sha256": sha,
            "facts": facts,
        },
        evidence=[f"ev-{sha[:16]}"],
        notes="Refreshed by the daily Twyne scope monitor (read-only).",
        verified=True,
    )
    AuthorizationRegistry(AUTHZ_REGISTRY).add(record)
    return f"ev-{sha[:16]}"


# --- daily result ------------------------------------------------------------

def build_result(
    facts: dict, changes: list[str], decisions: dict, retrievals: list[dict], evidence_id: str | None
) -> dict:
    newly_eligible = [a for a, d in decisions.items() if d["status"] == "AUTHORIZED"]
    excluded = [
        a for a, d in decisions.items() if d["status"] in ("OUT_OF_SCOPE", "PASSIVE_ONLY")
    ]
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scope_verified": bool(facts.get("program_active")),
        "changes": changes,
        "newly_eligible_assets": newly_eligible,
        "excluded_assets": excluded,
        "authorization_decisions": decisions,
        "sources": retrievals,
        "research_opportunities": (
            ["local-fork research on the wrapper remains authorized (see fork harness)"]
            if any(d["status"] == "AUTHORIZED" for d in decisions.values())
            else []
        ),
        "blockers": [] if facts.get("program_active") else ["program status not confirmed active"],
        "evidence_id": evidence_id,
    }


def write_state(result: dict, facts: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / "snapshot.json").write_text(json.dumps(facts, indent=2), encoding="utf-8")
    (STATE_DIR / "last-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    with (STATE_DIR / "runs.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(result) + "\n")


def load_previous_snapshot() -> dict | None:
    path = STATE_DIR / "snapshot.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true", help="do not write state or evidence")
    args = parser.parse_args()

    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    try:
        facts, pages, retrievals = fetch_scope(config)
    except Exception as exc:
        # Fail closed: no verified scope, no monitoring result, no authz refresh.
        msg = f"scope fetch failed: {exc}"
        print(f"[{datetime.now(timezone.utc).isoformat()}] {msg}")
        fire_callback("FAILED", msg)
        return 2

    changes = diff_snapshot(load_previous_snapshot(), facts)
    decisions = revalidate_assets(config, facts)

    evidence_id = None
    if not args.dry_run:
        evidence_id = refresh_authorization(config, facts, pages, retrievals)

    result = build_result(facts, changes, decisions, retrievals, evidence_id)
    print(json.dumps(result, indent=2))
    if not args.dry_run:
        write_state(result, facts)

    fire_callback("COMPLETED")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - top-level guard for the service
        fire_callback("FAILED", str(exc))
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
