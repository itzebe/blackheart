"""Zero-cost Twyne bounty-operations automation (deterministic, no LLM).

On each scheduled run this script:
  1. re-verifies the official Twyne Immunefi program page is live and still
     advertises the expected reward cap (cheap, read-only);
  2. re-fetches the in-scope wrapper source and runs the local-fork adversarial
     + invariant campaign (nothing is ever broadcast);
  3. records the run result and reports it.

It needs no paid service and no LLM. It is intentionally conservative: if the
scope page cannot be verified, it stops without running any test.

Run locally to validate without the automation service:
    python3 main.py --dry-run          # verify scope only, run nothing
    python3 main.py                    # verify scope + run the fork campaign

This file is a template: it is NOT deployed automatically. Deploy it only with
the user's explicit approval (mission rule 9).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone

SCOPE_URL = "https://immunefi.com/bug-bounty/twyne/information/"
EXPECTED_MARKERS = ("Twyne", "50,000")
TARGET = "twyne-aave-wrapper"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# --- automation-service helpers (no-ops when run outside the service) --------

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
            )
        )
    except Exception as exc:  # never let a callback failure hide the result
        print(f"callback error: {exc}", file=sys.stderr)


def verify_scope(timeout: int = 30) -> tuple[bool, str]:
    """Confirm the program page is live and unchanged in the way that matters."""
    req = urllib.request.Request(
        SCOPE_URL,
        headers={"User-Agent": "Mozilla/5.0 (compatible; blackheart-scope-check/1.0)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "ignore")
    except Exception as exc:
        return False, f"scope fetch failed: {exc}"
    missing = [m for m in EXPECTED_MARKERS if m not in body]
    if missing:
        return False, f"scope page changed: markers {missing} absent"
    return True, f"scope verified ({len(body)} bytes, markers present)"


def run_campaign() -> dict:
    """Run the local-fork campaign and return the parsed summary."""
    summary_path = os.path.join(
        REPO_ROOT, "research", "private", "fork", "fork-campaign-summary.json"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "fork", "run", "--target", TARGET],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=3600,
    )
    if proc.returncode != 0 and not os.path.exists(summary_path):
        return {"status": "BLOCKED", "detail": proc.stderr[-2000:] or proc.stdout[-2000:]}
    try:
        with open(summary_path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        return {"status": "UNKNOWN", "detail": f"summary unreadable: {exc}"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true", help="verify scope only; run nothing")
    args = parser.parse_args()

    started = datetime.now(timezone.utc).isoformat()
    ok, detail = verify_scope()
    print(f"[{started}] scope: {detail}")
    if not ok:
        # Fail closed: no verified scope, no active testing.
        fire_callback("FAILED", detail)
        return 2

    if args.dry_run:
        print("dry-run: scope verified, campaign not run")
        fire_callback("COMPLETED")
        return 0

    summary = run_campaign()
    status = summary.get("status", "UNKNOWN")
    hyps = summary.get("hypotheses", {})
    open_hyps = [h for h, v in hyps.items() if v.get("status") == "NEEDS_MORE_EVIDENCE"]
    print(f"campaign status: {status}")
    print(f"hypotheses: {len(hyps)} ({len(open_hyps)} open)")
    for h in open_hyps:
        print(f"  open: {h}")

    fire_callback(
        "COMPLETED" if status == "COMPLETED" else "FAILED",
        None if status == "COMPLETED" else status,
    )
    return 0 if status == "COMPLETED" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - top-level guard for the service
        fire_callback("FAILED", str(exc))
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
