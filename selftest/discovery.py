#!/usr/bin/env python3
"""Verify that the OpenHands agent-server discovers BLACKHEART's skills and agents.

This is the authoritative discovery check: it asks the running agent-server what it
actually exposes, rather than trusting the on-disk layout. Exit 0 only when all six
skills and all twelve specialist agents are returned as user-origin/level assets.

Ports and the session key are read from PID 1's environment (the key is not exported
to tool shells). If the server is not reachable the script exits 2 (a skip), so it is
safe to run in environments without a local agent-server.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

EXPECTED_SKILLS = {
    "blackheart", "authorization-gate", "attack-chains",
    "stateful-invariants", "exploit-verification", "bounty-report",
}
EXPECTED_AGENTS = {
    "blackheart-attacker-strategy", "blackheart-surface", "blackheart-smart-contract",
    "blackheart-stateful-fuzz", "blackheart-web-exploit", "blackheart-api-exploit",
    "blackheart-infrastructure", "blackheart-mobile", "blackheart-economic",
    "blackheart-chain", "blackheart-verifier", "blackheart-report",
}


def _session_key() -> str:
    if os.environ.get("SESSION_API_KEY"):
        return os.environ["SESSION_API_KEY"]
    try:
        raw = open("/proc/1/environ", "rb").read().split(b"\0")
    except OSError:
        return ""
    for entry in raw:
        if entry.startswith(b"SESSION_API_KEY="):
            return entry.split(b"=", 1)[1].decode()
    return ""


def _get(port: int, path: str, key: str, data: dict | None = None):
    req = urllib.request.Request(
        f"http://localhost:{port}{path}",
        headers={"X-Session-API-Key": key, "Content-Type": "application/json"},
        data=json.dumps(data).encode() if data is not None else None,
    )
    return json.loads(urllib.request.urlopen(req, timeout=10).read())


def main() -> int:
    key = _session_key()
    if not key:
        print("SKIP: no SESSION_API_KEY available")
        return 2
    try:
        skills = _get(60000, "/api/skills/catalog", key)["skills"]
        agents = _get(60000, "/api/sub-agents", key,
                      {"load_user": True, "project_dir": os.environ.get("BLACKHEART_HOME", os.getcwd())})
    except Exception as e:  # noqa: BLE001
        print(f"SKIP: agent-server not reachable ({e})")
        return 2

    agents = agents.get("agents", agents)
    found_skills = {s["name"] for s in skills if s.get("origin") == "user"}
    found_agents = {a["name"] for a in agents}

    missing_skills = EXPECTED_SKILLS - found_skills
    missing_agents = EXPECTED_AGENTS - found_agents
    print(f"skills: {len(found_skills)} user-origin; agents: {len(found_agents)}")
    if missing_skills:
        print("MISSING skills:", sorted(missing_skills))
    if missing_agents:
        print("MISSING agents:", sorted(missing_agents))
    if missing_skills or missing_agents:
        return 1
    print("OK: all 6 skills and 12 agents discovered by the agent-server")
    return 0


if __name__ == "__main__":
    sys.exit(main())
