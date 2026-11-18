#!/usr/bin/env python3
"""Mission 03 evidence authenticity + deployment-correspondence check.

Establishes, for each committed deployed-source artifact, the four properties that a
security-research artifact must satisfy (see FINAL_VERIFICATION.md Section 8):

  1. Integrity                - the file matches its recorded checksum (see SHA256SUMS.txt).
  2. Authenticity             - the file matches an independently retrieved source (Sourcify).
  3. Deployment correspondence- that source corresponds to the ACTUALLY DEPLOYED code
                                (Sourcify's stored on-chain bytecode == live runtime code).
  4. Claim validity           - the report accurately describes what the evidence proves
                                (manual; not mechanised here).

Property 3 is what a checksum alone cannot prove: a checksum-valid file may still be the
wrong revision. This script exists because exactly that defect occurred once (an evidence
file matched its own manifest entry yet was the superseded v2.1.0 revision).

Scope: Mission 03 only. Stdlib + `cast` (Foundry). Fails closed if it cannot verify.
Not wired into the pytest suite (it needs network); run it manually:

    PATH="$PATH:/home/openhands/.foundry/bin" python3 verify_evidence.py

Exit 0 = all artifacts authentic + deployed; non-zero = failure (printed).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request

SOURCIFY = "https://sourcify.dev/server/v2/contract/1"
RPC = os.environ.get("RPC_URL", "https://eth.drpc.org")
HERE = os.path.dirname(os.path.abspath(__file__))

# artifact file -> (deployed address, verified source path in the compilation)
ARTIFACTS = {
    "deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol": (
        "0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f",
        "src/protocol/InterestRateCalculatorV2.sol",
    ),
    "deployed_BasicVaultOracle_0xa346BA5E.sol": (
        "0xa346BA5E838D6Ee40204A69549c81AB982644150",
        "src/protocol/BasicVaultOracle.sol",
    ),
    "deployed_RegistryBasicVaultOracle_0xcb7E25fb.sol": (
        "0xcb7E25fbbd8aFE4ce73D7Dac647dbC3D847F3c82",
        "src/protocol/BasicVaultOracle.sol",
    ),
    "deployed_RouterSwapper_ENSO_0x91dD9F4A.sol": (
        "0x91dD9F4A2ba16b3950103f07CE26313f310E62A1",
        "src/protocol/swappers/RouterSwapper.sol",
    ),
}


def _sourcify(address: str) -> dict:
    url = f"{SOURCIFY}/{address}?fields=sources,matchId,runtimeBytecode"
    with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 (public https)
        return json.load(resp)


def _live_code(address: str) -> str:
    out = subprocess.run(
        ["cast", "code", address, "--rpc-url", RPC],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    return out


def verify() -> int:
    failures = 0
    for name, (address, src_path) in ARTIFACTS.items():
        path = os.path.join(HERE, "evidence", name)
        try:
            committed = open(path).read()
            meta = _sourcify(address)
            if meta.get("match") != "match":
                raise AssertionError(f"not verified on Sourcify (match={meta.get('match')})")
            source = meta["sources"][src_path]["content"]
            if source != committed:
                raise AssertionError("committed file != independently retrieved source")
            live = _live_code(address)
            onchain = meta["runtimeBytecode"]["onchainBytecode"]
            if onchain != live:
                raise AssertionError("verified source does NOT correspond to deployed code")
            print(f"OK  {name}  matchId={meta['matchId']}")
        except Exception as exc:  # noqa: BLE001 (report and continue)
            failures += 1
            print(f"FAIL {name}: {exc}")
    if failures:
        print(f"\n{failures} artifact(s) FAILED authenticity/deployment verification")
        return 1
    print("\nAll artifacts AUTHENTIC + DEPLOYED (properties 2 and 3 hold).")
    return 0


if __name__ == "__main__":
    sys.exit(verify())
