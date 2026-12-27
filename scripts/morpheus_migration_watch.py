#!/usr/bin/env python3
"""Durable Morpheus BuilderSubnets migration watch (bounty-watch companion).

Detects when the emission-pool BuilderSubnets (version 1, `stake` + `collectRewardRate`)
ships behind the BuildersV4 proxy on Base. Read-only JSON-RPC; no transaction is sent,
no target is tested, no program is contacted.

Exit: 0 = migration not yet (deposit-based V4), 1 = MIGRATION DETECTED (bug is live),
      2 = RPC error.
"""
import json
import os
import sys
import urllib.request

RPC = os.environ.get("BASE_RPC", "https://base-rpc.publicnode.com")
PROXY = "0x42BB446eAE6dca7723a9eBdb81EA88aFe77eF4B9"  # Appendix A: BuildersV4 (Base)
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
SEL_DEPOSIT = "1de26e16"  # deposit(bytes32,uint256)          -> old V4
SEL_STAKE = "8c610c8d"    # stake(bytes32,address,uint256)    -> new BuilderSubnets
SEL_CRR = "7bf55d02"      # collectRewardRate(...)            -> the buggy fn
SEL_GSR = "7298131b"      # getStakerRewards(bytes32,address)
OLD_IMPL = "0x18faef315b40a6d9cf49628f1133b1aa507513b0"


def rpc(method, params):
    req = urllib.request.Request(
        RPC,
        data=json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)["result"]


def main() -> int:
    try:
        impl = "0x" + rpc("eth_getStorageAt", [PROXY, IMPL_SLOT, "latest"])[-40:]
        code = rpc("eth_getCode", [impl, "latest"]).lower()
    except Exception as exc:  # noqa: BLE001
        print(f"RPC error: {exc}")
        return 2
    migrated = SEL_STAKE in code and SEL_CRR in code and SEL_GSR in code
    print(
        f"impl={impl} size={(len(code) - 2) // 2}B "
        f"deposit={SEL_DEPOSIT in code} stake={SEL_STAKE in code} "
        f"collectRewardRate={SEL_CRR in code} getStakerRewards={SEL_GSR in code}"
    )
    if impl.lower() != OLD_IMPL:
        print(f"note: impl changed from known-old {OLD_IMPL}")
    if migrated:
        print(
            "MIGRATION DETECTED — BuilderSubnets (emission pool, collectRewardRate) is live. "
            "The collectRewardRate bug is deployed. Fill foundry/test/PermanentLock.t.sol, run "
            "`forge test`, and submit to security@mor.org."
        )
        return 1
    print("MIGRATION NOT YET — deployed V4 is deposit-based (no collectRewardRate).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
