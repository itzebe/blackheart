"""Sample proxy logs via Blockscout to find real counterfactual executions.

Read-only. Uses only public Blockscout API endpoints. No transactions.
"""
import json, sys, time
from collections import Counter, defaultdict
sys.path.insert(0, ".")
from blockscout import paged

# topic0 -> (name, has_nonce_field)
EXEC_TOPICS = {
    "0x3e05bb6e4fc4268d06a3b61a23d17f548d8440a6b146d75c9023ec03996017e3":
        ("VanillaCCTPDepositExecuted(uint256,address,bytes32,uint256,uint256)", True),
    "0x5708c18a0bb572e1660a4916864272ca8334eed522284bb08fa35e44a86f46f3":
        ("VanillaCCTPDepositExecuted(uint256,address,uint256,uint256)", False),
    "0x6593269a32f0e16b705989c942f7f35547c4c514944935e40f258f6891c5bd8a":
        ("CCTPDepositExecuted(uint256,address,bytes32,uint32,uint256)", True),
    "0xe6204cd6506666c9730f757460ce5421e9bbafff8581902bbb2d12b197d9d849":
        ("OFTDepositExecuted(uint256,address,bytes32,uint32,uint256)", True),
    "0xa4b9b7704901a77863586057d052ac2d2824fe30d274abd92be9cdae6ab49d4a":
        ("SpokePoolDepositExecuted(uint256,uint256,bytes32,uint32,address,bytes32,uint32,uint32,uint32,uint256)", True),
    # possible pre-#1494 variants (no nonce) for the other bridges
    "0x": ("unknown", None),
}

def scan(proxy, cap=200):
    url = f"https://eth.blockscout.com/api/v2/addresses/{proxy}/logs"
    try:
        L = paged(url, cap=cap)
    except Exception as e:
        return None, str(e)[:80]
    out = []
    for l in L:
        t0 = (l.get("topics") or [None])[0]
        if t0 in EXEC_TOPICS and EXEC_TOPICS[t0][1] is not None:
            out.append((t0, l))
    return out, None

if __name__ == "__main__":
    proxies = json.load(open("clones-chain1.json"))
    step = int(sys.argv[1]) if len(sys.argv) > 1 else 90
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    sel = proxies[::step][:limit]
    agg = Counter()
    fees = defaultdict(list)
    rows = []
    errs = 0
    for i, p in enumerate(sel):
        res, err = scan(p["proxy"])
        if err:
            errs += 1
            continue
        for t0, l in res:
            name = EXEC_TOPICS[t0][0]
            agg[name] += 1
            d = l.get("decoded") or {}
            params = {x["name"]: x["value"] for x in (d.get("parameters") or [])}
            fee = params.get("executionFee")
            rec = params.get("executionFeeRecipient")
            fees[name].append(int(fee) if fee else None)
            rows.append({"proxy": p["proxy"], "topic": t0, "event": name,
                         "fee": fee, "recipient": rec,
                         "block": l.get("block_number"), "tx": l.get("transaction_hash"),
                         "amount": params.get("amount")})
        if (i + 1) % 20 == 0:
            print(f"  scanned {i+1}/{len(sel)}; execs so far={sum(agg.values())}; errs={errs}")
        time.sleep(0.05)
    print("=== executions by event ===")
    for k, v in agg.most_common():
        print(f"  {v:4d}  {k}")
    print("=== fee distribution (nonzero / total) ===")
    for name, vals in fees.items():
        nz = [v for v in vals if v]
        print(f"  {name}: total={len(vals)} nonzero={len(nz)} values={sorted(set(nz))[:8]}")
    json.dump(rows, open("exec-sample-chain1.json", "w"), indent=1)
    print("rows:", len(rows), "errors:", errs)
