"""Deep scan of execution activity for all four counterfactual bridge routes (Ethereum mainnet).

Uses the Blockscout Etherscan-compatible getLogs API (paged, rate-limit aware) and, as a fallback,
public JSON-RPC. Read-only.
"""
import json, subprocess, sys, time

BASE = "https://eth.blockscout.com/api"
FROM = 25291095  # factory deploy block

TOPICS = {
    "vanilla_new": "0x3e05bb6e4fc4268d06a3b61a23d17f548d8440a6b146d75c9023ec03996017e3",
    "vanilla_old": "0x5708c18a0bb572e1660a4916864272ca8334eed522284bb08fa35e44a86f46f3",
    "cctp": "0x6593269a32f0e16b705989c942f7f35547c4c514944935e40f258f6891c5bd8a",
    "oft": "0xe6204cd6506666c9730f757460ce5421e9bbafff8581902bbb2d12b197d9d849",
    "spoke": "0xa4b9b7704901a77863586057d052ac2d2824fe30d274abd92be9cdae6ab49d4a",
}

def fetch(topic0, cap=60000):
    out, page = [], 1
    while len(out) < cap:
        url = (f"{BASE}?module=logs&action=getLogs&fromBlock={FROM}&toBlock=latest"
               f"&topic0={topic0}&offset=1000&page={page}")
        res = None
        for attempt in range(8):
            raw = subprocess.run(["curl", "-s", "--max-time", "60", url],
                                 capture_output=True, text=True).stdout
            try:
                j = json.loads(raw)
            except Exception:
                time.sleep(3); continue
            if isinstance(j.get("result"), list):
                res = j["result"]; break
            time.sleep(6 + attempt * 4)
        if res is None:
            print(f"  page {page}: gave up"); break
        out.extend(res)
        if len(res) < 1000:
            break
        page += 1
        time.sleep(2.0)
    return out

def dedupe(logs):
    seen, out = set(), []
    for l in logs:
        k = (l.get("blockNumber"), l.get("logIndex"), l.get("data"), (l.get("topics") or [""])[1])
        if k in seen:
            continue
        seen.add(k); out.append(l)
    return out

if __name__ == "__main__":
    for name, t in TOPICS.items():
        logs = dedupe(fetch(t))
        nz = 0
        for l in logs:
            d = l["data"][2:]
            # all four events place executionFee as the 3rd non-indexed word after amount+recipient
            fee = int(d[128:192], 16)
            if fee > 0:
                nz += 1
        print(f"{name:12s} unique_execs={len(logs):5d} nonzero_fee={nz}")
        json.dump(logs, open(f"scan-{name}.json", "w"))
        time.sleep(5)
