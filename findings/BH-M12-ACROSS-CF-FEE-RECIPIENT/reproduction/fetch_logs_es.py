"""Fetch all logs for a topic0 via the Blockscout Etherscan-compatible API (paged).

Read-only, public endpoint. No transactions.
"""
import json, subprocess, sys, time

BASE = "https://eth.blockscout.com/api"
FROM = 25291095

def fetch(topic0, to_block="latest", cap=50000):
    out = []
    page = 1
    while len(out) < cap:
        url = (f"{BASE}?module=logs&action=getLogs&fromBlock={FROM}&toBlock={to_block}"
               f"&topic0={topic0}&offset=1000&page={page}")
        res = None
        for attempt in range(6):
            raw = subprocess.run(["curl", "-s", "--max-time", "60", url],
                                 capture_output=True, text=True).stdout
            try:
                j = json.loads(raw)
            except Exception:
                time.sleep(3); continue
            r = j.get("result")
            if isinstance(r, list):
                res = r
                break
            # rate limited or error -> back off
            time.sleep(4 + attempt * 3)
        if res is None:
            print(f"  page {page}: giving up (rate limited)"); break
        out.extend(res)
        if len(res) < 1000:
            break
        page += 1
        time.sleep(1.6)
    return out

if __name__ == "__main__":
    topic0 = sys.argv[1]
    name = sys.argv[2]
    logs = fetch(topic0)
    print(f"{name}: {len(logs)} logs")
    json.dump(logs, open(f"logs-{name}.json", "w"))
