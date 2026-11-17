import json, subprocess, sys, time
from urllib.parse import urlencode

def get(url, retries=4):
    last = ""
    for _ in range(retries):
        out = subprocess.run(["curl", "-s", "--max-time", "60", url],
                             capture_output=True, text=True).stdout
        try:
            return json.loads(out)
        except Exception:
            last = out[:200]
            time.sleep(1.5)
    raise RuntimeError("bad response: " + last)

def paged(base, key="items", cap=10000):
    items = []
    url = base
    while url and len(items) < cap:
        j = get(url)
        if isinstance(j, dict) and "items" not in j and "message" in j:
            raise RuntimeError("api error: " + str(j)[:200])
        items.extend(j.get(key, []))
        nxt = j.get("next_page_params")
        if not nxt:
            break
        url = base.split("?")[0] + "?" + urlencode(nxt)
        time.sleep(0.15)
    return items

if __name__ == "__main__":
    items = paged(sys.argv[1])
    print(len(items), "items")
    json.dump(items, open(sys.argv[2], "w"))
