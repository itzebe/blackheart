import json, urllib.request, urllib.error, time
UA={'User-Agent':'Mozilla/5.0','Accept':'application/json'}
def g(p):
    for _ in range(4):
        try:
            r=urllib.request.Request('https://api.merkl.xyz/v4'+p,headers=UA)
            return json.loads(urllib.request.urlopen(r,timeout=60).read())
        except urllib.error.HTTPError as e:
            if e.code in (400,404): return None
            time.sleep(1.2)
        except Exception: time.sleep(1.2)
    return None

p0=[str(c.get('id')) for c in (g('/campaigns?items=100&page=0') or [])]
for pg in (120,129,130,131,140,200,400,500,600,800):
    d=g(f'/campaigns?items=100&page={pg}')
    if not isinstance(d,list):
        print(f'page {pg:>4}: {type(d).__name__}'); continue
    if not d:
        print(f'page {pg:>4}: EMPTY (end of data)'); continue
    ids=[str(c.get('id')) for c in d]
    ov=len(set(ids)&set(p0))
    print(f'page {pg:>4}: n={len(d):>3} overlap_with_page0={ov}  first={ids[0]}')
