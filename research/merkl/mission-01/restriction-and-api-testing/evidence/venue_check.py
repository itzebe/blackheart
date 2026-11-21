import json, urllib.request as U, urllib.error, time
UA={'User-Agent':'Mozilla/5.0','Accept':'application/json'}
def api(p):
    for _ in range(3):
        try:
            r=U.Request('https://api.merkl.xyz/v4'+p,headers=UA)
            return json.loads(U.urlopen(r,timeout=50).read())
        except urllib.error.HTTPError as e:
            if e.code in (400,404): return None
            time.sleep(0.7)
        except Exception: time.sleep(0.7)
    return None
camps=json.load(open('/tmp/restriction_campaigns_full.json'))['whitelist']
print('sample whitelist campaigns: type vs whitelist size')
import collections
by=collections.Counter()
samples=[]
for e in camps[:400]:
    c=api(f"/campaigns/{e['id']}")
    if not isinstance(c,dict): continue
    t=c.get('type'); p=c.get('params') or {}
    n=len(p.get('whitelist') or [])
    by[(t,n>1)]+=1
    if len(samples)<12: samples.append((e['id'],t,n,(c.get('rewardToken') or {}).get('symbol')))
for k,v in by.most_common(10): print(' ',k,v)
print()
for s in samples: print('  cid=%s type=%s wl=%d tok=%s'%s)
