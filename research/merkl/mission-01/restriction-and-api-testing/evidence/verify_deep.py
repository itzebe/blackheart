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

# sample a deep campaign and confirm it is real
d=g('/campaigns?items=100&page=400')
if d:
    c=d[0]
    print('deep campaign id:', c.get('id'))
    print('  chain      :', (c.get('chain') or {}).get('id'))
    print('  token      :', (c.get('rewardToken') or {}).get('symbol'))
    print('  start/end  :', c.get('startTimestamp'), c.get('endTimestamp'))
    print('  amount     :', c.get('amount'))
    # does it resolve directly?
    one=g(f"/campaigns/{c.get('id')}")
    print('  resolves via /campaigns/<id>:', isinstance(one,dict))

# binary search the last page
lo,hi=800,4000
while lo<hi:
    mid=(lo+hi)//2
    r=g(f'/campaigns?items=100&page={mid}')
    if isinstance(r,list) and r: lo=mid+1
    else: hi=mid
print('\nlast non-empty page ~', lo-1, '=> approx total campaigns ~', (lo-1)*100)
