import json, urllib.request, urllib.error, time, collections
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

ids=[]; sizes=[]
for page in range(0,26):
    d=g(f'/campaigns?items=100&page={page}')
    if not isinstance(d,list) or not d:
        print('stop at page',page); break
    sizes.append(len(d))
    ids += [str(c.get('id')) for c in d]

print('page sizes:',sizes)
print('records fetched :',len(ids))
print('unique ids      :',len(set(ids)))
print('duplicates      :',len(ids)-len(set(ids)))
cnt=collections.Counter(ids)
print('most repeated   :',cnt.most_common(3))

# Is the ORDER stable? fetch page 0 twice with a gap
a=[str(c.get('id')) for c in (g('/campaigns?items=100&page=0') or [])]
time.sleep(5)
b=[str(c.get('id')) for c in (g('/campaigns?items=100&page=0') or [])]
print('page0 stable across 5s :', a==b, '| overlap', len(set(a)&set(b)),'/',len(a))
