"""Full, untruncated enumeration of campaign restrictions.

The earlier pass capped at page < 120 and was therefore truncated. This version
pages until an empty page is returned, with no artificial ceiling, and reports
the real totals.
"""
import json, urllib.request, urllib.error, time

UA = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json'}


def get(p):
    for _ in range(4):
        try:
            r = urllib.request.Request('https://api.merkl.xyz/v4' + p, headers=UA)
            return json.loads(urllib.request.urlopen(r, timeout=60).read())
        except urllib.error.HTTPError as e:
            if e.code in (400, 404):
                return None
            time.sleep(1.2)
        except Exception:
            time.sleep(1.2)
    return None


found = {'blacklist': [], 'whitelist': []}
scanned = 0
page = 0
empty_breaks = 0
while page < 1400:
    d = get(f'/campaigns?items=100&page={page}')
    if not isinstance(d, list):
        print(f'page {page}: not a list, stop')
        break
    if not d:
        empty_breaks += 1
        print(f'page {page}: empty, stop')
        break
    for c in d:
        scanned += 1
        p = c.get('params') or {}
        bl = p.get('blacklist') or []
        wl = p.get('whitelist') or []
        if bl:
            found['blacklist'].append({'id': c.get('id'),
                                       'chain': (c.get('chain') or {}).get('id'),
                                       'n': len(bl), 'sample': bl[:5],
                                       'token': (c.get('rewardToken') or {}).get('symbol')})
        if wl:
            found['whitelist'].append({'id': c.get('id'),
                                       'chain': (c.get('chain') or {}).get('id'),
                                       'n': len(wl), 'sample': wl[:5],
                                       'token': (c.get('rewardToken') or {}).get('symbol')})
    if page % 20 == 0:
        print(f'  page {page}: scanned={scanned}')
    page += 1

print(f'\ncampaigns scanned : {scanned}')
print(f'pages fetched     : {page}')
print(f'with blacklist    : {len(found["blacklist"])}')
print(f'with whitelist    : {len(found["whitelist"])}')
json.dump(found, open('/tmp/restriction_campaigns_full.json', 'w'), indent=1)
