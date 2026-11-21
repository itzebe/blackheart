"""API accounting invariants. Merkl Medium covers "incorrect data with financial
implications", so an aggregate that disagrees with its own components is in scope.

Invariants tested per (user, token) reward row:
  I1  amount == sum(breakdowns[].amount)
  I2  amount == claimed + pending        (when pending is meaningful)
  I3  no duplicate breakdown campaignId+reason pair (double counting)
  I4  claimed <= amount                  (else the on-chain claim underflows)
"""
import json, urllib.request, urllib.error, time

UA = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json'}


def api(p):
    for _ in range(3):
        try:
            r = urllib.request.Request('https://api.merkl.xyz/v4' + p, headers=UA)
            return json.loads(urllib.request.urlopen(r, timeout=45).read())
        except urllib.error.HTTPError as e:
            if e.code in (400, 404):
                return None
            time.sleep(0.6)
        except Exception:
            time.sleep(0.6)
    return None


TOKENS = [
    (1, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', 'USDC'),
    (1, '0xdAC17F958D2ee523a2206206994597C13D831ec7', 'USDT'),
    (42161, '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', 'USDC'),
    (8453, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', 'USDC'),
    (137, '0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174', 'USDC'),
]

users_all = []
for chain, token, sym in TOKENS:
    for page in range(2):
        d = api(f'/rewards/token/?chainId={chain}&address={token}&items=100&page={page}')
        if not isinstance(d, list) or not d:
            break
        users_all += [(chain, sym, r.get('recipient')) for r in d if r.get('recipient')]
        if len(d) < 100:
            break
print(f'collected {len(users_all)} (chain,user) pairs')

rows = i1_bad = i2_bad = i3_bad = i4_bad = 0
examples = []
for chain, sym, u in users_all[:150]:
    d = api(f'/users/{u}/rewards?chainId={chain}')
    if not isinstance(d, list):
        continue
    for row in d:
        for r in row.get('rewards', []):
            bds = r.get('breakdowns') or []
            if not bds:
                continue
            rows += 1
            amt = int(r.get('amount') or 0)
            s = sum(int(b.get('amount') or 0) for b in bds)
            claimed = int(r.get('claimed') or 0)
            pending = int(r.get('pending') or 0)

            if amt != s:
                i1_bad += 1
                if len(examples) < 8:
                    examples.append(('I1', sym, u, amt, s, amt - s))
            if pending != 0 and amt != claimed + pending:
                i2_bad += 1
                if len(examples) < 8:
                    examples.append(('I2', sym, u, amt, claimed + pending, amt - claimed - pending))
            keys = [(str(b.get('campaignId') or '').lower(), str(b.get('reason') or '')) for b in bds]
            if len(keys) != len(set(keys)):
                i3_bad += 1
                if len(examples) < 8:
                    examples.append(('I3', sym, u, len(keys), len(set(keys)), 0))
            if claimed > amt:
                i4_bad += 1
                if len(examples) < 8:
                    examples.append(('I4', sym, u, claimed, amt, claimed - amt))

print(f'\nrows examined : {rows}')
print(f'  I1 amount != sum(breakdowns) : {i1_bad}')
print(f'  I2 amount != claimed+pending : {i2_bad}')
print(f'  I3 duplicate breakdowns      : {i3_bad}')
print(f'  I4 claimed > amount          : {i4_bad}')
for e in examples:
    print('   ', e)
json.dump({'rows': rows, 'I1': i1_bad, 'I2': i2_bad, 'I3': i3_bad, 'I4': i4_bad,
           'examples': examples}, open('/tmp/invariants.json', 'w'), indent=1)
