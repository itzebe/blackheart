"""Is any real user's claim PERMANENTLY BLOCKED right now?

Distributor._claim does:  uint256 toSend = amount - claimed[user][token].amount;
with Solidity ^0.8.17 (checked arithmetic). If the tree's amount for a user is
LOWER than the amount already recorded as claimed, this reverts with Panic(0x11)
and the user cannot claim at all.

Test: for real users, compare on-chain claimed.amount vs the API's current amount.
  claimed > amount  -> claim path reverts -> blocked
"""
import json, urllib.request, urllib.error, time
from eth_utils import keccak

UA = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json'}
DIST = '0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae'
RPCS = {1: 'https://ethereum-rpc.publicnode.com',
        42161: 'https://arbitrum-one-rpc.publicnode.com',
        8453: 'https://base-rpc.publicnode.com',
        56: 'https://bsc-rpc.publicnode.com',
        137: 'https://polygon-bor-rpc.publicnode.com'}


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


def rpc(p, url):
    b = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'eth_call', 'params': p}).encode()
    r = urllib.request.Request(url, data=b, headers={'Content-Type': 'application/json'})
    j = json.loads(urllib.request.urlopen(r, timeout=30).read())
    return j.get('result') if 'error' not in j else None


def sel(sig):
    return '0x' + keccak(text=sig).hex()[:8]


def claimed_amt(user, token, chain):
    data = (sel('claimed(address,address)')
            + user[2:].lower().rjust(64, '0')
            + token[2:].lower().rjust(64, '0'))
    r = rpc([{'to': DIST, 'data': data}, 'latest'], RPCS[chain])
    if not r or r == '0x':
        return None
    return int(r[2:66], 16)


# Broad sample: several high-volume reward tokens
TOKENS = [
    (1, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', 'USDC'),
    (1, '0xdAC17F958D2ee523a2206206994597C13D831ec7', 'USDT'),
    (42161, '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', 'USDC'),
    (8453, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', 'USDC'),
]

blocked, checked = [], 0
for chain, token, sym in TOKENS:
    users = []
    for page in range(2):
        d = api(f'/rewards/token/?chainId={chain}&address={token}&items=100&page={page}')
        if not isinstance(d, list) or not d:
            break
        users += [r.get('recipient') for r in d if r.get('recipient')]
        if len(d) < 100:
            break
    print(f'{sym} chain {chain}: {len(users)} recipients sampled')

    for u in users[:14]:
        d = api(f'/users/{u}/rewards?chainId={chain}')
        if not isinstance(d, list):
            continue
        for row in d:
            for r in row.get('rewards', []):
                t = (r.get('token') or {})
                if (t.get('symbol') or '') != sym:
                    continue
                amt = int(r.get('amount') or 0)
                oc = claimed_amt(u, t.get('address'), chain)
                if oc is None:
                    continue
                checked += 1
                if oc > amt:
                    blocked.append({'chain': chain, 'sym': sym, 'user': u,
                                    'claimed': oc, 'amount': amt,
                                    'excess': oc - amt,
                                    'token': t.get('address')})
                    print(f'  !! BLOCKED {u} claimed={oc} amount={amt} excess={oc-amt}')

print(f'\n=== RESULT === checked={checked}  blocked={len(blocked)}')
json.dump(blocked, open('/tmp/blocked_claims.json', 'w'), indent=1)
