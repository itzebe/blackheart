"""Bounty Medium: "incorrect data with financial implications".

Compare the API's reported `claimed` for a sample of real users against the
on-chain Distributor's authoritative `claimed(user,token).amount`.

On-chain layout (Distributor.sol): claimed[user][token] = Claim(uint208 amount, uint48 ts, bytes32 root)
so the returned word packs: [amount(208) | ts(48)] in word0, root in word1.
"""
import json, urllib.request, urllib.error, time
from eth_utils import keccak

UA = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json'}
DIST = '0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae'
RPCS = {1: 'https://ethereum-rpc.publicnode.com',
        42161: 'https://arbitrum-one-rpc.publicnode.com',
        8453: 'https://base-rpc.publicnode.com'}


def api(p):
    for _ in range(3):
        try:
            r = urllib.request.Request('https://api.merkl.xyz/v4' + p, headers=UA)
            return json.loads(urllib.request.urlopen(r, timeout=45).read())
        except urllib.error.HTTPError as e:
            if e.code in (400, 404):
                return None
            time.sleep(0.8)
        except Exception:
            time.sleep(0.8)
    return None


def rpc(m, p, url):
    b = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': m, 'params': p}).encode()
    r = urllib.request.Request(url, data=b, headers={'Content-Type': 'application/json'})
    j = json.loads(urllib.request.urlopen(r, timeout=30).read())
    return j.get('result') if 'error' not in j else None


def sel(sig):
    return '0x' + keccak(text=sig).hex()[:8]


def claimed_onchain(user, token, chain):
    data = (sel('claimed(address,address)')
            + user[2:].lower().rjust(64, '0')
            + token[2:].lower().rjust(64, '0'))
    r = rpc('eth_call', [{'to': DIST, 'data': data}, 'latest'], RPCS[chain])
    if not r or r == '0x':
        return None
    raw = r[2:]
    word0 = int(raw[0:64], 16)
    return word0                # word0 IS the uint208 amount (struct getter returns 3 words)


CASES = [(1, '0xF9a352b7C7B62a852e5C8A64A455246Dd9596461', 'BWLK'),
         (1, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', 'USDC')]

checked = mism = 0
for chain, token, sym in CASES:
    print(f'\n=== {sym} chain {chain} ===')
    users = []
    d = api(f'/rewards/token/?chainId={chain}&address={token}&items=100&page=0')
    if isinstance(d, list):
        users = [r.get('recipient') for r in d if r.get('recipient')][:10]
    print(f'  users: {len(users)}')
    for u in users:
        d = api(f'/users/{u}/rewards?chainId={chain}')
        if not isinstance(d, list):
            continue
        for row in d:
            for r in row.get('rewards', []):
                t = (r.get('token') or {})
                if (t.get('symbol') or '') != sym:
                    continue
                api_claimed = int(r.get('claimed') or 0)
                oc = claimed_onchain(u, t.get('address'), chain)
                if oc is None:
                    continue
                checked += 1
                if oc != api_claimed:
                    mism += 1
                    print(f'  MISMATCH {u}')
                    print(f'    api claimed = {api_claimed}')
                    print(f'    chain       = {oc}')
                    print(f'    delta       = {oc - api_claimed}')

print(f'\n=== RESULT === checked={checked} mismatches={mism}')
