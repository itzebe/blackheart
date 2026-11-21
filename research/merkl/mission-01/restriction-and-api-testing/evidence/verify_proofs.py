"""Verify that the Merkle proofs the public API returns actually verify against the
on-chain root, using the Distributor's exact algorithm:

  leaf  = keccak256(abi.encode(user, token, amount))
  pair  = keccak256(abi.encode(min(a,b), max(a,b)))     # sorted concatenation
  root  = walk(leaf, proof)

If the API serves proofs that do not verify, users cannot claim -> incorrect data
with financial implications (bounty Medium).
"""
import json, urllib.request, urllib.error, time
from eth_utils import keccak

UA = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json'}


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


def abi_encode_addr(a):
    return bytes.fromhex(a[2:].lower().rjust(64, '0'))


def abi_encode_uint(v):
    return int(v).to_bytes(32, 'big')


def leaf_of(user, token, amount):
    return keccak(abi_encode_addr(user) + abi_encode_addr(token) + abi_encode_uint(amount))


def walk(leaf, proof):
    cur = leaf
    for p in proof:
        sib = bytes.fromhex(p[2:])
        cur = keccak((cur + sib) if cur < sib else (sib + cur))
    return cur


# Sample recipients across several chains/tokens
SAMPLES = [
    (1, '0xF9a352b7C7B62a852e5C8A64A455246Dd9596461', 'BWLK'),
    (42161, '0x0784Dc8c8b2d970324B030DC4b4A9e8B7202ECC7', 'USDG'),
    (1, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', 'USDC'),
]

total = ok = bad = skipped = 0
failures = []

for chain, token, sym in SAMPLES:
    print(f'\n=== {sym} chain {chain} ===')
    page = 0
    users = []
    while page < 2:
        d = api(f'/rewards/token/?chainId={chain}&address={token}&items=100&page={page}')
        if not isinstance(d, list) or not d:
            break
        users += [r.get('recipient') for r in d if r.get('recipient')]
        if len(d) < 100:
            break
        page += 1
    print(f'  recipients sampled: {len(users)}')

    for u in users[:12]:
        d = api(f'/users/{u}/rewards?chainId={chain}')
        if not isinstance(d, list):
            continue
        for row in d:
            for r in row.get('rewards', []):
                t = (r.get('token') or {})
                if (t.get('symbol') or '') != sym:
                    continue
                proofs = r.get('proofs') or []
                amt = r.get('amount')
                root = r.get('root')
                if not proofs or not amt or not root:
                    skipped += 1
                    continue
                total += 1
                lf = leaf_of(u, t.get('address'), amt)
                got = walk(lf, proofs)
                if got.hex().lower() == str(root).lower()[2:]:
                    ok += 1
                else:
                    bad += 1
                    failures.append({'chain': chain, 'sym': sym, 'user': u,
                                     'amount': amt, 'expected_root': root,
                                     'computed': '0x' + got.hex()})
                    print(f'  !! MISMATCH {u} amt={amt}')
                    print(f'     api root = {root}')
                    print(f'     computed = 0x{got.hex()}')

print(f'\n=== RESULT ===')
print(f'  verified OK : {ok}/{total}')
print(f'  MISMATCH    : {bad}')
print(f'  skipped     : {skipped}')
json.dump(failures, open('/tmp/proof_failures.json', 'w'), indent=1)
