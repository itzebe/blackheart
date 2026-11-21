"""Snapshot consistency (scope E): does each chain's on-chain Merkle root equal the
root the API advertises? A divergence means users are shown rewards they cannot
claim, or can claim amounts the API never showed.
"""
import json, urllib.request as U, urllib.error, time
from eth_utils import keccak
UA={'User-Agent':'Mozilla/5.0','Accept':'application/json'}
RPCS={1:'https://ethereum-rpc.publicnode.com',42161:'https://arbitrum-one-rpc.publicnode.com',
 8453:'https://base-rpc.publicnode.com',137:'https://polygon-bor-rpc.publicnode.com',
 10:'https://optimism-rpc.publicnode.com',56:'https://bsc-rpc.publicnode.com',
 43114:'https://avalanche-c-chain-rpc.publicnode.com',100:'https://gnosis-rpc.publicnode.com'}
DIST={1:'0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae'}
def sel(s): return '0x'+keccak(text=s).hex()[:8]
def rpc(url,method,params):
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params}).encode()
    r=U.Request(url,data=b,headers={'Content-Type':'application/json'})
    j=json.loads(U.urlopen(r,timeout=30).read())
    return j.get('result')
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

# Discover the Distributor address per chain from a live campaign's distributor field
print('=== on-chain root vs API root, per chain ===')
for chain,url in RPCS.items():
    d=api(f'/campaigns?items=20&page=0&chainId={chain}')
    if not isinstance(d,list) or not d:
        print(f'  chain {chain}: no campaigns'); continue
    c=d[0]
    dist=c.get('distributor')
    root_api=c.get('merkleRoot')
    if not dist or not root_api:
        print(f'  chain {chain}: campaign lacks distributor/merkleRoot'); continue
    cs=rpc(url,'eth_getCode',[dist,'latest'])
    size=(len(cs)-2)//2 if cs else 0
    try:
        onchain=rpc(url,'eth_call',[{'to':dist,'data':sel('getMerkleRoot()')},'latest'])
    except Exception as e:
        onchain='ERR'
    match = (onchain or '').lower()==root_api.lower() if onchain else None
    print(f'  chain {chain:>6} dist={dist} code={size:>4} api={root_api[:18]}.. chain={str(onchain)[:18]}.. match={match}')
