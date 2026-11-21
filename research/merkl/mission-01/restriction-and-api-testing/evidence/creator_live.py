import json, urllib.request as U
from eth_utils import keccak
RPCS=['https://ethereum-rpc.publicnode.com','https://arbitrum-one-rpc.publicnode.com','https://base-rpc.publicnode.com']
def sel(s): return '0x'+keccak(text=s).hex()[:8]
def call(url,to,data):
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_call','params':[{'to':to,'data':data},'latest']}).encode()
    try:
        r=U.Request(url,data=b,headers={'Content-Type':'application/json'})
        j=json.loads(U.urlopen(r,timeout=30).read())
        return j.get('result') if 'error' not in j else None
    except Exception: return None
def code(url,a):
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_getCode','params':[a,'latest']}).encode()
    try:
        r=U.Request(url,data=b,headers={'Content-Type':'application/json'})
        j=json.loads(U.urlopen(r,timeout=30).read())
        return (len(j.get('result','0x'))-2)//2
    except Exception: return 0
CANDS=['0x8BB4C975Ff3c250e0ceAe63B056b04d0ef362190','0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae']
for url in RPCS:
    print('===',url.split('//')[1].split('.')[0],'===')
    for a in CANDS:
        print(f'  {a} code={code(url,a)}')
        if code(url,a):
            for sig in ['messageHash()','CHAIN_ID()','distributor()','feeRecipient()','defaultFees()']:
                v=call(url,a,sel(sig))
                if v: print(f'      {sig:<18} {v[:66]}')
