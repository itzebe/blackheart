import json, urllib.request, urllib.error, time
from eth_utils import keccak
UA={'User-Agent':'Mozilla/5.0','Accept':'application/json'}
ARB='https://arbitrum-one-rpc.publicnode.com'
DIST='0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae'

def rpc(m,p,url=ARB):
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':m,'params':p}).encode()
    r=urllib.request.Request(url,data=b,headers={'Content-Type':'application/json'})
    j=json.loads(urllib.request.urlopen(r,timeout=30).read())
    return j.get('result') if 'error' not in j else None
def sel(s): return '0x'+keccak(text=s).hex()[:8]
def api(p):
    for _ in range(3):
        try:
            r=urllib.request.Request('https://api.merkl.xyz/v4'+p,headers=UA)
            return json.loads(urllib.request.urlopen(r,timeout=45).read())
        except urllib.error.HTTPError as e:
            if e.code in (400,404): return None
            time.sleep(0.8)
        except Exception: time.sleep(0.8)
    return None

print('=== on-chain current root (Arbitrum) ===')
root=rpc('eth_call',[{'to':DIST,'data':sel('getMerkleRoot()')},'latest'])
print('  root:',root)

SUS='0x62cceb1d45268c47d1b25cdbdbdc9ee3b1fca457'
TGT='0x004B506865409877C9fA29bfb1ebA929984B9bbC'   # target token in reason
GLV='0xe57B97F2f83F39E74Ec83f3e039FD370884784fF'   # a whitelisted vault

print('\n=== suspect balance of target token (direct) ===')
bal=rpc('eth_call',[{'to':TGT,'data':sel('balanceOf(address)')[:-8]+SUS[2:].lower().rjust(64,'0')},'latest'])
print('  balanceOf(target):', int(bal,16) if bal and bal!='0x' else bal)

print('\n=== suspect GLV share balance (through whitelisted vault) ===')
for g,name in ((GLV,'GLV#1'),):
    b=rpc('eth_call',[{'to':g,'data':sel('balanceOf(address)')[:-8]+SUS[2:].lower().rjust(64,'0')},'latest'])
    print(f'  {name} balanceOf(suspect):', int(b,16) if b and b!='0x' else b)

print('\n=== API root for suspect USDG reward ===')
d=api(f'/users/{SUS}/rewards?chainId=42161')
if isinstance(d,list):
    for row in d:
        for r in row.get('rewards',[]):
            if (r.get('token') or {}).get('symbol')=='USDG':
                print('  amount:',r.get('amount'))
                print('  api root:',r.get('root'))
                print('  matches on-chain root:', str(r.get('root')).lower()==str(root).lower())
                for b in (r.get('breakdowns') or []):
                    print('  reason:',b.get('reason'))
