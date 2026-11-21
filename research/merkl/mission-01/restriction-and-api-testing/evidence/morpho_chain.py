import json, urllib.request as U
from eth_utils import keccak
RPC='https://polygon-bor-rpc.publicnode.com'
def call(to,data):
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_call','params':[{'to':to,'data':data},'latest']}).encode()
    r=U.Request(RPC,data=b,headers={'Content-Type':'application/json'})
    j=json.loads(U.urlopen(r,timeout=30).read())
    return j.get('result') if 'error' not in j else None
def sel(s): return '0x'+keccak(text=s).hex()[:8]
def bal(tok,who):
    r=call(tok,sel('balanceOf(address)')+who[2:].lower().rjust(64,'0'))
    return int(r,16) if r and r!='0x' else None

WL='0x1bf0c2541f820e775182832f06c0b7fc27a25f67'   # whitelisted
CHILD='0x922c843349e3Bd9e4C3572171DfCa5e08836151F' # in reason (Feather frxUSD)
SUS='0x6e74053a3798e0fC9a9775F7995316b27f21c4D2'

print('suspect balance in WHITELISTED vault  :', bal(WL,SUS))
print('suspect balance in CHILD vault        :', bal(CHILD,SUS))
print('child holds WHITELISTED shares?       :', bal(WL,CHILD))
print('whitelisted holds CHILD shares?       :', bal(CHILD,WL))
for sig,n in (('asset()','asset'),('underlying()','underlying'),('totalAssets()','totalAssets'),('name()','name')):
    print(f'  {n:<12} on child:', call(CHILD,sel(sig)))
