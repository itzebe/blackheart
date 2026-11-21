import json, urllib.request as U
from eth_utils import keccak
RPC='https://ethereum-rpc.publicnode.com'
def call(to,data):
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_call','params':[{'to':to,'data':data},'latest']}).encode()
    r=U.Request(RPC,data=b,headers={'Content-Type':'application/json'})
    j=json.loads(U.urlopen(r,timeout=30).read())
    return j.get('result') if 'error' not in j else None
def sel(s): return '0x'+keccak(text=s).hex()[:8]
def bal(tok,who):
    r=call(tok,sel('balanceOf(address)')+who[2:].lower().rjust(64,'0'))
    try: return int(r,16) if r and r!='0x' else None
    except: return None
def strp(r):
    if not r or r=='0x' or len(r)<130: return None
    raw=bytes.fromhex(r[2:]); ln=int.from_bytes(raw[32:64],'big')
    return raw[64:64+ln].decode('utf-8','ignore') if ln<200 else None
WL='0x32a6268f9ba3642dda7892add74f1d34469a4259'
USER='0x8EBb49dE9ec9eF4D08b2d8d4cB483f0Dd5CEE035'
AETH='0x98A878b1Cd98131B271883B390f68D2c37ec92c4'  # guessed; will probe
print('=== whitelisted 0x32a6... ===')
for sig,n in (('name()','name'),('symbol()','symbol'),('asset()','asset'),
              ('UNDERLYING_ASSET_ADDRESS()','underlying'),('POOL()','pool'),
              ('decimals()','decimals'),('totalSupply()','totalSupply')):
    r=call(WL,sel(sig)); v=strp(r)
    print(f'  {n:<12}:', v if v else (r[:70] if r else None))
print('\n=== does user hold the whitelisted contract? ===')
print('  balance:', bal(WL,USER))
