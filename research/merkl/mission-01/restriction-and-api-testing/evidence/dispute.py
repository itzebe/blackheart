import json, urllib.request as U
from eth_utils import keccak
RPC='https://ethereum-rpc.publicnode.com'
DIST='0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae'
def call(to,data):
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_call','params':[{'to':to,'data':data},'latest']}).encode()
    r=U.Request(RPC,data=b,headers={'Content-Type':'application/json'})
    j=json.loads(U.urlopen(r,timeout=30).read())
    return j.get('result') if 'error' not in j else ('ERR:'+str(j.get('error'))[:60])
def sel(s): return '0x'+keccak(text=s).hex()[:8]
print('=== live Distributor dispute config (Ethereum) ===')
for sig in ['disputeAmount()','disputeToken()','disputer()','disputePeriod()','endOfDisputePeriod()','epochDuration()','getEpochDuration()','getMerkleRoot()']:
    print(f'  {sig:<24}', call(DIST,sel(sig)))
