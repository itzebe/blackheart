import json, urllib.request as U, urllib.error, time
from eth_utils import keccak
UA={'User-Agent':'Mozilla/5.0','Accept':'application/json'}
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
def sel(s): return '0x'+keccak(text=s).hex()[:8]
RPC={1:'https://ethereum-rpc.publicnode.com',8453:'https://base-rpc.publicnode.com',
     42161:'https://arbitrum-one-rpc.publicnode.com',137:'https://polygon-bor-rpc.publicnode.com'}
def call(to,data,chain):
    url=RPC.get(chain)
    if not url: return None
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_call','params':[{'to':to,'data':data},'latest']}).encode()
    try:
        r=U.Request(url,data=b,headers={'Content-Type':'application/json'})
        j=json.loads(U.urlopen(r,timeout=30).read())
        return j.get('result') if 'error' not in j else None
    except Exception: return None
def bal(tok,who,chain):
    r=call(tok,sel('balanceOf(address)')+who[2:].lower().rjust(64,'0'),chain)
    try: return int(r,16) if r and r!='0x' else None
    except: return None
def code(addr,chain):
    url=RPC.get(chain)
    if not url: return None
    b=json.dumps({'jsonrpc':'2.0','id':1,'method':'eth_getCode','params':[addr,'latest']}).encode()
    try:
        r=U.Request(url,data=b,headers={'Content-Type':'application/json'})
        j=json.loads(U.urlopen(r,timeout=30).read())
        return (len(j.get('result','0x'))-2)//2
    except: return None

CASES=[(15167418034531572536,1,'0x8EBb49dE9ec9eF4D08b2d8d4cB483f0Dd5CEE035'),
       (13863108575269652228,42161,'0x62cceb1d45268c47d1b25cdbdbdc9ee3b1fca457')]
for cid,chain,user in CASES:
    c=api(f'/campaigns/{cid}')
    p=c.get('params') or {}
    wl=[x.lower() for x in (p.get('whitelist') or [])]
    print(f'\n=== campaign {cid} chain {chain} ({(c.get("rewardToken") or {}).get("symbol")}) ===')
    print(f'  forwardingEnabled={p.get("forwardingEnabled")}  whitelist={len(wl)}')
    print(f'  user={user}')
    print(f'  user on whitelist? {user.lower() in wl}')
    for w in wl[:6]:
        cs=code(w,chain); b=bal(w,user,chain)
        print(f'   wl {w} codesize={cs} user_balance={b}')
