import sys, json, time
sys.path.insert(0,'.')
from rpc import rpc, RPC, logs, block

FACTORY='0x9f62dcc4b939485911c4f9b24bdca4324d6b97d1'
TOPIC0='0x9c979a3748533af16fa2fdc71f3fa68c416f08fb18100ed15bb1fd8b58267ec5'  # CounterfactualDeployed(address,bytes32)
DEPLOY_BLOCK=25282754

def get_all(chain, addr, topic0, from_block, chunk=9000):
    latest = int(block(chain)['number'],16)
    out=[]
    start=from_block
    while start<=latest:
        end=min(start+chunk-1, latest)
        try:
            r=logs(chain, {"address":addr,"topics":[topic0],"fromBlock":hex(start),"toBlock":hex(end)})
            out.extend(r)
        except Exception as e:
            # shrink on failure
            if end>start:
                mid=(start+end)//2
                for (a,b) in [(start,mid),(mid+1,end)]:
                    try: out.extend(logs(chain, {"address":addr,"topics":[topic0],"fromBlock":hex(a),"toBlock":hex(b)}))
                    except Exception as e2: print("skip",a,b,e2)
            else:
                print("skip single",start,e)
        start=end+1
        time.sleep(0.1)
    return out

if __name__=="__main__":
    chain=int(sys.argv[1]) if len(sys.argv)>1 else 1
    evs=get_all(chain, FACTORY, TOPIC0, DEPLOY_BLOCK)
    print(f"chain {chain}: {len(evs)} CounterfactualDeployed events")
    rows=[]
    for e in evs:
        proxy='0x'+e['topics'][1][-40:]
        initial_root=e['topics'][2]
        rows.append((int(e['blockNumber'],16), proxy, initial_root, e['transactionHash']))
    rows.sort()
    for r in rows[:50]:
        print(r[0], r[1], r[2][:18]+'...', r[3])
    if len(rows)>50: print('...', len(rows)-50, 'more')
    json.dump([{"block":r[0],"proxy":r[1],"initialRoot":r[2],"tx":r[3]} for r in rows],
              open(f'clones-chain{chain}.json','w'), indent=1)
