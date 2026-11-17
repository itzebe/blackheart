"""Minimal read-only JSON-RPC helper (public endpoints only). No transactions, no keys."""
import json, subprocess, sys, time

def rpc(url, method, params, retries=3):
    body = json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params})
    last = None
    for _ in range(retries):
        out = subprocess.run(["curl","-s","--max-time","45","-X","POST",url,
                              "-H","content-type: application/json","--data",body],
                             capture_output=True, text=True).stdout
        try:
            j = json.loads(out)
            if "result" in j: return j["result"]
            last = j.get("error")
        except Exception as e:
            last = f"parse:{out[:120]}"
        time.sleep(1)
    raise RuntimeError(f"{method} failed on {url}: {last}")

RPC = {
 1:     "https://ethereum-rpc.publicnode.com",
 10:    "https://optimism-rpc.publicnode.com",
 130:   "https://unichain-rpc.publicnode.com",
 137:   "https://polygon-bor-rpc.publicnode.com",
 8453:  "https://base-rpc.publicnode.com",
 42161: "https://arbitrum-one-rpc.publicnode.com",
 43114: "https://avalanche-c-chain-rpc.publicnode.com",
 59144: "https://linea-rpc.publicnode.com",
}
def call(chain, to, data):
    return rpc(RPC[chain], "eth_call", [{"to":to,"data":data},"latest"])
def code(chain, addr, block="latest"):
    return rpc(RPC[chain], "eth_getCode", [addr, block])
def logs(chain, params):
    return rpc(RPC[chain], "eth_getLogs", [params])
def block(chain, which="latest"):
    return rpc(RPC[chain], "eth_getBlockByNumber", [which, False])
def tx(chain, h): return rpc(RPC[chain], "eth_getTransactionByHash", [h])
def receipt(chain, h): return rpc(RPC[chain], "eth_getTransactionReceipt", [h])

def sel(sig):  # 4-byte selector
    import hashlib
    k = hashlib.sha3_256  # placeholder; use keccak via eth-hash? fallback below
    raise SystemExit("use keccak")
