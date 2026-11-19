#!/usr/bin/env python3
"""Compare function selectors present in deployed runtime bytecode vs local artifacts."""
import json, re, subprocess, sys, os

CAST = os.path.expanduser("~/.foundry/bin/cast")
RPC = "https://mainnet.megaeth.com/rpc"
SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"


def code(addr):
    out = subprocess.run([CAST, "code", addr, "-r", RPC],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(out.stderr)
    return out.stdout.strip()


def impl_of(proxy):
    out = subprocess.run([CAST, "storage", proxy, SLOT, "-r", RPC],
                         capture_output=True, text=True)
    return "0x" + out.stdout.strip()[-40:]


def push4s(hexstr):
    """All PUSH4 immediates in the runtime code."""
    b = bytes.fromhex(hexstr[2:])
    res = set()
    i = 0
    while i < len(b):
        op = b[i]
        if 0x60 <= op <= 0x7f:
            n = op - 0x5f
            if op == 0x63:
                res.add(b[i + 1:i + 5].hex())
            i += 1 + n
        else:
            i += 1
    return res


def abi_selectors(path):
    a = json.load(open(path))
    sel = {}
    for e in a["abi"]:
        if e.get("type") == "function":
            sig = e["name"] + "(" + ",".join(i["type"] for i in e["inputs"]) + ")"
            out = subprocess.run([CAST, "sig", sig], capture_output=True, text=True)
            if out.returncode == 0:
                sel[out.stdout.strip()[:10]] = sig
    return sel


def main():
    proxy, art = sys.argv[1], sys.argv[2]
    impl = impl_of(proxy)
    live = code(impl)
    print(f"proxy {proxy}\nimpl  {impl}\nlive bytes {(len(live)-2)//2}")
    artjson = json.load(open(art))
    local = artjson["deployedBytecode"]["object"]
    print(f"local bytes {(len(local)-2)//2}")
    lp, ap = push4s(live), push4s(local)
    sels = abi_selectors(art)
    only_live = lp - ap
    only_local = ap - lp
    print(f"\nPUSH4 only in DEPLOYED ({len(only_live)}):")
    for s in sorted(only_live):
        print("  ", s, sels.get(s, ""))
    print(f"\nPUSH4 only in LOCAL ({len(only_local)}):")
    for s in sorted(only_local):
        print("  ", s, sels.get(s, ""))


main()
