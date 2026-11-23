#!/usr/bin/env python3
"""Poll contest platforms for an ACTIVE Solidity contest. Prints a report; exit 0 if one is open.
C4/Sherlock are server-rendered (parseable); Cantina/Codehawks are JS/rate-limited (best-effort)."""
import json, re, ssl, sys, urllib.request
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/121.0 Safari/537.36"}

def get(u):
    try:
        r = urllib.request.Request(u, headers=UA)
        with urllib.request.urlopen(r, timeout=20, context=ctx) as resp:
            return resp.read(400000).decode("utf-8", "ignore")
    except Exception as e:
        return ""

def c4():
    h = get("https://code4rena.com/contests")
    m = re.search(r'\\"Active\\":\[(.*?)\]', h, re.S)
    return bool(m and m.group(1).strip()), "code4rena"

def sherlock():
    h = get("https://audits.sherlock.xyz/contests")
    m = re.search(r'(\d+)\s*Active', h)
    return bool(m and int(m.group(1)) > 0), "sherlock"

def main():
    out, active = [], False
    for fn in (c4, sherlock):
        try:
            ok, name = fn()
        except Exception:
            ok, name = False, fn.__name__
        out.append(f"{name}: {'ACTIVE' if ok else 'none'}")
        active = active or ok
    print("; ".join(out))
    return 0 if active else 1

if __name__ == "__main__":
    sys.exit(main())
