#!/usr/bin/env python3
"""Squads v4 — config-action ("settings") abuse suite.

Would-be primitives, all reachable once a config transaction is approved:
  C1  set threshold to 0            -> if accepted, one member alone controls the vault
  C2  remove a member without lowering the threshold
                                   -> if accepted, threshold > voters, no proposal can
                                      ever pass again (permanent freeze)
  C3  valid consensus change [ChangeThreshold(1), RemoveMember(B)]
  C4  the removed member acting after removal
"""
import base64
import hashlib
import json
import os
import struct
import sys
import time
import urllib.request

from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID
from solders.transaction import Transaction

RPC = "http://127.0.0.1:8899"
PID = Pubkey.from_string("GyhGAqjokLwF9UXdQ2dR5Zwiup242j4mX4J1tSMKyAmD")
REPO = os.environ.get("SQUADS_V4", "/workspace/reviews/v4")
_id = 0


def rpc(method, params):
    global _id
    _id += 1
    req = urllib.request.Request(
        RPC, data=json.dumps({"jsonrpc": "2.0", "id": _id, "method": method,
                              "params": params}).encode(),
        headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def wait(sig, tries=160):
    for _ in range(tries):
        st = rpc("getSignatureStatuses", [[str(sig)]])["value"][0]
        if st and (st.get("confirmationStatus") in ("confirmed", "finalized") or st.get("err")):
            return st
        time.sleep(0.5)
    raise RuntimeError(f"not confirmed: {sig}")


def send(tx):
    raw = base64.b64encode(bytes(tx)).decode()
    err = wait(rpc("sendTransaction", [raw, {"encoding": "base64", "skipPreflight": True}])).get("err")
    if err:
        sim = rpc("simulateTransaction", [raw, {"encoding": "base64", "sigVerify": False,
                                                "replaceRecentBlockhash": True,
                                                "commitment": "confirmed"}])["value"]
        for line in (sim.get("logs") or []):
            if "Error Code" in line:
                print("      \u21b3", line.split("Program log: ")[-1][:200])
    return err


def disc(n):
    return hashlib.sha256(f"global:{n}".encode()).digest()[:8]


def opt_pk(p):
    return b"\x01" + bytes(p) if p else b"\x00"


def bvec(items, enc=lambda x: x):
    return struct.pack("<I", len(items)) + b"".join(enc(i) for i in items)


def member(k, mask=7):
    return bytes(k) + bytes([mask])


def bh():
    return Hash.from_string(rpc("getLatestBlockhash", [])["value"]["blockhash"])


def acct(pk):
    return rpc("getAccountInfo", [str(pk), {"encoding": "base64", "commitment": "confirmed"}])["value"]


def balance(pk):
    return rpc("getBalance", [str(pk), {"commitment": "confirmed"}])["value"]


def airdrop(kp):
    wait(rpc("requestAirdrop", [str(kp.pubkey()), 100_000_000_000]))
    for _ in range(40):
        if balance(kp.pubkey()) > 0:
            return
        time.sleep(0.5)
    raise AssertionError("airdrop failed")


def tx_of(ixs, payer, signers):
    return Transaction.new_signed_with_payer(ixs, payer.pubkey(), signers, bh())


def pda(seeds):
    return Pubkey.find_program_address(seeds, PID)[0]


def read_multisig(ms):
    d = base64.b64decode(acct(ms)["data"][0])
    i = 8 + 32 + 32                      # discriminator, create_key, config_authority
    threshold = struct.unpack("<H", d[i:i + 2])[0]
    i += 2 + 4 + 8 + 8                   # time_lock, transaction_index, stale_transaction_index
    if d[i] == 1:
        i += 32
    i += 1 + 1                           # rent_collector option tag, bump
    n = struct.unpack("<I", d[i:i + 4])[0]
    i += 4
    members = []
    for _ in range(n):
        members.append((str(Pubkey.from_bytes(d[i:i + 32])), d[i + 32]))
        i += 33
    return {"threshold": threshold, "members": members}


def main():
    init_kp = Keypair.from_bytes(bytes(json.load(open(f"{REPO}/test-program-config-initializer-keypair.json"))))
    a, b, key = Keypair(), Keypair(), Keypair()
    for kp in (a, b, key, init_kp):
        airdrop(kp)
    print("solana-core:", rpc("getVersion", []).get("solana-core"))

    pc_key = pda([b"multisig", b"program_config"])
    if acct(pc_key) is None:
        data = disc("program_config_init") + bytes(init_kp.pubkey()) + struct.pack("<Q", 0) + bytes(a.pubkey())
        ix = Instruction(PID, data, [AccountMeta(pc_key, False, True),
                                     AccountMeta(init_kp.pubkey(), True, True),
                                     AccountMeta(SYS_ID, False, False)])
        print("program_config_init err:", send(tx_of([ix], init_kp, [init_kp])))
    pc = base64.b64decode(acct(pc_key)["data"][0])
    treasury = Pubkey.from_bytes(pc[48:80])

    ms = pda([b"multisig", b"multisig", bytes(key.pubkey())])
    args = (opt_pk(None) + struct.pack("<H", 2)
            + bvec(sorted([bytes(a.pubkey()), bytes(b.pubkey())]), member)
            + struct.pack("<I", 0) + opt_pk(None) + b"\x00")
    ix = Instruction(PID, disc("multisig_create_v2") + args, [
        AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms, False, True), AccountMeta(key.pubkey(), True, False),
        AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    print("multisig_create_v2 err:", send(tx_of([ix], a, [a, key])))
    print("  state:", read_multisig(ms))

    txn_index = 0

    def run_config(label, actions, expect_err):
        nonlocal txn_index
        txn_index += 1
        idx = txn_index
        txn = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", idx)])
        prop = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", idx), b"proposal"])
        err = send(tx_of([Instruction(PID, disc("config_transaction_create")
                                     + bvec(actions) + b"\x00", [
                        AccountMeta(ms, False, True), AccountMeta(txn, False, True),
                        AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
                        AccountMeta(SYS_ID, False, False)])], a, [a]))
        if err:
            print(f"  {label}: create err {err}")
            return err
        err = send(tx_of([Instruction(PID, disc("proposal_create")
                                     + struct.pack("<Q", idx) + bytes([0]), [
                        AccountMeta(ms, False, False), AccountMeta(prop, False, True),
                        AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
                        AccountMeta(SYS_ID, False, False)])], a, [a]))
        if err:
            print(f"  {label}: proposal err {err}")
            return err
        for who in (a, b):
            send(tx_of([Instruction(PID, disc("proposal_approve") + b"\x00", [
                AccountMeta(ms, False, False), AccountMeta(who.pubkey(), True, True),
                AccountMeta(prop, False, True)])], who, [who]))
        print(f"  {label}: executing ->", end=" ")
        err = send(tx_of([Instruction(PID, disc("config_transaction_execute"), [
            AccountMeta(ms, False, True), AccountMeta(a.pubkey(), True, False),
            AccountMeta(prop, False, True), AccountMeta(txn, False, False),
            AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])], a, [a]))
        print(err)
        ok = (err is not None) == expect_err
        print(f"  {label}: {'AS EXPECTED' if ok else '**UNEXPECTED**'}")
        return err

    print("\nC1 — ChangeThreshold(0)")
    run_config("C1 threshold=0", [bytes([2]) + struct.pack("<H", 0)], True)
    print("  state after:", read_multisig(ms))

    print("\nC2 — RemoveMember(B) without lowering threshold (would brick voting)")
    run_config("C2 remove-only", [bytes([1]) + bytes(b.pubkey())], True)
    print("  state after:", read_multisig(ms))

    print("\nC3 — valid change [ChangeThreshold(1), RemoveMember(B)]")
    run_config("C3 valid change",
               [bytes([2]) + struct.pack("<H", 1), bytes([1]) + bytes(b.pubkey())], False)
    print("  state after:", read_multisig(ms))

    print("\nC4 — removed member B acts afterwards")
    idx = txn_index + 1
    txn = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", idx)])
    ix = Instruction(PID, disc("config_transaction_create")
                     + bvec([bytes([3]) + struct.pack("<I", 0)]) + b"\x00", [
        AccountMeta(ms, False, True), AccountMeta(txn, False, True),
        AccountMeta(b.pubkey(), True, False), AccountMeta(b.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    err = send(tx_of([ix], b, [b]))
    print(f"  C4 removed member creates config tx: {err}  "
          f"{'AS EXPECTED' if err else '**UNEXPECTED**'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
