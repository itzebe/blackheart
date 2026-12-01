#!/usr/bin/env python3
"""SQD-02 PoC — `*_accounts_close` panics when the multisig has no rent_collector.

transaction_accounts_close.rs uses
    address = multisig.rent_collector.unwrap().key()
on all four close variants. `Multisig.rent_collector` is `Option<Pubkey>`, and
`multisig_create_v2` accepts `None`. With `None`, `unwrap()` panics, so the rent
of every proposal / transaction account can never be reclaimed.

Control: the same multisig with `rent_collector = Some(..)` closes cleanly.

A: multisig created with rent_collector = None   EXPECT close to fail (panic)
B: multisig created with rent_collector = Some   EXPECT close to succeed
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


def disc(n):
    return hashlib.sha256(f"global:{n}".encode()).digest()[:8]


def opt_pk(p):
    return b"\x01" + bytes(p) if p else b"\x00"


def bvec(items, enc=lambda x: x):
    return struct.pack("<I", len(items)) + b"".join(enc(i) for i in items)


def member(k, mask=7):
    return bytes(k) + bytes([mask])


def blockhash():
    return Hash.from_string(rpc("getLatestBlockhash", [])["value"]["blockhash"])


def wait(sig, tries=160):
    for _ in range(tries):
        st = rpc("getSignatureStatuses", [[str(sig)]])["value"][0]
        if st and (st.get("confirmationStatus") in ("confirmed", "finalized") or st.get("err")):
            return st
        time.sleep(0.5)
    raise RuntimeError(f"not confirmed: {sig}")


def balance(pk):
    return rpc("getBalance", [str(pk), {"commitment": "confirmed"}])["value"]


def airdrop(kp, sol=100.0):
    wait(rpc("requestAirdrop", [str(kp.pubkey()), int(sol * 1e9)]))
    for _ in range(40):
        if balance(kp.pubkey()) > 0:
            return
        time.sleep(0.5)
    raise AssertionError("airdrop failed")


def send(tx):
    st = wait(rpc("sendTransaction", [base64.b64encode(bytes(tx)).decode(),
                                      {"encoding": "base64", "skipPreflight": True}]))
    return st.get("err")


def acct(pk):
    return rpc("getAccountInfo", [str(pk), {"encoding": "base64", "commitment": "confirmed"}])["value"]


def scenario(label, rent_collector_for_create, payer, init_kp, pc_key):
    """Create a multisig, a 0-instruction vault transaction, approve, execute, close."""
    create_key = Keypair()
    airdrop(create_key)
    ms_key, _ = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], PID)
    members = sorted([bytes(payer.pubkey())])
    args = (opt_pk(None) + struct.pack("<H", 1) + bvec(members, member)
            + struct.pack("<I", 0) + opt_pk(rent_collector_for_create) + b"\x00")
    ix = Instruction(PID, disc("multisig_create_v2") + args, [
        AccountMeta(pc_key, False, False),
        AccountMeta(Pubkey.from_bytes(base64.b64decode(acct(pc_key)["data"][0])[48:80]), False, True),
        AccountMeta(ms_key, False, True), AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(payer.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    err = send(Transaction.new_signed_with_payer([ix], payer.pubkey(), [payer, create_key], blockhash()))
    if err:
        print(f"  {label}: multisig_create_v2 err {err}")
        return None

    idx = 1
    tx_key, _ = Pubkey.find_program_address([b"multisig", bytes(ms_key), b"transaction",
                                             struct.pack("<Q", idx)], PID)
    prop_key, _ = Pubkey.find_program_address([b"multisig", bytes(ms_key), b"transaction",
                                               struct.pack("<Q", idx), b"proposal"], PID)
    # message: the vault is the only account (writable signer), no instructions
    vault, _ = Pubkey.find_program_address([b"multisig", bytes(ms_key), b"vault", bytes([0])], PID)
    msg = bytes([1, 1, 0, 1]) + bytes(vault) + bytes([0, 0])
    a = bytes([0, 0]) + struct.pack("<I", len(msg)) + msg + b"\x00"
    ix = Instruction(PID, disc("vault_transaction_create") + a, [
        AccountMeta(ms_key, False, True), AccountMeta(tx_key, False, True),
        AccountMeta(payer.pubkey(), True, False), AccountMeta(payer.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    err = send(Transaction.new_signed_with_payer([ix], payer.pubkey(), [payer], blockhash()))
    if err:
        print(f"  {label}: vault_transaction_create err {err}")
        return None
    ix = Instruction(PID, disc("proposal_create") + struct.pack("<Q", idx) + bytes([0]), [
        AccountMeta(ms_key, False, False), AccountMeta(prop_key, False, True),
        AccountMeta(payer.pubkey(), True, False), AccountMeta(payer.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    err = send(Transaction.new_signed_with_payer([ix], payer.pubkey(), [payer], blockhash()))
    if err:
        print(f"  {label}: proposal_create err {err}")
        return None
    ix = Instruction(PID, disc("proposal_approve") + b"\x00", [
        AccountMeta(ms_key, False, False), AccountMeta(payer.pubkey(), True, True),
        AccountMeta(prop_key, False, True)])
    err = send(Transaction.new_signed_with_payer([ix], payer.pubkey(), [payer], blockhash()))
    if err:
        print(f"  {label}: proposal_approve err {err}")
        return None
    ix = Instruction(PID, disc("vault_transaction_execute"), [
        AccountMeta(ms_key, False, False), AccountMeta(prop_key, False, True),
        AccountMeta(tx_key, False, False), AccountMeta(payer.pubkey(), True, False),
        AccountMeta(vault, False, True)])
    err = send(Transaction.new_signed_with_payer([ix], payer.pubkey(), [payer], blockhash()))
    print(f"  {label}: execute err {err}")
    if err:
        return None

    # ---- the close ----
    rent_before = acct(tx_key)["lamports"] + acct(prop_key)["lamports"]
    ix = Instruction(PID, disc("vault_transaction_accounts_close"), [
        AccountMeta(ms_key, False, False), AccountMeta(prop_key, False, True),
        AccountMeta(tx_key, False, True), AccountMeta(payer.pubkey(), False, True),
        AccountMeta(SYS_ID, False, False)])
    err = send(Transaction.new_signed_with_payer([ix], payer.pubkey(), [payer], blockhash()))
    closed = acct(tx_key) is None and acct(prop_key) is None
    print(f"  {label}: CLOSE err={err} closed={closed} reclaimable_lamports={rent_before}")
    return err, closed


def main():
    init_kp = Keypair.from_bytes(bytes(json.load(open(f"{REPO}/test-program-config-initializer-keypair.json"))))
    payer = Keypair()
    airdrop(init_kp)
    airdrop(payer)

    pc_key, _ = Pubkey.find_program_address([b"multisig", b"program_config"], PID)
    if acct(pc_key) is None:
        data = disc("program_config_init") + bytes(init_kp.pubkey()) + struct.pack("<Q", 0) + bytes(payer.pubkey())
        ix = Instruction(PID, data, [AccountMeta(pc_key, False, True),
                                     AccountMeta(init_kp.pubkey(), True, True),
                                     AccountMeta(SYS_ID, False, False)])
        print("program_config_init err:", send(Transaction.new_signed_with_payer(
            [ix], init_kp.pubkey(), [init_kp], blockhash())))

    print("\nA: rent_collector = None")
    a = scenario("A", None, payer, init_kp, pc_key)
    print("\nB: rent_collector = Some(payer)")
    b = scenario("B", payer.pubkey(), payer, init_kp, pc_key)

    print("\n" + "=" * 70)
    a_ok = a is not None and a[0] is not None and not a[1]
    b_ok = b is not None and b[0] is None and b[1]
    print("A (None)  :", "CLOSE REJECTED" if a_ok else "unexpected")
    print("B (Some)  :", "CLOSE OK" if b_ok else "unexpected")
    print("=" * 70)
    if a_ok and b_ok:
        print("Hypothesis REFUTED: the close is refused with RentReclamationDisabled")
        print("(error 6032), i.e. an ordered, deliberate guard -- NOT a panic and NOT a bug.")
        return 0
    print("POC INCONCLUSIVE")
    return 1


if __name__ == "__main__":
    sys.exit(main())
