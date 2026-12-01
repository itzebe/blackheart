#!/usr/bin/env python3
"""SQD-01 PoC — Squads v4 `transaction_buffer_close` closes to a read-only account.

Program: Squads v4 built with `--features testing` and loaded at
GyhGAqjokLwF9UXdQ2dR5Zwiup242j4mX4J1tSMKyAmD on a local validator.

Case A: creator != fee payer -> the IDL-built instruction marks `creator`
        read-only; Anchor credits the buffer lamports to it; the runtime
        rejects the lamport change (ReadonlyLamportChange).
Case B: creator == fee payer -> `creator` is writable, close succeeds.

Exit 0 only if A fails with a read-only lamport error and B succeeds.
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
PID = Pubkey.from_string("GyhGAqjokLwF9UXdQ2dR5Zwiup242j4mX4J1tSMKyAmD")  # cfg(feature="testing")
REPO = os.environ.get("SQUADS_V4", "/workspace/reviews/v4")

_id = 0


def rpc(method, params):
    global _id
    _id += 1
    req = urllib.request.Request(
        RPC,
        data=json.dumps({"jsonrpc": "2.0", "id": _id, "method": method, "params": params}).encode(),
        headers={"content-type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def disc(name: str) -> bytes:
    return hashlib.sha256(f"global:{name}".encode()).digest()[:8]


def opt_pk(p):
    return b"\x01" + bytes(p) if p else b"\x00"


def vec(items, enc=lambda x: x):
    return struct.pack("<I", len(items)) + b"".join(enc(i) for i in items)


def member(key, mask=7):
    return bytes(key) + bytes([mask])


def blockhash():
    return Hash.from_string(rpc("getLatestBlockhash", [])["value"]["blockhash"])


def wait(sig, tries=160):
    for _ in range(tries):
        st = rpc("getSignatureStatuses", [[str(sig)]])["value"][0]
        if st and (st.get("confirmationStatus") in ("confirmed", "finalized") or st.get("err")):
            return st
        time.sleep(0.5)
    raise RuntimeError(f"signature not confirmed: {sig}")


def balance(pubkey):
    return rpc("getBalance", [str(pubkey), {"commitment": "confirmed"}])["value"]


def airdrop(kp: Keypair, sol=50.0):
    sig = rpc("requestAirdrop", [str(kp.pubkey()), int(sol * 1_000_000_000)])
    wait(sig)
    for _ in range(40):
        if balance(kp.pubkey()) > 0:
            return
        time.sleep(0.5)
    raise AssertionError(f"airdrop failed for {kp.pubkey()}")


def send(tx: Transaction, label: str):
    sig = rpc("sendTransaction",
              [base64.b64encode(bytes(tx)).decode(),
               {"encoding": "base64", "skipPreflight": True}])
    st = wait(sig)
    print(f"  {label}: sig={sig} err={st.get('err')}")
    return sig, st


def simulate(tx: Transaction):
    return rpc("simulateTransaction",
               [base64.b64encode(bytes(tx)).decode(),
                {"encoding": "base64", "sigVerify": False,
                 "replaceRecentBlockhash": True, "commitment": "confirmed"}])["value"]


def account(pubkey):
    return rpc("getAccountInfo", [str(pubkey), {"encoding": "base64", "commitment": "confirmed"}])["value"]


def main():
    init_kp = Keypair.from_bytes(bytes(json.load(open(f"{REPO}/test-program-config-initializer-keypair.json"))))
    creator = Keypair()
    feepayer = Keypair()
    member_c = Keypair()
    create_key = Keypair()
    treasury = Keypair()

    print("solana-core:", rpc("getVersion", []).get("solana-core"))
    airdrop(init_kp)
    for kp in (creator, feepayer, member_c, create_key, treasury):
        airdrop(kp)

    # --- program_config -----------------------------------------------------
    pc_key, _ = Pubkey.find_program_address([b"multisig", b"program_config"], PID)
    if account(pc_key) is None:
        data = disc("program_config_init") + bytes(init_kp.pubkey()) + struct.pack("<Q", 0) + bytes(treasury.pubkey())
        ix = Instruction(PID, data, [
            AccountMeta(pc_key, False, True),
            AccountMeta(init_kp.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False),
        ])
        send(Transaction.new_signed_with_payer([ix], init_kp.pubkey(), [init_kp], blockhash()),
             "program_config_init")

    # --- multisig (autonomous, 2 members, threshold 1) ----------------------
    ms_key, _ = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], PID)
    members = sorted([bytes(creator.pubkey()), bytes(member_c.pubkey())])
    args = (opt_pk(None) + struct.pack("<H", 1) + vec(members, member)
            + struct.pack("<I", 0) + opt_pk(None) + b"\x00")
    ix = Instruction(PID, disc("multisig_create_v2") + args, [
        AccountMeta(pc_key, False, False),
        AccountMeta(treasury.pubkey(), False, True),
        AccountMeta(ms_key, False, True),
        AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(creator.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False),
    ])
    send(Transaction.new_signed_with_payer([ix], creator.pubkey(), [creator, create_key], blockhash()),
         "multisig_create_v2")

    # --- abandoned transaction buffer --------------------------------------
    buffer_index = 0
    buf_key, _ = Pubkey.find_program_address(
        [b"multisig", bytes(ms_key), b"transaction_buffer", bytes(creator.pubkey()),
         bytes([buffer_index])], PID)
    buf_args = (bytes([buffer_index]) + bytes([0]) + bytes(32)
                + struct.pack("<H", 200) + struct.pack("<I", 0))
    ix = Instruction(PID, disc("transaction_buffer_create") + buf_args, [
        AccountMeta(ms_key, False, False),
        AccountMeta(buf_key, False, True),
        AccountMeta(creator.pubkey(), True, False),
        AccountMeta(creator.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False),
    ])
    send(Transaction.new_signed_with_payer([ix], creator.pubkey(), [creator], blockhash()),
         "transaction_buffer_create")

    before = account(buf_key)
    assert before is not None, "buffer missing"
    print("  buffer rent lamports:", before["lamports"])

    close_data = disc("transaction_buffer_close")

    def close_ix():
        # exactly what the generated IDL client emits:
        # accounts[2] creator: isSigner=true, isMut=FALSE
        return Instruction(PID, close_data, [
            AccountMeta(ms_key, False, False),
            AccountMeta(buf_key, False, True),
            AccountMeta(creator.pubkey(), True, False),
        ])

    # --- Case A: fee payer != creator --------------------------------------
    print("\nCASE A: close with fee payer != creator (creator read-only)")
    tx_a = Transaction.new_signed_with_payer([close_ix()], feepayer.pubkey(), [feepayer, creator], blockhash())
    sim_a = simulate(tx_a)
    print("  simulate err:", sim_a["err"])
    print("  simulate logs:", (sim_a.get("logs") or [])[-2:])
    _, st_a = send(tx_a, "on-chain")
    still_there = account(buf_key) is not None
    print("  buffer still present:", still_there)

    # --- Case B: fee payer == creator --------------------------------------
    print("\nCASE B: close with fee payer == creator (creator writable)")
    tx_b = Transaction.new_signed_with_payer([close_ix()], creator.pubkey(), [creator], blockhash())
    sim_b = simulate(tx_b)
    print("  simulate err:", sim_b["err"])
    send(tx_b, "on-chain")
    gone = account(buf_key) is None
    print("  buffer closed:", gone)

    a_txt = (str(sim_a["err"]) + " " + str(st_a.get("err")) + " "
             + " ".join(sim_a.get("logs") or [])).lower()
    a_ok = bool(sim_a["err"]) and still_there and (
        "readonly" in a_txt or "read only" in a_txt or "read-only" in a_txt)
    b_ok = sim_b["err"] is None and gone

    print("\n" + "=" * 70)
    print("Case A (creator != fee payer):", "REJECTED" if a_ok else "NOT AS PREDICTED")
    print("Case B (creator == fee payer):", "CLOSED OK" if b_ok else "NOT AS PREDICTED")
    print("=" * 70)
    if not (a_ok and b_ok):
        print("POC INCONCLUSIVE")
        return 1
    print("SQD-01 CONFIRMED: the close refund is rejected when the creator is not writable.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
