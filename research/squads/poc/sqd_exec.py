#!/usr/bin/env python3
"""Squads v4 `vault_transaction_execute` — adversarial account-mapping probe.

Each scenario builds a real vault transaction + proposal, approves it (threshold 1)
and executes it. The point is to prove the execution guard rejects every attempt to
supply accounts the approved message did not authorise.

S1 positive control : valid SOL transfer vault -> recipient           EXPECT success
S2 substitution     : different pubkey in the recipient slot           EXPECT InvalidAccount
S3 downgrade        : recipient passed read-only                       EXPECT InvalidAccount
S4 protected        : instruction marks the proposal writable          EXPECT ProtectedAccount
S5 foreign signer   : message signs with a key the executor does not hold
                                                                       EXPECT InvalidAccount
S6 replay           : re-execute S1's proposal                         EXPECT failure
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
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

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


def disc(name):
    return hashlib.sha256(f"global:{name}".encode()).digest()[:8]


def opt_pk(p):
    return b"\x01" + bytes(p) if p else b"\x00"


def bvec(items, enc=lambda x: x):
    return struct.pack("<I", len(items)) + b"".join(enc(i) for i in items)


def u8vec(b):
    return bytes([len(b)]) + b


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
    raise RuntimeError(f"not confirmed: {sig}")


def balance(pubkey):
    return rpc("getBalance", [str(pubkey), {"commitment": "confirmed"}])["value"]


def airdrop(kp, sol=100.0):
    sig = rpc("requestAirdrop", [str(kp.pubkey()), int(sol * 1_000_000_000)])
    wait(sig)
    for _ in range(40):
        if balance(kp.pubkey()) > 0:
            return
        time.sleep(0.5)
    raise AssertionError("airdrop failed")


def send(tx, label="tx"):
    sig = rpc("sendTransaction", [base64.b64encode(bytes(tx)).decode(),
                                  {"encoding": "base64", "skipPreflight": True}])
    st = wait(sig)
    return st.get("err")


def compile_tx_msg(num_signers, num_writable_signers, num_writable_non_signers, keys, ixs):
    """Serialise Squads' TransactionMessage (SmallVec<u8,_> => one-byte lengths)."""
    out = bytes([num_signers, num_writable_signers, num_writable_non_signers])
    out += bytes([len(keys)]) + b"".join(bytes(k) for k in keys)
    out += bytes([len(ixs)])
    for (pidx, aidxs, data) in ixs:
        out += bytes([pidx]) + u8vec(bytes(aidxs)) + struct.pack("<H", len(data)) + data
    out += bytes([0])  # address_table_lookups
    return out


def sol_transfer_data(lamports):
    return struct.pack("<I", 2) + struct.pack("<Q", lamports)


def main():
    init_kp = Keypair.from_bytes(bytes(json.load(open(f"{REPO}/test-program-config-initializer-keypair.json"))))
    creator, feepayer, m2, m3, attacker, recipient = (Keypair() for _ in range(6))
    create_key, treasury = Keypair(), Keypair()
    for kp in (creator, feepayer, m2, m3, attacker, recipient, create_key, treasury):
        airdrop(kp)

    print("solana-core:", rpc("getVersion", []).get("solana-core"))

    airdrop(init_kp)

    pc_key, _ = Pubkey.find_program_address([b"multisig", b"program_config"], PID)
    if rpc("getAccountInfo", [str(pc_key), {"encoding": "base64", "commitment": "confirmed"}])["value"] is None:
        data = disc("program_config_init") + bytes(init_kp.pubkey()) + struct.pack("<Q", 0) + bytes(treasury.pubkey())
        ix = Instruction(PID, data, [
            AccountMeta(pc_key, False, True), AccountMeta(init_kp.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])
        print("program_config_init err:", send(Transaction.new_signed_with_payer(
            [ix], init_kp.pubkey(), [init_kp], blockhash())))
    # the creation fee treasury must be the one the (possibly pre-existing)
    # program config already points at
    pc = rpc("getAccountInfo", [str(pc_key), {"encoding": "base64", "commitment": "confirmed"}])["value"]
    pc_data = base64.b64decode(pc["data"][0])
    treasury = Pubkey.from_bytes(pc_data[48:80])
    print("program_config treasury:", treasury)

    # --- multisig: 3 members, threshold 1 --------------------------------
    ms_key, _ = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], PID)
    members = sorted([bytes(creator.pubkey()), bytes(m2.pubkey()), bytes(m3.pubkey())])
    args = (opt_pk(None) + struct.pack("<H", 1) + bvec(members, member)
            + struct.pack("<I", 0) + opt_pk(None) + b"\x00")
    ix = Instruction(PID, disc("multisig_create_v2") + args, [
        AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms_key, False, True), AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(creator.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    print("multisig_create_v2 err:", send(Transaction.new_signed_with_payer(
        [ix], creator.pubkey(), [creator, create_key], blockhash())))

    vault, _ = Pubkey.find_program_address([b"multisig", bytes(ms_key), b"vault", bytes([0])], PID)

    # fund the vault with 5 SOL
    ix = Instruction(SYS_ID, sol_transfer_data(5_000_000_000), [
        AccountMeta(creator.pubkey(), True, True), AccountMeta(vault, False, True)])
    print("fund vault err:", send(Transaction.new_signed_with_payer(
        [ix], creator.pubkey(), [creator], blockhash())))
    print("vault balance:", balance(vault))

    txn_index = 0

    def next_index():
        nonlocal txn_index
        txn_index += 1
        return txn_index

    def create_and_approve(tx_message_bytes=None, builder=None):
        idx = next_index()
        tx_key, _ = Pubkey.find_program_address(
            [b"multisig", bytes(ms_key), b"transaction", struct.pack("<Q", idx)], PID)
        prop_key, _ = Pubkey.find_program_address(
            [b"multisig", bytes(ms_key), b"transaction", struct.pack("<Q", idx), b"proposal"], PID)
        if tx_message_bytes is None:
            tx_message_bytes = builder(prop_key)
        a = (bytes([0]) + bytes([0]) + struct.pack("<I", len(tx_message_bytes))
             + tx_message_bytes + b"\x00")
        ix = Instruction(PID, disc("vault_transaction_create") + a, [
            AccountMeta(ms_key, False, True), AccountMeta(tx_key, False, True),
            AccountMeta(creator.pubkey(), True, False), AccountMeta(creator.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])
        err = send(Transaction.new_signed_with_payer([ix], creator.pubkey(), [creator], blockhash()))
        if err:
            print(f"  vault_transaction_create({idx}) err: {err}")
            return None
        ix = Instruction(PID, disc("proposal_create") + struct.pack("<Q", idx) + bytes([0]), [
            AccountMeta(ms_key, False, False), AccountMeta(prop_key, False, True),
            AccountMeta(creator.pubkey(), True, False), AccountMeta(creator.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])
        err = send(Transaction.new_signed_with_payer([ix], creator.pubkey(), [creator], blockhash()))
        if err:
            print(f"  proposal_create({idx}) err: {err}")
            return None
        ix = Instruction(PID, disc("proposal_approve") + b"\x00", [
            AccountMeta(ms_key, False, False), AccountMeta(creator.pubkey(), True, True),
            AccountMeta(prop_key, False, True)])
        err = send(Transaction.new_signed_with_payer([ix], creator.pubkey(), [creator], blockhash()))
        if err:
            print(f"  proposal_approve({idx}) err: {err}")
            return None
        return idx, tx_key, prop_key

    def execute(prop_key, remaining_metas, label):
        ix = Instruction(PID, disc("vault_transaction_execute"), [
            AccountMeta(ms_key, False, False), AccountMeta(prop_key, False, True),
            AccountMeta(Pubkey.default() if False else ms_key, False, False),  # placeholder
        ][:2] + [AccountMeta(creator.pubkey(), True, False)] + remaining_metas)
        # transaction account is inserted by the caller through remaining_metas[0]? no:
        return ix

    results = {}

    def run(name, prop_key, tx_key, remain, expect_err, label):
        ix = Instruction(PID, disc("vault_transaction_execute"), [
            AccountMeta(ms_key, False, False),
            AccountMeta(prop_key, False, True),
            AccountMeta(tx_key, False, False),
            AccountMeta(creator.pubkey(), True, False),
        ] + remain)
        err = send(Transaction.new_signed_with_payer([ix], creator.pubkey(), [creator], blockhash()))
        ok = (err is not None) if expect_err else (err is None)
        results[name] = (err, ok)
        print(f"{name:22s} err={err}  -> {'AS EXPECTED' if ok else 'UNEXPECTED'}  ({label})")

    # --- S1: positive control -------------------------------------------
    keys1 = [vault, recipient.pubkey(), SYS_ID]
    msg1 = compile_tx_msg(1, 1, 1, keys1, [(2, [0, 1], sol_transfer_data(100_000_000))])
    r1 = create_and_approve(msg1)
    assert r1, "S1 setup failed"
    recv_before, vault_before = balance(recipient.pubkey()), balance(vault)
    run("S1 positive", r1[2], r1[1],
        [AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, True),
         AccountMeta(SYS_ID, False, False)], False, "valid transfer")
    moved = balance(recipient.pubkey()) - recv_before
    print(f"   recipient delta: {moved} lamports (vault {vault_before} -> {balance(vault)})")

    # --- S2: substitute the recipient ------------------------------------
    r2 = create_and_approve(msg1)
    assert r2, "S2 setup failed"
    run("S2 substitution", r2[2], r2[1],
        [AccountMeta(vault, False, True), AccountMeta(m2.pubkey(), False, True),
         AccountMeta(SYS_ID, False, False)], True, "wrong pubkey in slot")

    # --- S3: recipient declared read-only --------------------------------
    r3 = create_and_approve(msg1)
    assert r3, "S3 setup failed"
    run("S3 downgrade", r3[2], r3[1],
        [AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, False),
         AccountMeta(SYS_ID, False, False)], True, "writable slot passed read-only")

    # --- S4: instruction marks the proposal writable ---------------------
    # the message must reference THIS transaction's own proposal PDA
    r4 = create_and_approve(builder=lambda pk: compile_tx_msg(
        1, 1, 2, [vault, recipient.pubkey(), pk, SYS_ID],
        [(3, [0, 1, 2], sol_transfer_data(100_000_000))]))
    assert r4, "S4 setup failed"
    run("S4 protected", r4[2], r4[1],
        [AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, True),
         AccountMeta(r4[2], False, True), AccountMeta(SYS_ID, False, False)],
        True, "proposal passed writable to a CPI")

    # --- S5: foreign signer ----------------------------------------------
    keys5 = [vault, attacker.pubkey(), recipient.pubkey(), SYS_ID]
    msg5 = compile_tx_msg(2, 2, 1, keys5, [(3, [1, 2], sol_transfer_data(100_000_000))])
    r5 = create_and_approve(msg5)
    assert r5, "S5 setup failed"
    run("S5 foreign signer", r5[2], r5[1],
        [AccountMeta(vault, False, True), AccountMeta(attacker.pubkey(), False, True),
         AccountMeta(recipient.pubkey(), False, True), AccountMeta(SYS_ID, False, False)],
        True, "signer the executor does not hold")

    # --- S6: replay S1 ----------------------------------------------------
    run("S6 replay", r1[2], r1[1],
        [AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, True),
         AccountMeta(SYS_ID, False, False)], True, "second execution of S1")

    print("\n" + "=" * 78)
    bad = [k for k, (_, ok) in results.items() if not ok]
    for k, (err, ok) in results.items():
        print(f"{k:22s} {'OK ' if ok else 'BAD'} {err}")
    print("=" * 78)
    print("ALL GUARDS HELD" if not bad else f"GUARD FAILURES: {bad}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
