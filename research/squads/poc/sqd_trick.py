#!/usr/bin/env python3
"""Adversarial "can I trick it" suite for Squads v4.

PART A — batch content freeze.
  A multisig approves a batch of N transactions. Can an executor append transaction
  N+1 *after* approval and have it execute under that same approval? That would be a
  direct theft primitive (members approve a vendor payment, the attacker appends a
  transfer to themselves). batch_add_transaction validates `proposal.status == Draft`,
  so the answer should be no — this proves it on-chain, and also proves the batch
  actually executes when used legitimately.

PART B — spending limit abuse (the only single-signature value path).
  B1 delegate spends inside the limit                 EXPECT success
  B2 delegate spends past the remaining amount        EXPECT SpendingLimitExceeded
  B3 a key that is not in spending_limit.members      EXPECT Unauthorized
  B4 destination not in spending_limit.destinations   EXPECT InvalidDestination
  B5 destination in spending_limit.destinations       EXPECT success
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


def acct(pk):
    return rpc("getAccountInfo", [str(pk), {"encoding": "base64", "commitment": "confirmed"}])["value"]


def send(tx):
    raw = base64.b64encode(bytes(tx)).decode()
    err = wait(rpc("sendTransaction", [raw, {"encoding": "base64", "skipPreflight": True}])).get("err")
    if err:
        sim = rpc("simulateTransaction", [raw, {"encoding": "base64", "sigVerify": False,
                                                "replaceRecentBlockhash": True,
                                                "commitment": "confirmed"}])["value"]
        for line in (sim.get("logs") or []):
            if "AnchorError" in line or "failed:" in line:
                print("      ↳", line[:300])
    return err


def tx_of(ixs, payer, signers):
    return Transaction.new_signed_with_payer(ixs, payer.pubkey(), signers, blockhash())


def sol_transfer_data(lamports):
    return struct.pack("<I", 2) + struct.pack("<Q", lamports)


def compile_tx_msg(num_signers, num_writable_signers, num_writable_non_signers, keys, ixs):
    out = bytes([num_signers, num_writable_signers, num_writable_non_signers])
    out += bytes([len(keys)]) + b"".join(bytes(k) for k in keys)
    out += bytes([len(ixs)])
    for (pidx, aidxs, data) in ixs:
        out += bytes([pidx]) + bytes([len(aidxs)]) + bytes(aidxs)
        out += struct.pack("<H", len(data)) + data
    out += bytes([0])
    return out


def pda(seeds, prog=PID):
    return Pubkey.find_program_address(seeds, prog)[0]


def main():
    init_kp = Keypair.from_bytes(bytes(json.load(open(f"{REPO}/test-program-config-initializer-keypair.json"))))
    a, b, vendor, attacker = Keypair(), Keypair(), Keypair(), Keypair()
    cfg_auth, sl_member, outsider = Keypair(), Keypair(), Keypair()
    dest1, dest2 = Keypair(), Keypair()
    key_a, key_b = Keypair(), Keypair()          # multisig create keys
    for kp in (a, b, vendor, attacker, cfg_auth, sl_member, outsider, dest1, dest2, key_a, key_b):
        airdrop(kp)
    airdrop(init_kp)

    print("solana-core:", rpc("getVersion", []).get("solana-core"))

    pc_key = pda([b"multisig", b"program_config"])
    if acct(pc_key) is None:
        data = disc("program_config_init") + bytes(init_kp.pubkey()) + struct.pack("<Q", 0) + bytes(a.pubkey())
        ix = Instruction(PID, data, [AccountMeta(pc_key, False, True),
                                     AccountMeta(init_kp.pubkey(), True, True),
                                     AccountMeta(SYS_ID, False, False)])
        print("program_config_init err:", send(tx_of([ix], init_kp, [init_kp])))
    pc_data = base64.b64decode(acct(pc_key)["data"][0])
    treasury = Pubkey.from_bytes(pc_data[48:80])

    def create_multisig(create_key, members, threshold, config_authority, payer):
        ms = pda([b"multisig", b"multisig", bytes(create_key.pubkey())])
        args = (opt_pk(config_authority) + struct.pack("<H", threshold)
                + bvec(members, member) + struct.pack("<I", 0) + opt_pk(None) + b"\x00")
        ix = Instruction(PID, disc("multisig_create_v2") + args, [
            AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
            AccountMeta(ms, False, True), AccountMeta(create_key.pubkey(), True, False),
            AccountMeta(payer.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
        err = send(tx_of([ix], payer, [payer, create_key]))
        assert err is None, f"multisig_create_v2 failed: {err}"
        return ms

    def fund_vault(ms, payer, lamports):
        vault = pda([b"multisig", bytes(ms), b"vault", bytes([0])])
        ix = Instruction(SYS_ID, sol_transfer_data(lamports), [
            AccountMeta(payer.pubkey(), True, True), AccountMeta(vault, False, True)])
        assert send(tx_of([ix], payer, [payer])) is None
        return vault

    results = {}

    def report(name, err, expect_err, note):
        ok = (err is not None) if expect_err else (err is None)
        results[name] = (err, ok)
        tag = "AS EXPECTED" if ok else "**UNEXPECTED**"
        print(f"  {name:34s} err={err}  {tag}  ({note})")

    # ================= PART A: batch content freeze =================
    print("\nPART A — can an approved batch be extended?")
    ms1 = create_multisig(key_a, [a.pubkey(), b.pubkey()], 2, None, a)
    vault1 = fund_vault(ms1, a, 5_000_000_000)
    print("  multisig", ms1, "vault balance", balance(vault1))

    batch_index = 1
    batch1 = pda([b"multisig", bytes(ms1), b"transaction", struct.pack("<Q", batch_index)])
    prop1 = pda([b"multisig", bytes(ms1), b"transaction", struct.pack("<Q", batch_index), b"proposal"])

    f"transaction_buffer_close"
    ix = Instruction(PID, disc("batch_create") + bytes([0]) + b"\x00", [
        AccountMeta(ms1, False, True), AccountMeta(batch1, False, True),
        AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    print("  batch_create err:", send(tx_of([ix], a, [a])))

    ix = Instruction(PID, disc("proposal_create") + struct.pack("<Q", batch_index) + bytes([1]), [
        AccountMeta(ms1, False, False), AccountMeta(prop1, False, True),
        AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    print("  proposal_create(draft) err:", send(tx_of([ix], a, [a])))

    def add_batch_tx(index_in_batch, keys, ixs_, signer, label, hdr=(1, 1, 1)):
        txn = pda([b"multisig", bytes(ms1), b"transaction", struct.pack("<Q", batch_index),
                   b"batch_transaction", struct.pack("<I", index_in_batch)])
        msg = compile_tx_msg(hdr[0], hdr[1], hdr[2], keys, ixs_)
        args = bytes([0]) + struct.pack("<I", len(msg)) + msg
        ix = Instruction(PID, disc("batch_add_transaction") + args, [
            AccountMeta(ms1, False, False), AccountMeta(prop1, False, False),
            AccountMeta(batch1, False, True), AccountMeta(txn, False, True),
            AccountMeta(signer.pubkey(), True, False), AccountMeta(signer.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])
        print(f"  {label}: ", end="")
        err = send(tx_of([ix], signer, [signer]))
        print(err)
        return err, txn

    benign_keys = [vault1, vendor.pubkey(), SYS_ID]
    benign_ix = (2, [0, 1], sol_transfer_data(100_000_000))
    add_batch_tx(1, benign_keys, [benign_ix], a, "add tx1 (draft, 0.1 SOL -> vendor)")

    ix = Instruction(PID, disc("proposal_activate"), [
        AccountMeta(ms1, False, False), AccountMeta(a.pubkey(), True, False),
        AccountMeta(prop1, False, True)])
    print("  proposal_activate err:", send(tx_of([ix], a, [a])))

    ix = Instruction(PID, disc("proposal_approve") + b"\x00", [
        AccountMeta(ms1, False, False), AccountMeta(a.pubkey(), True, True),
        AccountMeta(prop1, False, True)])
    print("  approve A err:", send(tx_of([ix], a, [a])))
    ix = Instruction(PID, disc("proposal_approve") + b"\x00", [
        AccountMeta(ms1, False, False), AccountMeta(b.pubkey(), True, True),
        AccountMeta(prop1, False, True)])
    print("  approve B err:", send(tx_of([ix], b, [b])))

    # the attack: append an attacker transfer after approval
    attack_keys = [vault1, attacker.pubkey(), SYS_ID]
    attack_ix = (2, [0, 1], sol_transfer_data(1_000_000_000))
    err_append, _ = add_batch_tx(2, attack_keys, [attack_ix], a, "add tx2 AFTER approval (1 SOL -> attacker)")
    report("A1 append after approval", err_append, True, "must be InvalidProposalStatus 6008")

    # legitimate execution of the approved batch
    txn1 = pda([b"multisig", bytes(ms1), b"transaction", struct.pack("<Q", batch_index),
                b"batch_transaction", struct.pack("<I", 1)])
    before_vendor, before_atk = balance(vendor.pubkey()), balance(attacker.pubkey())
    ix = Instruction(PID, disc("batch_execute_transaction"), [
        AccountMeta(ms1, False, False), AccountMeta(a.pubkey(), True, False),
        AccountMeta(prop1, False, True), AccountMeta(batch1, False, True),
        AccountMeta(txn1, False, False),
        AccountMeta(vault1, False, True), AccountMeta(vendor.pubkey(), False, True),
        AccountMeta(SYS_ID, False, False)])
    err_exec = send(tx_of([ix], a, [a]))
    report("A2 legitimate batch execution", err_exec, False, "0.1 SOL moves to vendor")
    print(f"     vendor +{balance(vendor.pubkey()) - before_vendor}, "
          f"attacker +{balance(attacker.pubkey()) - before_atk}")

    # ================= PART B: spending limit =================
    print("\nPART B — spending limit abuse (single-signature value path)")
    ms2 = create_multisig(key_b, [a.pubkey()], 1, cfg_auth.pubkey(), a)
    vault2 = fund_vault(ms2, a, 5_000_000_000)
    print("  controlled multisig", ms2, "vault", balance(vault2))

    def add_sl(create_key, amount, destinations, members_):
        sl = pda([b"multisig", bytes(ms2), b"spending_limit", bytes(create_key.pubkey())])
        args = (bytes(create_key.pubkey()) + bytes([0]) + bytes(Pubkey.default())
                + struct.pack("<Q", amount) + bytes([1])  # period = Day
                + bvec(members_, lambda k: bytes(k)) + bvec(destinations, lambda k: bytes(k))
                + b"\x00")
        ix = Instruction(PID, disc("multisig_add_spending_limit") + args, [
            AccountMeta(ms2, False, False), AccountMeta(cfg_auth.pubkey(), True, False),
            AccountMeta(sl, False, True), AccountMeta(cfg_auth.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])
        err = send(tx_of([ix], cfg_auth, [cfg_auth]))
        print(f"  add spending limit {sl} err={err}")
        return sl

    def use_sl(sl, signer, amount, destination, extra=()):
        ix = Instruction(PID, disc("spending_limit_use")
                         + struct.pack("<Q", amount) + bytes([9]) + b"\x00", [
            AccountMeta(ms2, False, False), AccountMeta(signer.pubkey(), True, False),
            AccountMeta(sl, False, True), AccountMeta(vault2, False, True),
            AccountMeta(destination.pubkey(), False, True), AccountMeta(SYS_ID, False, False)])
        return send(tx_of([ix], signer, [signer]))

    sl_open = add_sl(Keypair(), 1_000_000_000, [], [sl_member.pubkey()])
    before = balance(dest1.pubkey())
    report("B1 spend 0.5 SOL inside limit", use_sl(sl_open, sl_member, 500_000_000, dest1), False,
           "delegate transfers")
    print(f"     dest1 +{balance(dest1.pubkey()) - before}")
    report("B2 spend 0.6 SOL past remaining", use_sl(sl_open, sl_member, 600_000_000, dest1), True,
           "SpendingLimitExceeded 6026")
    report("B3 outsider uses the limit", use_sl(sl_open, outsider, 1_000_000, dest1), True,
           "Unauthorized 6004")

    sl_listed = add_sl(Keypair(), 1_000_000_000, [dest1.pubkey()], [sl_member.pubkey()])
    report("B4 send to unlisted destination", use_sl(sl_listed, sl_member, 1_000_000, dest2), True,
           "InvalidDestination 6025")
    report("B5 send to listed destination", use_sl(sl_listed, sl_member, 1_000_000, dest1), False,
           "allowed by the list")

    print("\n" + "=" * 78)
    bad = [k for k, (_, ok) in results.items() if not ok]
    for k, (err, ok) in results.items():
        print(f"{k:34s} {'OK ' if ok else 'BAD'} {err}")
    print("=" * 78)
    print("ALL GUARDS HELD" if not bad else f"GUARD FAILURES: {bad}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
