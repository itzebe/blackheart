"""Squads v4 — timelock hypothesis.

H: the timelock is measured from each proposal's own approval timestamp, so a config transaction
   that sets `time_lock = 0` can be approved early, left to mature, and then a proposal approved
   moments earlier executes immediately. The pending proposal never serves its delay.

Code path: vault_transaction_execute.rs::validate / config_transaction_execute.rs::validate
    require!(Clock::get()?.unix_timestamp - timestamp >= i64::from(multisig.time_lock))
    with `timestamp` = the moment the proposal reached Approved.
"""

import base64
import json
import struct
import sys
import time

sys.path.insert(0, ".")

import sqd_alt as A
import sqd_config as C
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID

PID = A.PID
disc, bvec, pda = C.disc, C.bvec, C.pda

TIME_LOCK = 5


def main():
    a, b, c, attacker = (Keypair() for _ in range(4))
    key = Keypair()
    for kp in (a, b, c, attacker, key):
        A.airdrop(kp)

    pc_key = pda([b"multisig", b"program_config"])
    if A.acct(pc_key) is None:
        init_kp = Keypair.from_bytes(bytes(json.load(open(
            "/workspace/reviews/v4/test-program-config-initializer-keypair.json"))))
        A.airdrop(init_kp)
        ix = Instruction(PID, disc("program_config_init") + bytes(init_kp.pubkey())
                         + struct.pack("<Q", 0) + bytes(a.pubkey()), [
                             AccountMeta(pc_key, False, True), AccountMeta(init_kp.pubkey(), True, True),
                             AccountMeta(SYS_ID, False, False)])
        print("program_config_init:", A.send(A.tx_of([ix], init_kp, [init_kp])))
    treasury = Pubkey.from_bytes(base64.b64decode(A.acct(pc_key)["data"][0])[48:80])

    ms = pda([b"multisig", b"multisig", bytes(key.pubkey())])
    mem = sorted([a.pubkey(), b.pubkey(), c.pubkey()])
    args = (A.opt_pk(None) + struct.pack("<H", 2) + struct.pack("<I", 3)
            + b"".join(A.member(k, 7) for k in mem)
            + struct.pack("<I", TIME_LOCK) + A.opt_pk(None) + b"\x00")
    print("create (threshold 2, time_lock %d):" % TIME_LOCK, A.send(A.tx_of([Instruction(
        PID, disc("multisig_create_v2") + args, [
            AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
            AccountMeta(ms, False, True), AccountMeta(key.pubkey(), True, False),
            AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])], a, [a, key])))
    print("  state:", C.read_multisig(ms))

    vault = pda([b"multisig", bytes(ms), b"vault", bytes([0])])
    A.send(A.tx_of([Instruction(SYS_ID, A.sol_transfer_data(5_000_000_000), [
        AccountMeta(a.pubkey(), True, True), AccountMeta(vault, False, True)])], a, [a]))

    msg = A.compile_tx_msg_alt(1, 1, 1, [vault, attacker.pubkey(), SYS_ID],
                               [(2, [0, 1], A.sol_transfer_data(1_000_000_000))], [])

    def make_tx(idx, data):
        t = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", idx)])
        return t, A.send(A.tx_of([Instruction(PID, data, [
            AccountMeta(ms, False, True), AccountMeta(t, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a]))

    # index 1: the malicious vault transaction
    vtx, e = make_tx(1, disc("vault_transaction_create")
                     + bytes([0, 0]) + struct.pack("<I", len(msg)) + msg + b"\x00")
    print("vault_transaction_create(1):", e)
    vprop = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1), b"proposal"])
    print("proposal_create(1):", A.send(A.tx_of([Instruction(
        PID, disc("proposal_create") + struct.pack("<Q", 1) + bytes([0]), [
            AccountMeta(ms, False, False), AccountMeta(vprop, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a])))

    # index 2: the config transaction SetTimeLock(0)
    cact = bytes([3]) + struct.pack("<I", 0)      # ConfigAction::SetTimeLock(0)
    ctx_, e = make_tx(2, disc("config_transaction_create") + bvec([cact]) + b"\x00")
    print("config_transaction_create(2) [SetTimeLock(0)]:", e)
    cprop = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 2), b"proposal"])
    print("proposal_create(2):", A.send(A.tx_of([Instruction(
        PID, disc("proposal_create") + struct.pack("<Q", 2) + bytes([0]), [
            AccountMeta(ms, False, False), AccountMeta(cprop, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a])))

    def approve(prop, who):
        return A.send(A.tx_of([Instruction(PID, disc("proposal_approve") + b"\x00", [
            AccountMeta(ms, False, False), AccountMeta(who.pubkey(), True, True),
            AccountMeta(prop, False, True)])], who, [who]))

    def exec_vault():
        return A.send(A.tx_of([Instruction(PID, disc("vault_transaction_execute"), [
            AccountMeta(ms, False, False), AccountMeta(vprop, False, True),
            AccountMeta(vtx, False, False), AccountMeta(a.pubkey(), True, False),
            AccountMeta(vault, False, True), AccountMeta(attacker.pubkey(), False, True),
            AccountMeta(SYS_ID, False, False)])], a, [a]))

    def exec_config():
        return A.send(A.tx_of([Instruction(PID, disc("config_transaction_execute"), [
            AccountMeta(ms, False, True), AccountMeta(a.pubkey(), True, False),
            AccountMeta(cprop, False, True), AccountMeta(ctx_, False, False),
            AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])], a, [a]))

    t0 = time.time()
    approve(cprop, a); approve(cprop, b)
    print("\nt=0  config proposal approved (SetTimeLock(0))")
    time.sleep(TIME_LOCK - 1.2)
    approve(vprop, a); approve(vprop, b)
    print("t=%.1f malicious proposal approved" % (time.time() - t0))

    bal0 = A.balance(attacker.pubkey())
    print("t=%.1f execute vault BEFORE config matures:" % (time.time() - t0), exec_vault(),
          " -> expect 6021 TimeLockNotReleased")

    while time.time() - t0 < TIME_LOCK + 0.3:
        time.sleep(0.2)
    print("t=%.1f execute config (matured):" % (time.time() - t0), exec_config())
    print("  time_lock now:", C.read_multisig(ms).get("time_lock"))
    print("t=%.1f execute vault AFTER time_lock zeroed:" % (time.time() - t0), exec_vault(),
          " attacker +", A.balance(attacker.pubkey()) - bal0)


if __name__ == "__main__":
    main()
