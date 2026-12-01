"""Squads v4 — freeze-class hypotheses.

H: a multisig can be brought into a state where `cutoff()` underflows or every vote fails,
   i.e. permanently frozen: threshold > num_voters, no Execute member, unknown permission bit,
   time_lock above MAX_TIME_LOCK, or a config transaction that reaches such a state.

Code path: state/multisig.rs::invariant (called on create and after every config action)
           state/multisig.rs::cutoff -> num_voters().checked_sub(threshold).unwrap()
"""

import base64
import json
import struct
import sys

sys.path.insert(0, ".")

import sqd_alt as A
import sqd_config as C
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID

PID = A.PID
disc, bvec, pda = C.disc, C.bvec, C.pda
MAX_TIME_LOCK = 3 * 30 * 24 * 60 * 60


def main():
    a, b, c = Keypair(), Keypair(), Keypair()
    for kp in (a, b, c):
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

    def create(threshold, members, time_lock=0, config_authority=None, label=""):
        key = Keypair()
        A.airdrop(key)
        ms = pda([b"multisig", b"multisig", bytes(key.pubkey())])
        ms_ = sorted(members, key=lambda m: bytes(m[0]))
        args = A.opt_pk(config_authority) + struct.pack("<H", threshold) + struct.pack("<I", len(ms_))
        for (k, mask) in ms_:
            args += A.member(k, mask)
        args += struct.pack("<I", time_lock) + A.opt_pk(None) + b"\x00"
        ix = Instruction(PID, disc("multisig_create_v2") + args, [
            AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
            AccountMeta(ms, False, True), AccountMeta(key.pubkey(), True, False),
            AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
        err = A.send(A.tx_of([ix], a, [a, key]))
        print(f"{label:<52} {err}")
        return ms, err

    print("create-time invariant matrix (expect 6003 / 6018 / 6028 / 6030):")
    create(2, [(a.pubkey(), 1), (b.pubkey(), 2), (c.pubkey(), 4)],
           label="F1 threshold 2 > num_voters 1")
    create(1, [(a.pubkey(), 1), (b.pubkey(), 2)],
           label="F2 no member holds Execute")
    create(1, [(a.pubkey(), 7), (b.pubkey(), 8)],
           label="F3 permission mask 8 (unknown bit)")
    create(1, [(a.pubkey(), 7), (b.pubkey(), 7)], time_lock=MAX_TIME_LOCK + 1,
           label="F4 time_lock MAX_TIME_LOCK+1")

    # ---- F5: a config transaction trying to raise threshold above num_voters ----
    ms, err = create(2, [(a.pubkey(), 7), (b.pubkey(), 7), (c.pubkey(), 7)],
                     label="F5 base multisig (3 voters, threshold 2)")
    assert err is None, err
    print("  state before:", C.read_multisig(ms))

    idx = 1
    txn = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", idx)])
    prop = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", idx), b"proposal"])
    action = bytes([2]) + struct.pack("<H", 4)          # ConfigAction::ChangeThreshold(4)
    print("  config_transaction_create [ChangeThreshold(4)]:",
          A.send(A.tx_of([Instruction(PID, disc("config_transaction_create") + bvec([action]) + b"\x00", [
              AccountMeta(ms, False, True), AccountMeta(txn, False, True),
              AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
              AccountMeta(SYS_ID, False, False)])], a, [a])))
    print("  proposal_create:",
          A.send(A.tx_of([Instruction(PID, disc("proposal_create") + struct.pack("<Q", idx) + bytes([0]), [
              AccountMeta(ms, False, False), AccountMeta(prop, False, True),
              AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
              AccountMeta(SYS_ID, False, False)])], a, [a])))
    for who in (a, b):
        A.send(A.tx_of([Instruction(PID, disc("proposal_approve") + b"\x00", [
            AccountMeta(ms, False, False), AccountMeta(who.pubkey(), True, True),
            AccountMeta(prop, False, True)])], who, [who]))
    print("  config_transaction_execute ->", A.send(A.tx_of([Instruction(
        PID, disc("config_transaction_execute"), [
            AccountMeta(ms, False, True), AccountMeta(a.pubkey(), True, False),
            AccountMeta(prop, False, True), AccountMeta(txn, False, False),
            AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])], a, [a])),
        " -> expect 6003 InvalidThreshold")
    print("  state after :", C.read_multisig(ms))


if __name__ == "__main__":
    main()
