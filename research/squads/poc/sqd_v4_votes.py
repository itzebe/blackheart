"""Squads v4 — vote-integrity hypothesis.

H: a single member can reach the approval threshold by voting twice, or a member who switched
   their vote to reject still counts as an approver.

Code path: state/proposal.rs::approve (removes a prior rejection, then binary_search dedup, then
  `approved.len() >= threshold`), ::reject (removes a prior approval, then dedup, then
  `rejected.len() >= cutoff`), with `has_voted_*` using binary_search over sorted vecs.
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
disc, pda = C.disc, C.pda


def main():
    a, b, c, vendor = (Keypair() for _ in range(4))
    key = Keypair()
    for kp in (a, b, c, vendor, key):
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
        A.send(A.tx_of([ix], init_kp, [init_kp]))
    treasury = Pubkey.from_bytes(base64.b64decode(A.acct(pc_key)["data"][0])[48:80])

    ms = pda([b"multisig", b"multisig", bytes(key.pubkey())])
    mem = sorted([a.pubkey(), b.pubkey(), c.pubkey()])
    args = (A.opt_pk(None) + struct.pack("<H", 2) + struct.pack("<I", 3)
            + b"".join(A.member(k, 7) for k in mem)
            + struct.pack("<I", 0) + A.opt_pk(None) + b"\x00")
    print("create (3 members, threshold 2):", A.send(A.tx_of([Instruction(
        PID, disc("multisig_create_v2") + args, [
            AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
            AccountMeta(ms, False, True), AccountMeta(key.pubkey(), True, False),
            AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])], a, [a, key])))

    vault = pda([b"multisig", bytes(ms), b"vault", bytes([0])])
    A.send(A.tx_of([Instruction(SYS_ID, A.sol_transfer_data(5_000_000_000), [
        AccountMeta(a.pubkey(), True, True), AccountMeta(vault, False, True)])], a, [a]))

    msg = A.compile_tx_msg_alt(1, 1, 1, [vault, vendor.pubkey(), SYS_ID],
                               [(2, [0, 1], A.sol_transfer_data(100_000_000))], [])
    tx = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1)])
    prop = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1), b"proposal"])
    print("vault_transaction_create:", A.send(A.tx_of([Instruction(
        PID, disc("vault_transaction_create") + bytes([0, 0])
        + struct.pack("<I", len(msg)) + msg + b"\x00", [
            AccountMeta(ms, False, True), AccountMeta(tx, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a])))
    print("proposal_create:", A.send(A.tx_of([Instruction(
        PID, disc("proposal_create") + struct.pack("<Q", 1) + bytes([0]), [
            AccountMeta(ms, False, False), AccountMeta(prop, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a])))

    def vote(who, v):
        name = "proposal_approve" if v == 0 else "proposal_reject"
        return A.send(A.tx_of([Instruction(PID, disc(name) + b"\x00", [
            AccountMeta(ms, False, False), AccountMeta(who.pubkey(), True, True),
            AccountMeta(prop, False, True)])], who, [who]))

    def execute():
        return A.send(A.tx_of([Instruction(PID, disc("vault_transaction_execute"), [
            AccountMeta(ms, False, False), AccountMeta(prop, False, True),
            AccountMeta(tx, False, False), AccountMeta(a.pubkey(), True, False),
            AccountMeta(vault, False, True), AccountMeta(vendor.pubkey(), False, True),
            AccountMeta(SYS_ID, False, False)])], a, [a]))

    v0 = A.balance(vendor.pubkey())
    print("\nV1 A approves                       :", vote(a, 0), "  (1 of 2)")
    print("V2 A approves AGAIN                 :", vote(a, 0), "  -> expect 6010 AlreadyApproved")
    print("V3 A switches to reject             :", vote(a, 1), "  (approval removed)")
    print("V4 B approves                       :", vote(b, 0), "  (1 of 2, A's vote gone)")
    print("V5 execute at 1 of 2                :", execute(), "  -> expect 6008 InvalidProposalStatus")
    print("V6 C approves                       :", vote(c, 0), "  (2 of 2 -> Approved)")
    print("V7 A (who rejected) rejects again   :", vote(a, 1), "  -> expect 6008 InvalidProposalStatus")
    print("V8 execute                          :", execute(), "  vendor +", A.balance(vendor.pubkey()) - v0)


if __name__ == "__main__":
    main()
