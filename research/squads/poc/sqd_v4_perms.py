"""Squads v4 — permission-model hypothesis.

H: the per-member permission bits are not enforced, so a member without `Vote` can approve a
proposal (threshold bypass) or a member without `Execute` can execute one.

Code path: instructions/proposal_vote.rs::validate -> Multisig::member_has_permission(Vote)
           instructions/vault_transaction_execute.rs::validate -> member_has_permission(Execute)
           state/multisig.rs::Permissions::has -> `mask & (permission as u8) != 0`

Members: A mask=1 (Initiate), B mask=2 (Vote), C mask=6 (Vote|Execute). Threshold 2.
"""

import base64
import json
import struct
import sys

sys.path.insert(0, ".")

import sqd_alt as A
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID

PID = A.PID
D = A._DISC


def main():
    a, b, c, cfg, vendor = (Keypair() for _ in range(5))
    create_key = Keypair()
    for kp in (a, b, c, cfg, vendor):
        A.airdrop(kp)
    A.airdrop(create_key)

    pc_key = Pubkey.find_program_address([b"multisig", b"program_config"], PID)[0]
    if A.acct(pc_key) is None:
        init_kp = Keypair.from_bytes(bytes(json.load(open(
            "/workspace/reviews/v4/test-program-config-initializer-keypair.json"))))
        A.airdrop(init_kp)
        ix = Instruction(PID, D["program_config_init"] + bytes(init_kp.pubkey())
                         + struct.pack("<Q", 0) + bytes(cfg.pubkey()), [
                             AccountMeta(pc_key, False, True), AccountMeta(init_kp.pubkey(), True, True),
                             AccountMeta(SYS_ID, False, False)])
        print("program_config_init:", A.send(A.tx_of([ix], init_kp, [init_kp])))
    treasury = Pubkey.from_bytes(base64.b64decode(A.acct(pc_key)["data"][0])[48:80])

    ms = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], PID)[0]
    masks = {a.pubkey(): 1, b.pubkey(): 2, c.pubkey(): 6}
    keys = sorted([a.pubkey(), b.pubkey(), c.pubkey()])
    args = A.opt_pk(cfg.pubkey()) + struct.pack("<H", 2) + struct.pack("<I", 3)
    for k in keys:
        args += A.member(k, masks[k])
    args += struct.pack("<I", 0) + A.opt_pk(None) + b"\x00"
    print("create_v2 args:", args.hex())
    ix = Instruction(PID, D["multisig_create_v2"] + args, [
        AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms, False, True), AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    print("multisig_create_v2 (A=1 B=2 C=6, threshold 2):", A.send(A.tx_of([ix], a, [a, create_key])))

    vault = Pubkey.find_program_address([b"multisig", bytes(ms), b"vault", bytes([0])], PID)[0]
    A.send(A.tx_of([Instruction(SYS_ID, A.sol_transfer_data(5_000_000_000), [
        AccountMeta(a.pubkey(), True, True), AccountMeta(vault, False, True)])], a, [a]))
    print("vault funded:", A.balance(vault))

    slot = 1
    # key order: writable signer, writable non-signer, readonly non-signer
    msg = A.compile_tx_msg_alt(1, 1, 1, [vault, vendor.pubkey(), SYS_ID],
                               [(2, [0, 1], A.sol_transfer_data(100_000_000))], [])
    tx = Pubkey.find_program_address([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", slot)], PID)[0]
    prop = Pubkey.find_program_address([b"multisig", bytes(ms), b"transaction",
                                        struct.pack("<Q", slot), b"proposal"], PID)[0]

    def create_tx(kp, idx):
        data = bytes([0]) + bytes([0]) + struct.pack("<I", len(msg)) + msg + b"\x00"
        t = Pubkey.find_program_address([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", idx)], PID)[0]
        return A.send(A.tx_of([Instruction(PID, D["vault_transaction_create"] + data, [
            AccountMeta(ms, False, True), AccountMeta(t, False, True),
            AccountMeta(kp.pubkey(), True, False), AccountMeta(kp.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], kp, [kp]))

    def vote(kp, vote_byte=0):
        return A.send(A.tx_of([Instruction(PID, D["proposal_approve"] + bytes([vote_byte]), [
            AccountMeta(ms, False, False), AccountMeta(kp.pubkey(), True, True),
            AccountMeta(prop, False, True)])], kp, [kp]))

    def execute(kp):
        return A.send(A.tx_of([Instruction(PID, D["vault_transaction_execute"], [
            AccountMeta(ms, False, False), AccountMeta(prop, False, True),
            AccountMeta(tx, False, False), AccountMeta(kp.pubkey(), True, False),
            AccountMeta(vault, False, True), AccountMeta(vendor.pubkey(), False, True),
            AccountMeta(SYS_ID, False, False)])], kp, [kp]))

    print("\nA (Initiate only) vault_transaction_create:", create_tx(a, slot))
    print("A (Initiate only) proposal_create:", A.send(A.tx_of([Instruction(
        PID, D["proposal_create"] + struct.pack("<Q", slot) + bytes([0]), [
            AccountMeta(ms, False, False), AccountMeta(prop, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a])))

    v0 = A.balance(vendor.pubkey())
    print("\nP1 A (no Vote) approves                :", vote(a), " -> expect 6004 Unauthorized")
    print("P2 B (Vote) approves                   :", vote(b))
    print("P3 C (Vote|Execute) approves -> Approved:", vote(c))
    print("P4 A (no Execute) executes             :", execute(a), " -> expect 6004 Unauthorized")
    print("P5 C (Execute) executes                :", execute(c),
          " vendor +", A.balance(vendor.pubkey()) - v0)

    print("\nP6 B (no Initiate) vault_transaction_create:", create_tx(b, 2), " -> expect 6004 Unauthorized")


if __name__ == "__main__":
    main()
