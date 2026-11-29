"""Squads v4 — batch replay (the $25k "transaction replay" tier).

A batch executes one transaction per call and advances `batch.executed_transaction_index`.
If the transaction account were not seeded with `executed_transaction_index + 1`, the same
approved transfer could be executed repeatedly. Tests that, plus the terminal state.
"""

import hashlib
import struct
import sys

sys.path.insert(0, ".")

import sqd_alt as A
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID

PID = A.PID


def D(n):
    return hashlib.sha256(("global:" + n).encode()).digest()[:8]


def compile_tx_msg(ns, nws, nwn, keys, ixs):
    out = bytes([ns, nws, nwn, len(keys)]) + b"".join(bytes(k) for k in keys)
    out += bytes([len(ixs)])
    for (pidx, aidxs, data) in ixs:
        out += bytes([pidx, len(aidxs)]) + bytes(aidxs) + struct.pack("<H", len(data)) + data
    out += bytes([0])
    return out


def main():
    import base64, json
    init_kp = Keypair.from_bytes(bytes(json.load(
        open("/workspace/reviews/v4/test-program-config-initializer-keypair.json"))))
    member, recipient, create_key = Keypair(), Keypair(), Keypair()
    for kp in (member, recipient, create_key):
        A.airdrop(kp)
    A.airdrop(init_kp)

    pc = Pubkey.find_program_address([b"multisig", b"program_config"], PID)[0]
    if A.acct(pc) is None:
        data = D("program_config_init") + bytes(init_kp.pubkey()) + struct.pack("<Q", 0) + bytes(member.pubkey())
        ix = Instruction(PID, data, [AccountMeta(pc, False, True),
                                     AccountMeta(init_kp.pubkey(), True, True),
                                     AccountMeta(SYS_ID, False, False)])
        print("program_config_init:", A.send(A.tx_of([ix], init_kp, [init_kp])))
    treasury = Pubkey.from_bytes(base64.b64decode(A.acct(pc)["data"][0])[48:80])

    ms = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], PID)[0]
    args = (A.opt_pk(None) + struct.pack("<H", 1) + struct.pack("<I", 1) + A.member(member.pubkey())
            + struct.pack("<I", 0) + A.opt_pk(None) + b"\x00")
    ix = Instruction(PID, D("multisig_create_v2") + args, [
        AccountMeta(pc, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms, False, True), AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(member.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    print("multisig_create_v2:", A.send(A.tx_of([ix], member, [member, create_key])))

    vault = Pubkey.find_program_address([b"multisig", bytes(ms), b"vault", bytes([0])], PID)[0]
    ix = Instruction(SYS_ID, A.sol_transfer_data(5_000_000_000), [
        AccountMeta(member.pubkey(), True, True), AccountMeta(vault, False, True)])
    print("fund vault:", A.send(A.tx_of([ix], member, [member])), A.balance(vault))

    bi = 1  # fresh multisig: transaction_index == 0
    batch = Pubkey.find_program_address([b"multisig", bytes(ms), b"transaction",
                                         struct.pack("<Q", bi)], PID)[0]
    prop = Pubkey.find_program_address([b"multisig", bytes(ms), b"transaction",
                                        struct.pack("<Q", bi), b"proposal"], PID)[0]

    ix = Instruction(PID, D("batch_create") + bytes([0]) + b"\x00", [
        AccountMeta(ms, False, True), AccountMeta(batch, False, True),
        AccountMeta(member.pubkey(), True, False), AccountMeta(member.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    print("batch_create:", A.send(A.tx_of([ix], member, [member])))

    ix = Instruction(PID, D("proposal_create") + struct.pack("<Q", bi) + bytes([1]), [
        AccountMeta(ms, False, False), AccountMeta(prop, False, True),
        AccountMeta(member.pubkey(), True, False), AccountMeta(member.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    print("proposal_create(draft):", A.send(A.tx_of([ix], member, [member])))

    msg = compile_tx_msg(1, 1, 1, [vault, recipient.pubkey(), SYS_ID],
                         [(2, [0, 1], A.sol_transfer_data(100_000_000))])
    for n in (1, 2):
        txn = Pubkey.find_program_address([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", bi),
                                           b"batch_transaction", struct.pack("<I", n)], PID)[0]
        ix = Instruction(PID, D("batch_add_transaction") + bytes([0])
                         + struct.pack("<I", len(msg)) + msg, [
                             AccountMeta(ms, False, False), AccountMeta(prop, False, False),
                             AccountMeta(batch, False, True), AccountMeta(txn, False, True),
                             AccountMeta(member.pubkey(), True, False), AccountMeta(member.pubkey(), True, True),
                             AccountMeta(SYS_ID, False, False)])
        print(f"batch_add_transaction({n}):", A.send(A.tx_of([ix], member, [member])))

    ix = Instruction(PID, D("proposal_activate"), [
        AccountMeta(ms, False, False), AccountMeta(member.pubkey(), True, False),
        AccountMeta(prop, False, True)])
    print("proposal_activate:", A.send(A.tx_of([ix], member, [member])))
    ix = Instruction(PID, D("proposal_approve") + b"\x00", [
        AccountMeta(ms, False, False), AccountMeta(member.pubkey(), True, True),
        AccountMeta(prop, False, True)])
    print("proposal_approve:", A.send(A.tx_of([ix], member, [member])))

    def txn_pda(n):
        return Pubkey.find_program_address([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", bi),
                                            b"batch_transaction", struct.pack("<I", n)], PID)[0]

    def exec_batch(n):
        ix = Instruction(PID, D("batch_execute_transaction"), [
            AccountMeta(ms, False, False), AccountMeta(member.pubkey(), True, False),
            AccountMeta(prop, False, True), AccountMeta(batch, False, True),
            AccountMeta(txn_pda(n), False, False),
            AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, True),
            AccountMeta(SYS_ID, False, False)])
        return A.send(A.tx_of([ix], member, [member]))

    b = A.balance(recipient.pubkey())
    e1 = exec_batch(1)
    print("\nB1 execute batch tx #1:", e1, " recipient +", A.balance(recipient.pubkey()) - b)

    b = A.balance(recipient.pubkey())
    e2 = exec_batch(1)
    print("B2 replay batch tx #1:", e2, " recipient +", A.balance(recipient.pubkey()) - b,
          " ->", "AS EXPECTED (seeded with executed_index+1)" if e2 is not None else "UNEXPECTED")

    b = A.balance(recipient.pubkey())
    e3 = exec_batch(2)
    print("B3 execute batch tx #2:", e3, " recipient +", A.balance(recipient.pubkey()) - b,
          " ->", "AS EXPECTED" if e3 is None else "UNEXPECTED")

    b = A.balance(recipient.pubkey())
    e4 = exec_batch(2)
    print("B4 execute after batch complete:", e4, " recipient +", A.balance(recipient.pubkey()) - b,
          " ->", "AS EXPECTED (proposal Executed)" if e4 is not None else "UNEXPECTED")


if __name__ == "__main__":
    main()
