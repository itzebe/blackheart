"""Squads v3 — can an instruction be appended after a member has approved?

v3 has no message hash: approvals are votes on a mutable transaction container. If `add_instruction`
were allowed once the transaction is Active, a member could append a drain after another member
voted for a benign instruction, and the earlier approval would silently cover it. The guard is
`status == Draft`, which is what this proves.
"""

import base64
import struct
import sys

sys.path.insert(0, ".")

import sqd_alt as A
import sqd_v3 as V
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.system_program import ID as SYS_ID

V3 = V.V3


def main():
    a, b, r1, r2 = (Keypair() for _ in range(4))
    create_key = Keypair()
    for kp in (a, b, r1, r2, create_key):
        A.airdrop(kp)

    ms = V.ms_pda(create_key.pubkey())
    data = (V.D("create") + struct.pack("<H", 2) + bytes(create_key.pubkey())
            + V.bvec(sorted([a.pubkey(), b.pubkey()])) + struct.pack("<I", 0))
    print("create(2-of-2):", A.send(A.tx_of([Instruction(V3, data, [
        AccountMeta(ms, False, True), AccountMeta(a.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])], a, [a])))

    vault = V.authority_pda(ms, 1)
    print("fund:", A.send(A.tx_of([Instruction(SYS_ID, V.sol_transfer(5_000_000_000), [
        AccountMeta(a.pubkey(), True, True), AccountMeta(vault, False, True)])], a, [a])),
        A.balance(vault))

    idx = struct.unpack("<I", base64.b64decode(A.acct(ms)["data"][0])[12:16])[0] + 1
    tx = V.tx_pda(ms, idx)
    print("create_transaction:", A.send(A.tx_of([Instruction(V3, V.D("create_transaction")
          + struct.pack("<I", 1), [AccountMeta(ms, False, True), AccountMeta(tx, False, True),
          AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])], a, [a])))

    def add(recipient, amount, n):
        ipda = V.ix_pda(tx, n)
        return ipda, A.send(A.tx_of([Instruction(V3, V.D("add_instruction")
            + V.incoming(SYS_ID, [V.meta(vault, True, True), V.meta(recipient, False, True)],
                         V.sol_transfer(amount)), [
                AccountMeta(ms, False, False), AccountMeta(tx, False, True),
                AccountMeta(ipda, False, True), AccountMeta(a.pubkey(), True, True),
                AccountMeta(SYS_ID, False, False)])], a, [a]))

    i1, _ = add(r1.pubkey(), 100_000_000, 1)          # benign 0.1 SOL
    print("add_instruction #1 (Draft):", "ok")

    print("activate:", A.send(A.tx_of([Instruction(V3, V.D("activate_transaction"), [
        AccountMeta(ms, False, False), AccountMeta(tx, False, True),
        AccountMeta(a.pubkey(), True, True)])], a, [a])))
    print("A approves (1 of 2):", A.send(A.tx_of([Instruction(V3, V.D("approve_transaction"), [
        AccountMeta(ms, False, False), AccountMeta(tx, False, True),
        AccountMeta(a.pubkey(), True, True)])], a, [a])))

    b1 = A.balance(r2.pubkey())
    e = add(r2.pubkey(), 4_000_000_000, 2)            # the drain, appended after A's approval
    print("\nV20 append instruction #2 AFTER A approved:", e[1],
          " ->", "AS EXPECTED (6001 InvalidTransactionState, status is Active not Draft)"
          if e[1] == {'InstructionError': [0, {'Custom': 6001}]} else "UNEXPECTED")

    print("B approves (2 of 2):", A.send(A.tx_of([Instruction(V3, V.D("approve_transaction"), [
        AccountMeta(ms, False, False), AccountMeta(tx, False, True),
        AccountMeta(b.pubkey(), True, True)])], b, [b])))

    b1 = A.balance(r1.pubkey())
    ex = A.send(A.tx_of([Instruction(V3, V.D("execute_transaction") + struct.pack("<I", 4)
          + bytes(range(4)), [AccountMeta(ms, False, True), AccountMeta(tx, False, True),
          AccountMeta(a.pubkey(), True, True), AccountMeta(i1, False, False),
          AccountMeta(SYS_ID, False, False), AccountMeta(vault, False, True),
          AccountMeta(r1.pubkey(), False, True)])], a, [a]))
    print("V21 control execute (only the approved ix):", ex, " r1 +", A.balance(r1.pubkey()) - b1,
          " r2 +", A.balance(r2.pubkey()) - b1)


if __name__ == "__main__":
    main()
