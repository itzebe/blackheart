"""Squads v3 — partial-execution replay (the $25k "transaction replay" tier).

v3 lets a member execute instructions one at a time (`execute_instruction`) and then the whole
transaction (`execute_transaction`). If the second call re-ran an instruction already executed by
the first, an approved transfer would be paid twice. Tests that the `executed_index < 1`
constraint blocks it.
"""

import struct
import sys

sys.path.insert(0, ".")

import sqd_alt as A
import sqd_v3 as V
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID

V3 = V.V3


def main():
    creator, member_b, r1, r2 = (Keypair() for _ in range(4))
    create_key = Keypair()
    for kp in (creator, member_b, r1, r2, create_key):
        A.airdrop(kp)

    ms = V.ms_pda(create_key.pubkey())
    data = (V.D("create") + struct.pack("<H", 1) + bytes(create_key.pubkey())
            + V.bvec(sorted([creator.pubkey(), member_b.pubkey()])) + struct.pack("<I", 0))
    ix = Instruction(V3, data, [AccountMeta(ms, False, True),
                                AccountMeta(creator.pubkey(), True, True),
                                AccountMeta(SYS_ID, False, False)])
    print("create:", A.send(A.tx_of([ix], creator, [creator])))

    vault = V.authority_pda(ms, 1)
    ix = Instruction(SYS_ID, V.sol_transfer(5_000_000_000), [
        AccountMeta(creator.pubkey(), True, True), AccountMeta(vault, False, True)])
    print("fund:", A.send(A.tx_of([ix], creator, [creator])), A.balance(vault))

    d = A.acct(ms)["data"][0]
    import base64
    idx = struct.unpack("<I", base64.b64decode(d)[12:16])[0] + 1
    tx = V.tx_pda(ms, idx)

    ix = Instruction(V3, V.D("create_transaction") + struct.pack("<I", 1), [
        AccountMeta(ms, False, True), AccountMeta(tx, False, True),
        AccountMeta(creator.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    print("create_transaction:", A.send(A.tx_of([ix], creator, [creator])))

    def add(prog, keys, data_, n):
        ipda = V.ix_pda(tx, n)
        ix = Instruction(V3, V.D("add_instruction") + V.incoming(prog, keys, data_), [
            AccountMeta(ms, False, False), AccountMeta(tx, False, True),
            AccountMeta(ipda, False, True), AccountMeta(creator.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])
        return ipda, A.send(A.tx_of([ix], creator, [creator]))

    i1, _ = add(SYS_ID, [V.meta(vault, True, True), V.meta(r1.pubkey(), False, True)],
                V.sol_transfer(100_000_000), 1)
    i2, _ = add(SYS_ID, [V.meta(vault, True, True), V.meta(r2.pubkey(), False, True)],
                V.sol_transfer(100_000_000), 2)

    ix = Instruction(V3, V.D("activate_transaction"), [
        AccountMeta(ms, False, False), AccountMeta(tx, False, True),
        AccountMeta(creator.pubkey(), True, True)])
    print("activate:", A.send(A.tx_of([ix], creator, [creator])))
    ix = Instruction(V3, V.D("approve_transaction"), [
        AccountMeta(ms, False, False), AccountMeta(tx, False, True),
        AccountMeta(creator.pubkey(), True, True)])
    print("approve:", A.send(A.tx_of([ix], creator, [creator])))

    def exec_one(ipda, recipient):
        ix = Instruction(V3, V.D("execute_instruction"), [
            AccountMeta(ms, False, True), AccountMeta(tx, False, True),
            AccountMeta(ipda, False, True), AccountMeta(creator.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False), AccountMeta(vault, False, True),
            AccountMeta(recipient, False, True)])
        return A.send(A.tx_of([ix], creator, [creator]))

    def exec_all():
        remain = [AccountMeta(i1, False, False), AccountMeta(SYS_ID, False, False),
                  AccountMeta(vault, False, True), AccountMeta(r1.pubkey(), False, True),
                  AccountMeta(i2, False, False), AccountMeta(SYS_ID, False, False),
                  AccountMeta(vault, False, True), AccountMeta(r2.pubkey(), False, True)]
        ix = Instruction(V3, V.D("execute_transaction") + struct.pack("<I", 8) + bytes(range(8)), [
            AccountMeta(ms, False, True), AccountMeta(tx, False, True),
            AccountMeta(creator.pubkey(), True, True)] + remain)
        return A.send(A.tx_of([ix], creator, [creator]))

    b1 = A.balance(r1.pubkey())
    print("\nE1 execute_instruction #1:", exec_one(i1, r1.pubkey()),
          " r1 +", A.balance(r1.pubkey()) - b1)

    b1b = A.balance(r1.pubkey())
    e2 = exec_all()
    print("E2 execute_transaction after partial execution:", e2,
          " r1 +", A.balance(r1.pubkey()) - b1b,
          " ->", "AS EXPECTED (6012 PartialExecution, no double pay)"
          if e2 == {'InstructionError': [0, {'Custom': 6012}]} else "UNEXPECTED")

    b1c = A.balance(r1.pubkey())
    e3 = exec_one(i1, r1.pubkey())
    print("E3 re-execute instruction #1:", e3, " r1 +", A.balance(r1.pubkey()) - b1c,
          " ->", "AS EXPECTED (replay blocked)" if e3 is not None else "UNEXPECTED")

    # the next instruction must still work
    b2 = A.balance(r2.pubkey())
    e4 = exec_one(i2, r2.pubkey())
    print("E4 execute_instruction #2 (legit):", e4, " r2 +", A.balance(r2.pubkey()) - b2)


if __name__ == "__main__":
    main()
