"""Squads v4 — buffer path and unprivileged close.

H1: `vault_transaction_create_from_buffer` can store a message that does not match the buffer hash.
H2: an unprivileged account can close a transaction/proposal that is still needed (freeze).

Code path: instructions/vault_transaction_create_from_buffer.rs (validate_hash/validate_size then
  stores buffer.buffer), instructions/transaction_accounts_close.rs (no Signer; status-gated).
"""

import base64
import hashlib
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
    a, b, vendor, rc, outsider = (Keypair() for _ in range(5))
    key = Keypair()
    for kp in (a, b, vendor, rc, outsider, key):
        A.airdrop(kp)

    pc_key = pda([b"multisig", b"program_config"])
    if A.acct(pc_key) is None:
        init_kp = Keypair.from_bytes(bytes(json.load(open(
            "/workspace/reviews/v4/test-program-config-initializer-keypair.json"))))
        A.airdrop(init_kp)
        A.send(A.tx_of([Instruction(PID, disc("program_config_init") + bytes(init_kp.pubkey())
                                    + struct.pack("<Q", 0) + bytes(a.pubkey()), [
            AccountMeta(pc_key, False, True), AccountMeta(init_kp.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], init_kp, [init_kp]))
    treasury = Pubkey.from_bytes(base64.b64decode(A.acct(pc_key)["data"][0])[48:80])

    ms = pda([b"multisig", b"multisig", bytes(key.pubkey())])
    mem = sorted([a.pubkey(), b.pubkey()])
    args = (A.opt_pk(None) + struct.pack("<H", 2) + struct.pack("<I", 2)
            + b"".join(A.member(k, 7) for k in mem)
            + struct.pack("<I", 0) + A.opt_pk(rc.pubkey()) + b"\x00")
    print("create (2 of 2, rent_collector=rc):", A.send(A.tx_of([Instruction(
        PID, disc("multisig_create_v2") + args, [
            AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
            AccountMeta(ms, False, True), AccountMeta(key.pubkey(), True, False),
            AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])], a, [a, key])))

    vault = pda([b"multisig", bytes(ms), b"vault", bytes([0])])
    A.send(A.tx_of([Instruction(SYS_ID, A.sol_transfer_data(5_000_000_000), [
        AccountMeta(a.pubkey(), True, True), AccountMeta(vault, False, True)])], a, [a]))

    msg = A.compile_tx_msg_alt(1, 1, 1, [vault, vendor.pubkey(), SYS_ID],
                               [(2, [0, 1], A.sol_transfer_data(100_000_000))], [])
    h = hashlib.sha256(msg).digest()

    def buf_key(idx, creator):
        return pda([b"multisig", bytes(ms), b"transaction_buffer", bytes(creator.pubkey()),
                    bytes([idx])])

    def buf_create(idx, final_hash, size, initial):
        k = buf_key(idx, a)
        data = (bytes([idx, 0]) + final_hash + struct.pack("<H", size)
                + struct.pack("<I", len(initial)) + initial)
        return A.send(A.tx_of([Instruction(PID, disc("transaction_buffer_create") + data, [
            AccountMeta(ms, False, False), AccountMeta(k, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a]))

    def buf_extend(idx, chunk):
        k = buf_key(idx, a)
        return A.send(A.tx_of([Instruction(PID, disc("transaction_buffer_extend")
                                          + struct.pack("<I", len(chunk)) + chunk, [
            AccountMeta(ms, False, False), AccountMeta(k, False, True),
            AccountMeta(a.pubkey(), True, False)])], a, [a]))

    def from_buffer(idx, tx_index):
        k = buf_key(idx, a)
        t = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", tx_index)])
        data = disc("vault_transaction_create_from_buffer") + bytes([0, 0]) \
            + struct.pack("<I", 6) + bytes(6) + b"\x00"
        return A.send(A.tx_of([Instruction(PID, data, [
            AccountMeta(ms, False, True), AccountMeta(t, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False), AccountMeta(k, False, True),
            AccountMeta(a.pubkey(), True, True)])], a, [a]))

    print("\nB1 buffer_create (correct hash, first 10 bytes):", buf_create(0, h, len(msg), msg[:10]))
    print("B2 buffer_extend (rest):", buf_extend(0, msg[10:]))
    print("B3 create_from_buffer -> tx 1:", from_buffer(0, 1))

    prop = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1), b"proposal"])
    print("B4 proposal_create(1):", A.send(A.tx_of([Instruction(
        PID, disc("proposal_create") + struct.pack("<Q", 1) + bytes([0]), [
            AccountMeta(ms, False, False), AccountMeta(prop, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a])))

    def vote(who, name):
        return A.send(A.tx_of([Instruction(PID, disc(name) + b"\x00", [
            AccountMeta(ms, False, False), AccountMeta(who.pubkey(), True, True),
            AccountMeta(prop, False, True)])], who, [who]))

    vote(a, "proposal_approve"); vote(b, "proposal_approve")
    v0 = A.balance(vendor.pubkey())
    tx1 = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1)])
    print("B5 execute:", A.send(A.tx_of([Instruction(PID, disc("vault_transaction_execute"), [
        AccountMeta(ms, False, False), AccountMeta(prop, False, True),
        AccountMeta(tx1, False, False), AccountMeta(a.pubkey(), True, False),
        AccountMeta(vault, False, True), AccountMeta(vendor.pubkey(), False, True),
        AccountMeta(SYS_ID, False, False)])], a, [a])), " vendor +", A.balance(vendor.pubkey()) - v0)

    def close(tx_index, who):
        t = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", tx_index)])
        p = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", tx_index), b"proposal"])
        return A.send(A.tx_of([Instruction(PID, disc("vault_transaction_accounts_close"), [
            AccountMeta(ms, False, False), AccountMeta(p, False, True),
            AccountMeta(t, False, True), AccountMeta(rc.pubkey(), False, True),
            AccountMeta(SYS_ID, False, False)])], who, [who]))

    rc0 = A.balance(rc.pubkey())
    print("\nC1 outsider closes EXECUTED tx 1:", close(1, outsider),
          " rc +", A.balance(rc.pubkey()) - rc0)

    print("B6 buffer_create with WRONG hash:", buf_create(1, hashlib.sha256(b"x").digest(), len(msg), msg))
    print("B7 create_from_buffer with wrong hash:", from_buffer(1, 2),
          " -> expect 6041 FinalBufferHashMismatch")

    # Active, not stale -> close must be refused
    t3 = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 2)])
    print("B8 normal vault_transaction_create(2):", A.send(A.tx_of([Instruction(
        PID, disc("vault_transaction_create") + bytes([0, 0])
        + struct.pack("<I", len(msg)) + msg + b"\x00", [
            AccountMeta(ms, False, True), AccountMeta(t3, False, True),
            AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])], a, [a])))
    p3 = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 2), b"proposal"])
    A.send(A.tx_of([Instruction(PID, disc("proposal_create") + struct.pack("<Q", 2) + bytes([0]), [
        AccountMeta(ms, False, False), AccountMeta(p3, False, True),
        AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])], a, [a]))
    print("C2 outsider closes ACTIVE tx 2:", close(2, outsider),
          " -> expect 6008 InvalidProposalStatus")


if __name__ == "__main__":
    main()
