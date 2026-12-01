"""Squads v4 — mutation fuzzer for panics.

For each fund-moving instruction and the TransactionMessage parser, take a valid base call and
systematically drop each account, substitute each non-signer account, truncate the args at every
length, and push amount/message extremes. A clean Anchor error is fine; `ProgramFailedToComplete`
or a "panicked at" log is a finding.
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
disc, pda, bvec = C.disc, C.pda, C.bvec
PANICS = []
COUNT = [0]


def is_panic(err, logs):
    if isinstance(err, dict):
        ie = err.get("InstructionError")
        if ie and isinstance(ie, list) and len(ie) == 2:
            if ie[1] == "ProgramFailedToComplete":
                return True
            if isinstance(ie[1], dict) and ie[1].get("Custom") == 0:
                return True
    return any("panicked at" in l or "SBF program panicked" in l for l in logs)


def run(label, data, metas, payer, signers):
    COUNT[0] += 1
    try:
        err, logs = A.simulate(A.tx_of([Instruction(PID, data, metas)], payer, signers))
    except Exception:
        return
    if is_panic(err, logs):
        hits = [l for l in logs if "panicked" in l or "panicked at" in l]
        PANICS.append((label, err, hits))
        print(f"  !! PANIC {label}: {err} {hits[:2]}")


def fuzz(label, data, metas, payer, signers, mutate_args=True):
    ctrl = None
    try:
        ctrl = A.simulate(A.tx_of([Instruction(PID, data, metas)], payer, signers))[0]
    except Exception:
        pass
    print(f"[{label}] control -> {ctrl}  (accounts={len(metas)}, data={len(data)}B)")
    for i in range(len(metas)):
        run(f"{label} drop#{i}", data, metas[:i] + metas[i + 1:], payer, signers)
    for i in range(len(metas)):
        if metas[i].is_signer:
            continue
        m = list(metas)
        m[i] = AccountMeta(Keypair().pubkey(), False, metas[i].is_writable)
        run(f"{label} sub#{i}", data, m, payer, signers)
    if mutate_args:
        for L in range(len(data)):
            run(f"{label} trunc#{L}", data[:L], metas, payer, signers)
        run(f"{label} +zeros", data + b"\x00" * 32, metas, payer, signers)


def main():
    a, b, vendor, cfg = (Keypair() for _ in range(4))
    ms_key, sl_key = Keypair(), Keypair()
    for kp in (a, b, vendor, cfg, ms_key, sl_key):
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

    ms = pda([b"multisig", b"multisig", bytes(ms_key.pubkey())])
    mem = sorted([a.pubkey(), b.pubkey()])
    args = (A.opt_pk(cfg.pubkey()) + struct.pack("<H", 2) + struct.pack("<I", 2)
            + b"".join(A.member(k, 7) for k in mem)
            + struct.pack("<I", 0) + A.opt_pk(None) + b"\x00")
    print("create:", A.send(A.tx_of([Instruction(PID, disc("multisig_create_v2") + args, [
        AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms, False, True), AccountMeta(ms_key.pubkey(), True, False),
        AccountMeta(a.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])],
        a, [a, ms_key])))

    vault = pda([b"multisig", bytes(ms), b"vault", bytes([0])])
    A.send(A.tx_of([Instruction(SYS_ID, A.sol_transfer_data(5_000_000_000), [
        AccountMeta(a.pubkey(), True, True), AccountMeta(vault, False, True)])], a, [a]))

    sl = pda([b"multisig", bytes(ms), b"spending_limit", bytes(sl_key.pubkey())])
    sl_args = (bytes(sl_key.pubkey()) + bytes([0]) + bytes(Pubkey.default())
               + struct.pack("<Q", 1_000_000_000) + bytes([1])
               + bvec([a.pubkey()], lambda k: bytes(k)) + bvec([], lambda k: bytes(k)) + b"\x00")
    print("add SL:", A.send(A.tx_of([Instruction(PID, disc("multisig_add_spending_limit") + sl_args, [
        AccountMeta(ms, False, False), AccountMeta(cfg.pubkey(), True, False),
        AccountMeta(sl, False, True), AccountMeta(cfg.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])], cfg, [cfg])))

    sl_data = disc("spending_limit_use") + struct.pack("<Q", 100_000_000) + bytes([9]) + b"\x00"
    sl_metas = [AccountMeta(ms, False, False), AccountMeta(a.pubkey(), True, False),
                AccountMeta(sl, False, True), AccountMeta(vault, False, True),
                AccountMeta(vendor.pubkey(), False, True), AccountMeta(SYS_ID, False, False)]
    fuzz("sl_use", sl_data, sl_metas, a, [a])
    for amt in (0, 1, 2**64 - 1, 1_000_000_001, 1_000_000_000):
        run(f"sl_use amt={amt}", disc("spending_limit_use") + struct.pack("<Q", amt)
            + bytes([9]) + b"\x00", sl_metas, a, [a])

    msg = A.compile_tx_msg_alt(1, 1, 1, [vault, vendor.pubkey(), SYS_ID],
                               [(2, [0, 1], A.sol_transfer_data(100_000_000))], [])
    tx1 = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1)])
    prop1 = pda([b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1), b"proposal"])
    vtc = disc("vault_transaction_create") + bytes([0, 0]) + struct.pack("<I", len(msg)) + msg + b"\x00"
    vtc_metas = [AccountMeta(ms, False, True), AccountMeta(tx1, False, True),
                 AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
                 AccountMeta(SYS_ID, False, False)]
    fuzz("vtx_create(parser)", vtc, vtc_metas, a, [a])
    for L in range(len(msg)):
        d = disc("vault_transaction_create") + bytes([0, 0]) + struct.pack("<I", L) + msg[:L] + b"\x00"
        run(f"vtx_create msg_trunc#{L}", d, vtc_metas, a, [a])

    print("real create:", A.send(A.tx_of([Instruction(PID, vtc, vtc_metas)], a, [a])))
    A.send(A.tx_of([Instruction(PID, disc("proposal_create") + struct.pack("<Q", 1) + bytes([0]), [
        AccountMeta(ms, False, False), AccountMeta(prop1, False, True),
        AccountMeta(a.pubkey(), True, False), AccountMeta(a.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])], a, [a]))
    for who in (a, b):
        A.send(A.tx_of([Instruction(PID, disc("proposal_approve") + b"\x00", [
            AccountMeta(ms, False, False), AccountMeta(who.pubkey(), True, True),
            AccountMeta(prop1, False, True)])], who, [who]))

    ex_metas = [AccountMeta(ms, False, False), AccountMeta(prop1, False, True),
                AccountMeta(tx1, False, False), AccountMeta(a.pubkey(), True, False),
                AccountMeta(vault, False, True), AccountMeta(vendor.pubkey(), False, True),
                AccountMeta(SYS_ID, False, False)]
    fuzz("vtx_execute", disc("vault_transaction_execute"), ex_metas, a, [a], mutate_args=False)

    print(f"\n==== simulations={COUNT[0]}  panics={len(PANICS)}")
    for p in PANICS:
        print("  ", p)


if __name__ == "__main__":
    main()
