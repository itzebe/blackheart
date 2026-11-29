"""Squads v3 (`squads-mpl`, SMPLecH…) — executed authorization campaign.

Runs against the REAL mainnet bytecode (fetched from mainnet RPC, sha256 757fb8ad…) deployed to
a local validator. Tests the guards the source review identified, plus the two escalation shapes
that would pay: config mutation without the multisig PDA, and callee re-entry into the execute
endpoints from an authority-0 transaction.
"""

import base64
import hashlib
import struct
import sys

sys.path.insert(0, ".")

import sqd_alt as A
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID

V3 = Pubkey.from_string("SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu")


def D(n):
    return hashlib.sha256(("global:" + n).encode()).digest()[:8]


def pda(seeds):
    return Pubkey.find_program_address(seeds, V3)[0]


def ms_pda(create_key):
    return pda([b"squad", bytes(create_key), b"multisig"])


def tx_pda(ms, idx):
    return pda([b"squad", bytes(ms), struct.pack("<I", idx), b"transaction"])


def ix_pda(tx, idx):
    return pda([b"squad", bytes(tx), bytes([idx]), b"instruction"])


def authority_pda(ms, idx):
    return pda([b"squad", bytes(ms), struct.pack("<I", idx), b"authority"])


def meta(pk, signer=False, writable=False):
    return bytes(pk) + bytes([1 if signer else 0, 1 if writable else 0])


def incoming(program_id, keys, data):
    out = bytes(program_id) + struct.pack("<I", len(keys))
    out += b"".join(keys)
    out += struct.pack("<I", len(data)) + data
    return out


def bvec(items):
    return struct.pack("<I", len(items)) + b"".join(bytes(i) for i in items)


def sol_transfer(lamports):
    return struct.pack("<I", 2) + struct.pack("<Q", lamports)


def main():
    creator, member_b, outsider, recipient, recipient2 = (Keypair() for _ in range(5))
    create_key = Keypair()
    for kp in (creator, member_b, outsider, recipient, recipient2, create_key):
        A.airdrop(kp)

    print("solana-core:", A.rpc("getVersion", []).get("result", {}).get("solana-core"))
    ms = ms_pda(create_key.pubkey())

    # ---- create: 2 members, threshold 1 ---------------------------------
    data = (D("create") + struct.pack("<H", 1) + bytes(create_key.pubkey())
            + bvec(sorted([creator.pubkey(), member_b.pubkey()]))
            + struct.pack("<I", 0))
    ix = Instruction(V3, data, [AccountMeta(ms, False, True),
                                AccountMeta(creator.pubkey(), True, True),
                                AccountMeta(SYS_ID, False, False)])
    print("create:", A.send(A.tx_of([ix], creator, [creator])))

    vault = authority_pda(ms, 1)
    ix = Instruction(SYS_ID, sol_transfer(5_000_000_000), [
        AccountMeta(creator.pubkey(), True, True), AccountMeta(vault, False, True)])
    print("fund authority-1:", A.send(A.tx_of([ix], creator, [creator])), "bal", A.balance(vault))

    results = {}

    def report(name, err, expect_err, note):
        ok = (err is not None) == expect_err
        results[name] = ok
        print(f"{name:52s} err={err}  -> {'AS EXPECTED' if ok else 'UNEXPECTED'}   ({note})")

    def ms_tx_index():
        d = base64.b64decode(A.acct(ms)["data"][0])
        return struct.unpack("<I", d[12:16])[0]

    def new_tx(authority_index, creator_kp=creator):
        idx = ms_tx_index() + 1
        tx = tx_pda(ms, idx)
        ix = Instruction(V3, D("create_transaction") + struct.pack("<I", authority_index), [
            AccountMeta(ms, False, True), AccountMeta(tx, False, True),
            AccountMeta(creator_kp.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
        return tx, A.send(A.tx_of([ix], creator_kp, [creator_kp]))

    def add_ix(tx, prog, keys, data_, signer=creator, i_idx=1):
        ipda = ix_pda(tx, i_idx)
        ix = Instruction(V3, D("add_instruction") + incoming(prog, keys, data_), [
            AccountMeta(ms, False, False), AccountMeta(tx, False, True),
            AccountMeta(ipda, False, True), AccountMeta(signer.pubkey(), True, True),
            AccountMeta(SYS_ID, False, False)])
        return ipda, A.send(A.tx_of([ix], signer, [signer]))

    def activate(tx, signer=creator):
        ix = Instruction(V3, D("activate_transaction"), [
            AccountMeta(ms, False, False), AccountMeta(tx, False, True),
            AccountMeta(signer.pubkey(), True, True)])
        return A.send(A.tx_of([ix], signer, [signer]))

    def approve(tx, signer):
        ix = Instruction(V3, D("approve_transaction"), [
            AccountMeta(ms, False, False), AccountMeta(tx, False, True),
            AccountMeta(signer.pubkey(), True, True)])
        return A.send(A.tx_of([ix], signer, [signer]))

    def execute(tx, remain, account_list, signer=creator):
        ix = Instruction(V3, D("execute_transaction") + struct.pack("<I", len(account_list))
                         + bytes(account_list), [
                             AccountMeta(ms, False, True), AccountMeta(tx, False, True),
                             AccountMeta(signer.pubkey(), True, True)] + remain)
        return A.send(A.tx_of([ix], signer, [signer]))

    # ================= V1: control, authority-1 transfer =================
    tx1, e = new_tx(1)
    print("create_transaction(1, auth=1):", e)
    ipda1, e = add_ix(tx1, SYS_ID, [meta(vault, True, True), meta(recipient.pubkey(), False, True)],
                      sol_transfer(100_000_000))
    print("add_instruction:", e)
    print("activate:", activate(tx1))
    print("approve(A):", approve(tx1, creator))

    remain = [AccountMeta(ipda1, False, False), AccountMeta(SYS_ID, False, False),
              AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, True)]
    before = A.balance(recipient.pubkey())
    report("V1 control: execute 0.1 SOL -> recipient", execute(tx1, remain, [0, 1, 2, 3]), False,
           "must succeed")
    print("     recipient +", A.balance(recipient.pubkey()) - before)

    # ================= V2: re-execution ==================================
    report("V2 re-execute same transaction", execute(tx1, remain, [0, 1, 2, 3]), True,
           "status must be ExecuteReady")

    # ================= V3: non-member approval ===========================
    tx2, _ = new_tx(1)
    add_ix(tx2, SYS_ID, [meta(vault, True, True), meta(recipient.pubkey(), False, True)],
           sol_transfer(100_000_000))
    activate(tx2)
    report("V3 approve by non-member", approve(tx2, outsider), True, "KeyNotInMultisig")
    print("approve(B) -> ExecuteReady:", approve(tx2, member_b))

    # ================= V4/V5: direct config mutation =====================
    ix = Instruction(V3, D("change_threshold") + struct.pack("<H", 2), [
        AccountMeta(ms, False, True)])
    report("V4 change_threshold signed by a MEMBER (not ms PDA)",
           A.send(A.tx_of([ix], creator, [creator])), True, "MsAuth needs the ms PDA as signer")

    RENT = Pubkey.from_string("SysvarRent111111111111111111111111111111111")
    ix = Instruction(V3, D("add_member") + bytes(outsider.pubkey()), [
        AccountMeta(ms, False, True), AccountMeta(RENT, False, False),
        AccountMeta(SYS_ID, False, False)])
    report("V5 add_member signed by a MEMBER",
           A.send(A.tx_of([ix], creator, [creator])), True, "MsAuthRealloc needs the ms PDA")

    # ================= V6: add_instruction after activation ==============
    _, e = add_ix(tx2, SYS_ID, [meta(vault, True, True), meta(recipient2.pubkey(), False, True)],
                  sol_transfer(1_000_000_000), i_idx=2)
    report("V6 add_instruction to an ACTIVE transaction", e, True, "status must be Draft")

    # ================= V7: account substitution at execute ===============
    ipda2 = ix_pda(tx2, 1)
    bad = [AccountMeta(ipda2, False, False), AccountMeta(SYS_ID, False, False),
           AccountMeta(vault, False, True), AccountMeta(recipient2.pubkey(), False, True)]
    report("V7 substitute recipient at execute time", execute(tx2, bad, [0, 1, 2, 3]), True,
           "account keys must match the stored instruction")

    # ================= V8: instruction account substitution ==============
    fake = Keypair().pubkey()
    bad2 = [AccountMeta(fake, False, False), AccountMeta(SYS_ID, False, False),
            AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, True)]
    report("V8 substitute the MsInstruction account", execute(tx2, bad2, [0, 1, 2, 3]), True,
           "instruction PDA must match")

    # ================= V9: authority-0 callee re-entry into execute ======
    tx3, e = new_tx(0)
    print("create_transaction(3, auth=0):", e)
    inner = D("execute_transaction") + struct.pack("<I", 0)
    _, e = add_ix(tx3, V3, [meta(ms, False, True), meta(tx2, False, True),
                            meta(creator.pubkey(), True, True)], inner)
    print("add_instruction(auth=0, program=squads-mpl):", e)
    activate(tx3)
    approve(tx3, creator)
    ipda3 = ix_pda(tx3, 1)
    report("V9 authority-0 executes execute_transaction",
           execute(tx3, [AccountMeta(ipda3, False, False), AccountMeta(V3, False, False),
                         AccountMeta(ms, False, True), AccountMeta(tx2, False, True),
                         AccountMeta(creator.pubkey(), True, True)], [0, 1, 2, 3, 4]), True,
           "blacklisted discriminator must fire")

    # ================= V10: authority-0 to a foreign program =============
    tx4, _ = new_tx(0)
    _, e = add_ix(tx4, SYS_ID, [meta(vault, True, True), meta(recipient.pubkey(), False, True)],
                  sol_transfer(1_000_000_000))
    report("V10 authority-0 instruction to a foreign program", e, True,
           "program_id must equal squads-mpl")

    # tx6 stays Active across the config change (for V12)
    tx6, _ = new_tx(1)
    add_ix(tx6, SYS_ID, [meta(vault, True, True), meta(recipient.pubkey(), False, True)],
           sol_transfer(100_000_000))
    print("activate(tx6):", activate(tx6))

    # ================= V11: legitimate self-CPI config change ============
    tx5, _ = new_tx(0)
    _, e = add_ix(tx5, V3, [meta(ms, True, True)], D("change_threshold") + struct.pack("<H", 2))
    print("add_instruction(auth=0, change_threshold):", e)
    activate(tx5)
    approve(tx5, creator)
    ipda5 = ix_pda(tx5, 1)
    report("V11 config change via the ms PDA (legitimate)",
           execute(tx5, [AccountMeta(ipda5, False, False), AccountMeta(V3, False, False),
                         AccountMeta(ms, False, True)], [0, 1, 2]), False, "must succeed")

    # ================= V12: stale transaction after config change ========
    e12 = approve(tx6, member_b)
    print("V12 approve a pre-change Active transaction        err=%s  -> %s   (must be 6008 DeprecatedTransaction)"
          % (e12, "AS EXPECTED" if e12 == {'InstructionError': [0, {'Custom': 6008}]} else "UNEXPECTED"))
    results["V12"] = e12 == {'InstructionError': [0, {'Custom': 6008}]}

    # ============ V13: READY transaction executed after a config change ============
    # Neodyme NP5: a transaction approved before a config change may still execute.
    tx7, e = new_tx(1)
    ipda7, e = add_ix(tx7, SYS_ID, [meta(vault, True, True), meta(recipient.pubkey(), False, True)],
                      sol_transfer(100_000_000))
    activate(tx7)
    approve(tx7, creator)
    approve(tx7, member_b)          # threshold is 2 after V11 -> ExecuteReady
    tx8, _ = new_tx(0)
    _, e = add_ix(tx8, V3, [meta(ms, True, True)], D("change_threshold") + struct.pack("<H", 1))
    activate(tx8)
    approve(tx8, creator)
    approve(tx8, member_b)
    ipda8 = ix_pda(tx8, 1)
    print("V13 config change #2:", execute(tx8, [AccountMeta(ipda8, False, False),
                                                 AccountMeta(V3, False, False),
                                                 AccountMeta(ms, False, True)], [0, 1, 2]))
    b7 = A.balance(recipient.pubkey())
    e13 = execute(tx7, [AccountMeta(ipda7, False, False), AccountMeta(SYS_ID, False, False),
                        AccountMeta(vault, False, True), AccountMeta(recipient.pubkey(), False, True)],
                  [0, 1, 2, 3])
    print("V13 READY tx executed after config change        err=%s  recipient +%d   (NP5: documented, executes)"
          % (e13, A.balance(recipient.pubkey()) - b7))
    results["V13"] = e13 is None

    print("\nsummary:", sum(results.values()), "/", len(results), "as expected")
    for k, v in results.items():
        if not v:
            print("  UNEXPECTED:", k)


if __name__ == "__main__":
    main()
