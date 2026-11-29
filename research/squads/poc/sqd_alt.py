"""Squads v4 — address-lookup-table message: can the table be substituted at execution?

An ALT message does NOT contain the resolved account pubkeys: it carries a table key plus
indices. The resolved accounts come from the on-chain table at execution time. If the program
failed to bind the passed table to `message.address_table_lookups[i].account_key`, an executor
could pass their own table and redirect an approved transfer. That is the $300k class.
"""

import base64
import json
import struct
import time
import urllib.request

from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID
from solders.transaction import Transaction

RPC = "http://127.0.0.1:8899"
PID = Pubkey.from_string("GyhGAqjokLwF9UXdQ2dR5Zwiup242j4mX4J1tSMKyAmD")  # testing-feature build
ALT_ID = Pubkey.from_string("AddressLookupTab1e1111111111111111111111111")


def rpc(method, params):
    req = urllib.request.Request(
        RPC,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"content-type": "application/json"},
    )
    return json.loads(urllib.request.urlopen(req, timeout=60).read())


# discriminators are sha256("global:<name>")[:8]; computed locally to avoid trusting a list
import hashlib


def _d(name):
    return hashlib.sha256(("global:" + name).encode()).digest()[:8]


_DISC = {n: _d(n) for n in [
    "program_config_init", "multisig_create_v2", "vault_transaction_create",
    "proposal_create", "proposal_approve", "vault_transaction_execute",
]}


def opt_pk(p):
    return b"\x00" if p is None else b"\x01" + bytes(p)


def member(k, mask=7):
    return bytes(k) + bytes([mask])


def blockhash():
    return Hash.from_string(rpc("getLatestBlockhash", [])["result"]["value"]["blockhash"])


def wait(sig, tries=200):
    for _ in range(tries):
        r = rpc("getSignatureStatuses", [[sig], {"searchTransactionHistory": True}])["result"]["value"][0]
        if r and r["confirmationStatus"] in ("confirmed", "finalized"):
            return r["err"]
        time.sleep(0.25)
    return "timeout"


def balance(pk):
    return rpc("getBalance", [str(pk), {"commitment": "confirmed"}])["result"]["value"]


def airdrop(kp, sol=100.0):
    sig = rpc("requestAirdrop", [str(kp.pubkey()), int(sol * 1e9)])["result"]
    wait(sig)


def acct(pk):
    return rpc("getAccountInfo", [str(pk), {"encoding": "base64", "commitment": "confirmed"}])["result"]["value"]


def send(tx):
    try:
        sig = str(tx.signatures[0])
        rpc("sendTransaction", [base64.b64encode(bytes(tx)).decode(),
                                {"encoding": "base64", "skipPreflight": True}])
        return wait(sig)
    except Exception as e:
        return f"send-error {e}"


def simulate(tx):
    r = rpc("simulateTransaction", [base64.b64encode(bytes(tx)).decode(),
                                    {"encoding": "base64", "sigVerify": False,
                                     "replaceRecentBlockhash": True,
                                     "commitment": "confirmed"}])["result"]["value"]
    return r["err"], (r.get("logs") or [])


def tx_of(ixs, payer, signers):
    return Transaction.new_signed_with_payer(ixs, payer.pubkey(), signers, blockhash())


def sol_transfer_data(lamports):
    return struct.pack("<I", 2) + struct.pack("<Q", lamports)


def compile_tx_msg_alt(num_signers, num_writable_signers, num_writable_non_signers,
                       keys, ixs, lookups):
    out = bytes([num_signers, num_writable_signers, num_writable_non_signers])
    out += bytes([len(keys)]) + b"".join(bytes(k) for k in keys)
    out += bytes([len(ixs)])
    for (pidx, aidxs, data) in ixs:
        out += bytes([pidx]) + bytes([len(aidxs)]) + bytes(aidxs)
        out += struct.pack("<H", len(data)) + data
    out += bytes([len(lookups)])
    for (table, w_idx, r_idx) in lookups:
        out += bytes(table)
        out += bytes([len(w_idx)]) + bytes(w_idx)
        out += bytes([len(r_idx)]) + bytes(r_idx)
    return out


def alt_create(authority, payer, recent_slot):
    table, bump = Pubkey.find_program_address(
        [bytes(authority.pubkey()), struct.pack("<Q", recent_slot)], ALT_ID)
    data = struct.pack("<I", 0) + struct.pack("<Q", recent_slot) + bytes([bump])
    ix = Instruction(ALT_ID, data, [
        AccountMeta(table, False, True),
        AccountMeta(authority.pubkey(), True, False),
        AccountMeta(payer.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    return table, send(tx_of([ix], payer, [authority, payer]))


def alt_extend(table, authority, payer, addrs):
    data = struct.pack("<I", 2) + struct.pack("<Q", len(addrs)) + b"".join(bytes(a) for a in addrs)
    ix = Instruction(ALT_ID, data, [
        AccountMeta(table, False, True),
        AccountMeta(authority.pubkey(), True, False),
        AccountMeta(payer.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    return send(tx_of([ix], payer, [authority, payer]))


def main():
    member_kp, vendor, attacker = Keypair(), Keypair(), Keypair()
    create_key = Keypair()
    for kp in (member_kp, vendor, attacker, create_key):
        airdrop(kp)

    print("solana-core:", rpc("getVersion", []).get("result", {}).get("solana-core"))

    # ---- program config -------------------------------------------------
    pc_key = Pubkey.find_program_address([b"multisig", b"program_config"], PID)[0]
    if acct(pc_key) is None:
        init_kp = Keypair.from_bytes(bytes(json.load(
            open("/workspace/reviews/v4/test-program-config-initializer-keypair.json"))))
        airdrop(init_kp)
        data = _DISC["program_config_init"] + bytes(init_kp.pubkey()) + struct.pack("<Q", 0) + bytes(member_kp.pubkey())
        ix = Instruction(PID, data, [AccountMeta(pc_key, False, True),
                                     AccountMeta(init_kp.pubkey(), True, True),
                                     AccountMeta(SYS_ID, False, False)])
        print("program_config_init:", send(tx_of([ix], init_kp, [init_kp])))
    pc = base64.b64decode(acct(pc_key)["data"][0])
    treasury = Pubkey.from_bytes(pc[48:80])

    # ---- multisig: 1 member, threshold 1 (autonomous) -------------------
    ms = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], PID)[0]
    args = (opt_pk(None) + struct.pack("<H", 1) + struct.pack("<I", 1) + member(member_kp.pubkey())
            + struct.pack("<I", 0) + opt_pk(None) + b"\x00")
    ix = Instruction(PID, _DISC["multisig_create_v2"] + args, [
        AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms, False, True), AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(member_kp.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    err = send(tx_of([ix], member_kp, [member_kp, create_key]))
    print("multisig_create_v2:", err)
    assert err is None, err

    vault = Pubkey.find_program_address([b"multisig", bytes(ms), b"vault", bytes([0])], PID)[0]
    ix = Instruction(SYS_ID, sol_transfer_data(5_000_000_000), [
        AccountMeta(member_kp.pubkey(), True, True), AccountMeta(vault, False, True)])
    print("fund vault:", send(tx_of([ix], member_kp, [member_kp])), "balance:", balance(vault))

    # ---- two lookup tables: honest (vendor) and attacker ------------------
    slot = rpc("getSlot", [])["result"]
    alt_a, e = alt_create(member_kp, member_kp, slot)
    print("create ALT-A:", e, alt_a)
    alt_b, e = alt_create(attacker, attacker, slot)
    print("create ALT-B:", e, alt_b)
    print("extend ALT-A:", alt_extend(alt_a, member_kp, member_kp, [vendor.pubkey()]))
    print("extend ALT-B:", alt_extend(alt_b, attacker, attacker, [attacker.pubkey()]))
    assert acct(alt_a) and acct(alt_b)

    # ---- message: vault -> vendor 0.1 SOL, vendor loaded from ALT-A ------
    # static keys: [vault(signer,writable), system_program]; loaded writable: [vendor]
    msg = compile_tx_msg_alt(
        1, 1, 0, [vault, SYS_ID],
        [(1, [0, 2], sol_transfer_data(100_000_000))],
        [(alt_a, [0], [])])

    tx_key = Pubkey.find_program_address(
        [b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1)], PID)[0]
    prop_key = Pubkey.find_program_address(
        [b"multisig", bytes(ms), b"transaction", struct.pack("<Q", 1), b"proposal"], PID)[0]

    a = bytes([0]) + bytes([0]) + struct.pack("<I", len(msg)) + msg + b"\x00"
    ix = Instruction(PID, _DISC["vault_transaction_create"] + a, [
        AccountMeta(ms, False, True), AccountMeta(tx_key, False, True),
        AccountMeta(member_kp.pubkey(), True, False), AccountMeta(member_kp.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    print("vault_transaction_create:", send(tx_of([ix], member_kp, [member_kp])))

    ix = Instruction(PID, _DISC["proposal_create"] + struct.pack("<Q", 1) + bytes([0]), [
        AccountMeta(ms, False, False), AccountMeta(prop_key, False, True),
        AccountMeta(member_kp.pubkey(), True, False), AccountMeta(member_kp.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    print("proposal_create:", send(tx_of([ix], member_kp, [member_kp])))

    ix = Instruction(PID, _DISC["proposal_approve"] + b"\x00", [
        AccountMeta(ms, False, False), AccountMeta(member_kp.pubkey(), True, True),
        AccountMeta(prop_key, False, True)])
    print("proposal_approve:", send(tx_of([ix], member_kp, [member_kp])))

    def exec_ix(remain):
        return Instruction(PID, _DISC["vault_transaction_execute"], [
            AccountMeta(ms, False, False), AccountMeta(prop_key, False, True),
            AccountMeta(tx_key, False, False), AccountMeta(member_kp.pubkey(), True, False),
        ] + remain)

    # remaining layout: [lookup tables...] then [message accounts: static then loaded]
    control = [AccountMeta(alt_a, False, False), AccountMeta(vault, False, True),
               AccountMeta(SYS_ID, False, False), AccountMeta(vendor.pubkey(), False, True)]
    attack_table = [AccountMeta(alt_b, False, False), AccountMeta(vault, False, True),
                    AccountMeta(SYS_ID, False, False), AccountMeta(attacker.pubkey(), False, True)]
    attack_acct = [AccountMeta(alt_a, False, False), AccountMeta(vault, False, True),
                   AccountMeta(SYS_ID, False, False), AccountMeta(attacker.pubkey(), False, True)]
    attack_mixed = [AccountMeta(alt_b, False, False), AccountMeta(vault, False, True),
                    AccountMeta(SYS_ID, False, False), AccountMeta(vendor.pubkey(), False, True)]

    print("\n--- simulations ---")
    for label, remain, expect_ok in [
        ("A0 control (ALT-A, vendor)", control, True),
        ("A1 substitute table (ALT-B, attacker)", attack_table, False),
        ("A2 substitute account only (ALT-A, attacker)", attack_acct, False),
        ("A3 substitute table only (ALT-B, vendor)", attack_mixed, False),
    ]:
        err, logs = simulate(tx_of([exec_ix(remain)], member_kp, [member_kp]))
        ok = (err is None) == expect_ok
        print(f"{label:46s} err={err}  -> {'AS EXPECTED' if ok else 'UNEXPECTED'}")
        if err is not None and logs:
            print("      ", logs[-1][:120])

    print("\n--- real execution of the control ---")
    vb, ab = balance(vendor.pubkey()), balance(attacker.pubkey())
    err = send(tx_of([exec_ix(control)], member_kp, [member_kp]))
    print("execute:", err)
    print(f"  vendor {balance(vendor.pubkey()) - vb:+d}  attacker {balance(attacker.pubkey()) - ab:+d}")


if __name__ == "__main__":
    main()
