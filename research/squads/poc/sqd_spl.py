"""Squads v4 — SPL-token spending limit: the only single-signature value path.

A spending-limit member moves vault tokens with one signature. If mint / vault-account /
destination binding is loose, a delegate drains the vault or redirects funds. Tests the
binding against a real SPL mint on a local validator.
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

TOKEN = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
ATA_PROG = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")


def D(name):
    return hashlib.sha256(("global:" + name).encode()).digest()[:8]


def ata(owner, mint):
    return Pubkey.find_program_address([bytes(owner), bytes(TOKEN), bytes(mint)], ATA_PROG)[0]


def rent(n):
    return A.rpc("getMinimumBalanceForRentExemption", [n])["result"]


def create_mint(payer, kp, authority, decimals):
    ix = Instruction(SYS_ID, struct.pack("<I", 0) + struct.pack("<Q", rent(82))
                     + struct.pack("<Q", 82) + bytes(TOKEN), [
                         AccountMeta(payer.pubkey(), True, True),
                         AccountMeta(kp.pubkey(), True, True)])
    e1 = A.send(A.tx_of([ix], payer, [payer, kp]))
    ix = Instruction(TOKEN, bytes([20, decimals]) + bytes(authority) + b"\x00",
                     [AccountMeta(kp.pubkey(), False, True)])
    e2 = A.send(A.tx_of([ix], payer, [payer]))
    return e1, e2


def create_ata(payer, owner, mint):
    a = ata(owner, mint)
    ix = Instruction(ATA_PROG, b"", [
        AccountMeta(payer.pubkey(), True, True), AccountMeta(a, False, True),
        AccountMeta(owner, False, False), AccountMeta(mint, False, False),
        AccountMeta(SYS_ID, False, False), AccountMeta(TOKEN, False, False)])
    return a, A.send(A.tx_of([ix], payer, [payer]))


def mint_to(payer, mint, dest_ata, authority, amount):
    ix = Instruction(TOKEN, bytes([7]) + struct.pack("<Q", amount), [
        AccountMeta(mint, False, True), AccountMeta(dest_ata, False, True),
        AccountMeta(authority.pubkey(), True, False)])
    return A.send(A.tx_of([ix], payer, [payer, authority]))


def token_bal(a):
    r = A.rpc("getTokenAccountBalance", [str(a), {"commitment": "confirmed"}])
    return int(r["result"]["value"]["amount"]) if "result" in r else None


def main():
    member, cfg, dest, attacker = Keypair(), Keypair(), Keypair(), Keypair()
    create_key, ms_key = Keypair(), Keypair()
    mint_kp, mint2_kp = Keypair(), Keypair()
    for kp in (member, cfg, dest, attacker, ms_key):
        A.airdrop(kp)
    A.airdrop(create_key)

    pc_key = Pubkey.find_program_address([b"multisig", b"program_config"], A.PID)[0]
    pc = A.acct(pc_key)
    assert pc, "program_config missing"
    import base64
    treasury = Pubkey.from_bytes(base64.b64decode(pc["data"][0])[48:80])

    # controlled multisig: config_authority = cfg (documented admin model)
    ms = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], A.PID)[0]
    args = (A.opt_pk(cfg.pubkey()) + struct.pack("<H", 1) + struct.pack("<I", 1)
            + A.member(member.pubkey()) + struct.pack("<I", 0) + A.opt_pk(None) + b"\x00")
    ix = Instruction(A.PID, A._DISC["multisig_create_v2"] + args, [
        AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms, False, True), AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(member.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    print("multisig_create_v2(controlled):", A.send(A.tx_of([ix], member, [member, create_key])))

    vault = Pubkey.find_program_address([b"multisig", bytes(ms), b"vault", bytes([0])], A.PID)[0]
    ix = Instruction(SYS_ID, A.sol_transfer_data(1_000_000_000), [
        AccountMeta(member.pubkey(), True, True), AccountMeta(vault, False, True)])
    A.send(A.tx_of([ix], member, [member]))

    # mint with 6 decimals, authority = member
    print("create mint:", create_mint(member, mint_kp, member.pubkey(), 6))
    print("create mint2:", create_mint(member, mint2_kp, member.pubkey(), 6))
    M, M2 = mint_kp.pubkey(), mint2_kp.pubkey()

    vault_ata, e = create_ata(member, vault, M)
    print("vault ATA:", e, vault_ata)
    dest_ata, e = create_ata(member, dest.pubkey(), M)
    print("dest ATA:", e, dest_ata)
    atk_ata, e = create_ata(member, attacker.pubkey(), M)
    print("attacker ATA:", e, atk_ata)
    vault_ata2, _ = create_ata(member, vault, M2)
    print("mint 1000 to vault:", mint_to(member, M, vault_ata, member, 1_000_000_000))
    print("vault token balance:", token_bal(vault_ata))

    # spending limit: 100 USDC, OneTime, members=[member], destinations=[dest]
    sl_create_key = Keypair()
    sl = Pubkey.find_program_address(
        [b"multisig", bytes(ms), b"spending_limit", bytes(sl_create_key.pubkey())], A.PID)[0]
    sl_args = (bytes(sl_create_key.pubkey()) + bytes([0]) + bytes(M) + struct.pack("<Q", 100_000_000)
               + bytes([0]) + struct.pack("<I", 1) + bytes(member.pubkey())
               + struct.pack("<I", 1) + bytes(dest.pubkey()) + b"\x00")
    ix = Instruction(A.PID, D("multisig_add_spending_limit") + sl_args, [
        AccountMeta(ms, False, False), AccountMeta(cfg.pubkey(), True, False),
        AccountMeta(sl, False, True), AccountMeta(cfg.pubkey(), True, True),
        AccountMeta(SYS_ID, False, False)])
    print("multisig_add_spending_limit:", A.send(A.tx_of([ix], cfg, [cfg])))

    def use_ix(member_kp, amount, decimals, destination, mint, vata, data_ata):
        return Instruction(A.PID, D("spending_limit_use")
                           + struct.pack("<Q", amount) + bytes([decimals]) + b"\x00", [
            AccountMeta(ms, False, False), AccountMeta(member_kp.pubkey(), True, False),
            AccountMeta(sl, False, True), AccountMeta(vault, False, True),
            AccountMeta(destination, False, True), AccountMeta(A.PID, False, False),
            AccountMeta(mint, False, False), AccountMeta(vata, False, True),
            AccountMeta(data_ata, False, True), AccountMeta(TOKEN, False, False)])

    cases = [
        ("C0 control 10 USDC -> dest", member, 10_000_000, dest.pubkey(), M, vault_ata, dest_ata, True),
        ("S1 dest not allowlisted", member, 10_000_000, attacker.pubkey(), M, vault_ata, atk_ata, False),
        ("S2 dest allowlisted, ATA of attacker", member, 10_000_000, dest.pubkey(), M, vault_ata, atk_ata, False),
        ("S3 vault ATA of attacker", member, 10_000_000, dest.pubkey(), M, atk_ata, dest_ata, False),
        ("S4 wrong mint (mint2)", member, 10_000_000, dest.pubkey(), M2, vault_ata, dest_ata, False),
        ("S5 amount 200 > remaining 100", member, 200_000_000, dest.pubkey(), M, vault_ata, dest_ata, False),
        ("S6 non-member uses limit", attacker, 10_000_000, dest.pubkey(), M, vault_ata, dest_ata, False),
    ]

    print("\n--- simulations ---")
    for label, m, amt, dst, mint, vata, data_ata, expect_ok in cases:
        err, logs = A.simulate(A.tx_of([use_ix(m, amt, 6, dst, mint, vata, data_ata)], m, [m]))
        ok = (err is None) == expect_ok
        print(f"{label:42s} err={err}  -> {'AS EXPECTED' if ok else 'UNEXPECTED'}")
        if err is not None and logs:
            print("      ", logs[-1][:110])

    print("\n--- real execution of the control ---")
    before = token_bal(dest_ata)
    err = A.send(A.tx_of([use_ix(member, 10_000_000, 6, dest.pubkey(), M, vault_ata, dest_ata)],
                         member, [member]))
    print("use:", err, "dest +", (token_bal(dest_ata) or 0) - (before or 0),
          "vault now", token_bal(vault_ata))


if __name__ == "__main__":
    main()
