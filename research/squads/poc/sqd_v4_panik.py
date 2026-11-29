"""Squads v4 — reachable panic in `spending_limit_use` (deployed program).

`SpendingLimitUse::validate` does `spending_limit.mint == mint.as_ref().unwrap().key()` for an SPL
spending limit. When the caller omits the optional `mint` account, `mint` is `None` and the program
panics instead of returning `InvalidMint`. Proven on the deployed build.
"""

import base64
import json
import struct
import sys

sys.path.insert(0, ".")

import sqd_alt as A
import sqd_spl as S
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.system_program import ID as SYS_ID

PID = A.PID


def main():
    member, cfg, dest = Keypair(), Keypair(), Keypair()
    create_key, ms_key, mint_kp = Keypair(), Keypair(), Keypair()
    for kp in (member, cfg, dest, ms_key):
        A.airdrop(kp)
    A.airdrop(create_key)

    pc_key = Pubkey.find_program_address([b"multisig", b"program_config"], PID)[0]
    if A.acct(pc_key) is None:
        init_kp = Keypair.from_bytes(bytes(json.load(open(
            "/workspace/reviews/v4/test-program-config-initializer-keypair.json"))))
        A.airdrop(init_kp)
        ix = Instruction(PID, S.D("program_config_init") + bytes(init_kp.pubkey())
                         + struct.pack("<Q", 0) + bytes(member.pubkey()), [
                             AccountMeta(pc_key, False, True),
                             AccountMeta(init_kp.pubkey(), True, True),
                             AccountMeta(SYS_ID, False, False)])
        print("program_config_init:", A.send(A.tx_of([ix], init_kp, [init_kp])))
    treasury = Pubkey.from_bytes(base64.b64decode(A.acct(pc_key)["data"][0])[48:80])

    ms = Pubkey.find_program_address([b"multisig", b"multisig", bytes(create_key.pubkey())], PID)[0]
    args = (A.opt_pk(cfg.pubkey()) + struct.pack("<H", 1) + struct.pack("<I", 1)
            + A.member(member.pubkey()) + struct.pack("<I", 0) + A.opt_pk(None) + b"\x00")
    ix = Instruction(PID, S.D("multisig_create_v2") + args, [
        AccountMeta(pc_key, False, False), AccountMeta(treasury, False, True),
        AccountMeta(ms, False, True), AccountMeta(create_key.pubkey(), True, False),
        AccountMeta(member.pubkey(), True, True), AccountMeta(SYS_ID, False, False)])
    print("multisig_create_v2:", A.send(A.tx_of([ix], member, [member, create_key])))

    vault = Pubkey.find_program_address([b"multisig", bytes(ms), b"vault", bytes([0])], PID)[0]
    A.send(A.tx_of([Instruction(SYS_ID, A.sol_transfer_data(1_000_000_000), [
        AccountMeta(member.pubkey(), True, True), AccountMeta(vault, False, True)])], member, [member]))

    print("create mint:", S.create_mint(member, mint_kp, member.pubkey(), 6))
    M = mint_kp.pubkey()
    vault_ata, _ = S.create_ata(member, vault, M)
    dest_ata, _ = S.create_ata(member, dest.pubkey(), M)
    print("mint to vault:", S.mint_to(member, M, vault_ata, member, 1_000_000_000))

    slk = Keypair()
    sl = Pubkey.find_program_address([b"multisig", bytes(ms), b"spending_limit",
                                      bytes(slk.pubkey())], PID)[0]
    sl_args = (bytes(slk.pubkey()) + bytes([0]) + bytes(M) + struct.pack("<Q", 100_000_000)
               + bytes([0]) + struct.pack("<I", 1) + bytes(member.pubkey())
               + struct.pack("<I", 1) + bytes(dest.pubkey()) + b"\x00")
    print("add_spending_limit:", A.send(A.tx_of([Instruction(PID, S.D("multisig_add_spending_limit")
          + sl_args, [AccountMeta(ms, False, False), AccountMeta(cfg.pubkey(), True, False),
          AccountMeta(sl, False, True), AccountMeta(cfg.pubkey(), True, True),
          AccountMeta(SYS_ID, False, False)])], cfg, [cfg])))

    def use(mint, vata, data_ata, token_prog):
        return Instruction(PID, S.D("spending_limit_use") + struct.pack("<Q", 10_000_000)
                           + bytes([6]) + b"\x00", [
            AccountMeta(ms, False, False), AccountMeta(member.pubkey(), True, False),
            AccountMeta(sl, False, True), AccountMeta(vault, False, True),
            AccountMeta(dest.pubkey(), False, True), AccountMeta(PID, False, False),
            AccountMeta(mint, False, False), AccountMeta(vata, False, True),
            AccountMeta(data_ata, False, True), AccountMeta(token_prog, False, False)])

    print("\nC0 control (all accounts):", A.send(A.tx_of([use(M, vault_ata, dest_ata, S.TOKEN)],
          member, [member])), " dest_ata bal:", S.token_bal(dest_ata))

    err, logs = A.simulate(A.tx_of([use(PID, PID, PID, PID)], member, [member]))
    print("P1 SPL spending limit, `mint` account OMITTED:", err)
    for l in logs:
        if "panik" in l.lower() or "unwrap" in l.lower() or "Program " in l:
            print("   log:", l.strip()[:150])


if __name__ == "__main__":
    main()
