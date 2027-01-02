"""Acceptance bar for the Anchor/Solana account-authorization target.

It models one shape -- an instruction's ``#[derive(Accounts)]`` fields and their
constraints -- and proves it with a vulnerable/guarded pair: a bare ``mut``
account is writable by anyone, a ``has_one``-bound account is not. The handler's
lamport arithmetic is deliberately unmodelled and named.
"""

from __future__ import annotations

from blackheart.assurance import CertifyConfig, certify
from blackheart.ingest.anchor_target import build_solana_target
from blackheart.ingest.rust import ingest_rust

HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> { Ok(()) }
}
"""

VULNERABLE = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
"""

GUARDED = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"""


def _target(tmp_path, source):
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    return build_solana_target(ingest_rust(path))


def test_unbound_mut_account_breaks_authorization(tmp_path):
    target = _target(tmp_path, VULNERABLE)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert cert.violations, "an unbound writable account must be found"
    assert any(v["invariant_id"] == "authorization" for v in cert.violations)


def test_has_one_bound_account_is_clean(tmp_path):
    target = _target(tmp_path, GUARDED)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations, "a has_one-bound account must not be reported"


def test_drive_certifies_an_anchor_program(tmp_path):
    from blackheart.drive import drive

    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(VULNERABLE, encoding="utf-8")
    result = drive(str(src), budget=10, findings_root=str(tmp_path / "f"),
                   evidence_root=str(tmp_path / "e"))
    assert any(s.status == "FOUND" and "authorization" in s.detail
               for s in result.steps)


CPI_HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        %s
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Signer<'info>,
    pub authority: Signer<'info>,
}
"""

CPI_VULNERABLE = CPI_HEAD % "invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;"
CPI_GUARDED = CPI_HEAD % (
    "if ctx.accounts.vault.key() != expected.key() { "
    "return Err(ErrorCode::Bad.into()); }\n"
    "        invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;")


def test_unchecked_cpi_breaks_program_id(tmp_path):
    target = _target(tmp_path, CPI_VULNERABLE)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == "cpi-program-id" for v in cert.violations)


def test_checked_cpi_is_clean(tmp_path):
    target = _target(tmp_path, CPI_GUARDED)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations


HELPER_HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        check_program(&ctx)?;
        invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;
        Ok(())
    }
}
%s
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Signer<'info>,
    pub authority: Signer<'info>,
}
"""

HELPER_CHECKED = HELPER_HEAD % (
    "fn check_program(ctx: &Context<Withdraw>) -> Result<()> {\n"
    "    if ctx.accounts.vault.key() != expected.key() { "
    "return Err(ErrorCode::Bad.into()); }\n"
    "    Ok(())\n"
    "}")
HELPER_UNCHECKED = HELPER_HEAD % (
    "fn check_program(ctx: &Context<Withdraw>) -> Result<()> {\n"
    "    Ok(())\n"
    "}")


def test_cpi_check_through_a_helper_is_clean(tmp_path):
    target = _target(tmp_path, HELPER_CHECKED)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations


def test_cpi_check_through_an_unchecked_helper_is_found(tmp_path):
    target = _target(tmp_path, HELPER_UNCHECKED)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == "cpi-program-id" for v in cert.violations)


CROSS_HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        helpers::check_program(&ctx)?;
        invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;
        Ok(())
    }
}
%s
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Signer<'info>,
    pub authority: Signer<'info>,
}
"""

CROSS_CHECKED = CROSS_HEAD % (
    "pub mod helpers {\n"
    "    use super::*;\n"
    "    pub fn check_program(ctx: &Context<Withdraw>) -> Result<()> {\n"
    "        if ctx.accounts.vault.key() != expected.key() { "
    "return Err(ErrorCode::Bad.into()); }\n"
    "        Ok(())\n"
    "    }\n"
    "}")
CROSS_UNCHECKED = CROSS_HEAD % (
    "pub mod helpers {\n"
    "    use super::*;\n"
    "    pub fn check_program(ctx: &Context<Withdraw>) -> Result<()> {\n"
    "        Ok(())\n"
    "    }\n"
    "}")


def test_cpi_check_through_a_cross_module_helper_is_clean(tmp_path):
    target = _target(tmp_path, CROSS_CHECKED)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations


def test_cpi_check_through_an_unchecked_cross_module_helper_is_found(tmp_path):
    target = _target(tmp_path, CROSS_UNCHECKED)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == "cpi-program-id" for v in cert.violations)


AMBIG_HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        %s
        invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;
        Ok(())
    }
}
pub mod helpers_a {
    use super::*;
    pub fn check_program(ctx: &Context<Withdraw>) -> Result<()> {
        if ctx.accounts.vault.key() != expected.key() { return Err(ErrorCode::Bad.into()); }
        Ok(())
    }
}
pub mod helpers_b {
    use super::*;
    pub fn check_program(ctx: &Context<Withdraw>) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Signer<'info>,
    pub authority: Signer<'info>,
}
"""


def test_qualified_call_resolves_an_ambiguous_helper_name(tmp_path):
    target = _target(tmp_path, AMBIG_HEAD % "helpers_a::check_program(&ctx)?;")
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations


def test_qualified_call_to_the_unchecked_helper_is_found(tmp_path):
    target = _target(tmp_path, AMBIG_HEAD % "helpers_b::check_program(&ctx)?;")
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == "cpi-program-id" for v in cert.violations)


USE_HEAD = """
use anchor_lang::prelude::*;
use crate::helpers_a::check_program;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        check_program(&ctx)?;
        invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;
        Ok(())
    }
}
pub mod helpers_a {
    use super::*;
    pub fn check_program(ctx: &Context<Withdraw>) -> Result<()> {
        if ctx.accounts.vault.key() != expected.key() { return Err(ErrorCode::Bad.into()); }
        Ok(())
    }
}
pub mod helpers_b {
    use super::*;
    pub fn check_program(ctx: &Context<Withdraw>) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Signer<'info>,
    pub authority: Signer<'info>,
}
"""


def test_use_alias_resolves_the_imported_helper(tmp_path):
    target = _target(tmp_path, USE_HEAD)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations


SELF_HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
        Vault::run(&ctx)?;
        Ok(())
    }
}
pub struct Vault {}
impl Vault {
    pub fn run(ctx: &Context<Withdraw>) -> Result<()> {
        self.check(&ctx)?;
        invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;
        Ok(())
    }
    pub fn check(ctx: &Context<Withdraw>) -> Result<()> {
        if ctx.accounts.vault.key() != expected.key() { return Err(ErrorCode::Bad.into()); }
        Ok(())
    }
}
impl Vault {
    pub fn check(ctx: &Context<Withdraw>) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Signer<'info>,
    pub authority: Signer<'info>,
}
"""


def test_self_method_resolves_inside_its_own_impl(tmp_path):
    target = _target(tmp_path, SELF_HEAD)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=3))
    assert not cert.violations


MULTI_LIFETIME = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn close(ctx: Context<'_, '_, 'info, 'info, Close<'info>>) -> Result<()> {
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Close<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
"""


def test_a_context_with_leading_lifetimes_still_names_its_accounts_struct(tmp_path):
    """``Context<'_, '_, 'info, 'info, T>`` used to match no struct at all.

    Three of Squads V4's instructions take that shape; the model dropped them
    while its coverage ledger read as complete.
    """
    from blackheart.ingest.rust import ingest_rust

    path = tmp_path / "lib.rs"
    path.write_text(MULTI_LIFETIME, encoding="utf-8")
    report = ingest_rust(path)
    fn = next(f for m in report.modules for f in m.functions if f.name == "close")
    assert fn.accounts_struct == "Close"
    target = build_solana_target(report)
    assert target is not None
    assert any("close" in name for name in target.declared_instructions)


CROSS_MODULE = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn deposit(ctx: Context<Deposit>) -> Result<()> {
        instructions::deposit::handler(ctx)
    }
    pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
        instructions::withdraw::handler(ctx)
    }
}
pub mod instructions {
    use super::*;
    pub mod deposit {
        use super::*;
        pub fn handler(ctx: Context<Deposit>) -> Result<()> { Ok(()) }
    }
    pub mod withdraw {
        use super::*;
        pub fn handler(ctx: Context<Withdraw>) -> Result<()> { Ok(()) }
    }
}
#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
"""


def test_every_declared_instruction_is_modelled_across_modules(tmp_path):
    """A struct in another module is not a reason to drop an instruction.

    The old builder resolved only inside the function's own module, so a
    ``lib.rs`` wrapper whose struct lived in ``instructions/`` vanished and the
    remaining single instruction read as the whole program.
    """
    from blackheart.ingest.model_coverage import coverage_for_target

    target = _target(tmp_path, CROSS_MODULE)
    assert target is not None
    declared = target.declared_instructions
    assert any(name.endswith(".deposit") for name in declared)
    assert any(name.endswith(".withdraw") for name in declared)
    coverage = coverage_for_target(target)
    assert coverage.complete
    assert coverage.summary["modelled_functions"] == len(declared)


UNRESOLVED = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Missing>) -> Result<()> { Ok(()) }
    pub fn deposit(ctx: Context<Deposit>) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
"""


def test_an_unresolved_accounts_struct_is_a_named_gap(tmp_path):
    from blackheart.ingest.model_coverage import coverage_for_target

    target = _target(tmp_path, UNRESOLVED)
    assert target is not None
    coverage = coverage_for_target(target)
    assert not coverage.complete
    reasons = " ".join(gap.get("reason", "") for gap in coverage.gaps)
    assert "Missing" in reasons
    assert "withdraw" in " ".join(gap.get("name", "") for gap in coverage.gaps)


STRUCTS_IN_A_SEPARATE_FILE = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> { Ok(()) }
}
"""

ACCOUNT_FILE = """
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"""


def test_an_accounts_file_with_no_functions_is_not_dropped(tmp_path):
    """Squads V3 keeps every ``#[derive(Accounts)]`` in ``account.rs``.

    That file has no ``fn`` and no ``impl``, so the scanner used to skip it and
    every instruction lost its validation: the model then reported the program
    as having no model at all.
    """
    from blackheart.ingest.model_coverage import coverage_for_target

    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(STRUCTS_IN_A_SEPARATE_FILE, encoding="utf-8")
    (src / "account.rs").write_text(ACCOUNT_FILE, encoding="utf-8")

    target = build_solana_target(ingest_rust(src))
    assert target is not None
    assert target.declared_instructions
    coverage = coverage_for_target(target)
    assert coverage.complete
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations, "a has_one-bound account must stay clean"


LOWERCASE_SIGNER = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, signer)]
    pub vault: AccountInfo<'info>,
}
"""


def test_a_lowercase_signer_constraint_binds_the_account(tmp_path):
    """`#[account(mut, signer)]` is an authorization, not a bare write.

    Squads V3's `MsAuth` marks the multisig PDA with the lowercase `signer`
    constraint; reading only `Signer<'info>` reported every config instruction
    as an unbound write.
    """
    target = _target(tmp_path, LOWERCASE_SIGNER)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations


METHOD_WITH_CONTEXT = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
impl<'info> Withdraw<'info> {
    fn validate(&self, ctx: &Context<Withdraw<'info>>) -> Result<()> { Ok(()) }
}
"""


def test_a_method_taking_context_is_not_an_instruction(tmp_path):
    """`fn validate(&self, ctx: &Context<T>)` is a helper, not an entry point.

    Counting it added a phantom operation to the Squads Smart Account model and
    a false authorization lead on it.
    """
    target = _target(tmp_path, METHOD_WITH_CONTEXT)
    assert target is not None
    assert [name.split(".")[-1] for name in target.declared_instructions] == ["withdraw"]


# --------------------------------------------------------------------------- #
# The handler's own guards
#
# Anchor puts a handler's authorization in `validate()` -- a method on the
# accounts struct, reached through `#[access_control(ctx.accounts.validate())]`
# -- not in the `#[derive(Accounts)]` attributes. Reading only the attributes
# reported 28 of Squads V4's 35 instructions as "an unbound writable account";
# reading the guards leaves one (the rent collector of a handler the multisig's
# config authority must sign).
# --------------------------------------------------------------------------- #

def _program(struct_name: str, accounts: str, impl_body: str = "") -> str:
    return f"""
use anchor_lang::prelude::*;
#[program]
pub mod vault {{
    use super::*;
    pub fn run(ctx: Context<{struct_name}>) -> Result<()> {{ Ok(()) }}
}}
{accounts}
{impl_body}
"""


GUARDED_ACCOUNTS = """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"""

EQUALITY_GUARD = """
impl Withdraw<'_> {
    fn validate(&self) -> Result<()> {
        require!(self.authority.key() == self.vault.authority, ErrorCode::Unauthorized);
        Ok(())
    }
}
"""


def test_a_validate_equality_guard_binds_the_account(tmp_path):
    target = _target(tmp_path, _program("Withdraw", GUARDED_ACCOUNTS, EQUALITY_GUARD))
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations, "the handler's own guard binds the account"


def test_the_same_struct_without_the_guard_is_still_found(tmp_path):
    """Precision, not a blanket suppression: the guard is what clears it."""
    target = _target(tmp_path, _program("Withdraw", GUARDED_ACCOUNTS))
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert cert.violations


def test_an_inequality_guard_binds_nothing(tmp_path):
    guard = """
impl Withdraw<'_> {
    fn validate(&self) -> Result<()> {
        require!(self.authority.key() != self.vault.authority, ErrorCode::Unauthorized);
        Ok(())
    }
}
"""
    target = _target(tmp_path, _program("Withdraw", GUARDED_ACCOUNTS, guard))
    assert target is not None
    assert certify(target, CertifyConfig(max_depth=2)).violations


def test_require_keys_eq_binds_the_account(tmp_path):
    accounts = """
#[derive(Accounts)]
pub struct SetTreasury<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    pub authority: Signer<'info>,
}
"""
    guard = """
impl SetTreasury<'_> {
    fn validate(&self) -> Result<()> {
        require_keys_eq!(
            self.config.authority,
            self.authority.key(),
            ErrorCode::Unauthorized
        );
        Ok(())
    }
}
"""
    target = _target(tmp_path, _program("SetTreasury", accounts, guard))
    assert target is not None
    assert not certify(target, CertifyConfig(max_depth=2)).violations


MEMBERSHIP_ACCOUNTS = """
#[derive(Accounts)]
pub struct Execute<'info> {
    pub multisig: Account<'info, Multisig>,
    pub member: Signer<'info>,
    #[account(mut, seeds = [b"prop", multisig.key().as_ref()], bump)]
    pub proposal: Account<'info, Proposal>,
}
"""

MEMBERSHIP_GUARD = """
impl Execute<'_> {
    fn validate(&self) -> Result<()> {
        require!(
            self.multisig.is_member(self.member.key()).is_some(),
            ErrorCode::NotAMember
        );
        Ok(())
    }
}
"""


def test_a_membership_check_authorizes_the_multisig_and_its_pda(tmp_path):
    target = _target(tmp_path, _program("Execute", MEMBERSHIP_ACCOUNTS,
                                        MEMBERSHIP_GUARD))
    assert target is not None
    assert not certify(target, CertifyConfig(max_depth=2)).violations


def test_a_pda_of_an_unauthorized_parent_stays_a_lead(tmp_path):
    target = _target(tmp_path, _program("Execute", MEMBERSHIP_ACCOUNTS))
    assert target is not None
    assert certify(target, CertifyConfig(max_depth=2)).violations


def test_a_singleton_pda_is_not_caller_chosen(tmp_path):
    accounts = """
#[derive(Accounts)]
pub struct SetFee<'info> {
    #[account(mut, seeds = [b"config"], bump)]
    pub config: Account<'info, Config>,
}
"""
    target = _target(tmp_path, _program("SetFee", accounts))
    assert target is not None
    assert not certify(target, CertifyConfig(max_depth=2)).violations


def test_a_pda_seeded_on_a_caller_chosen_account_stays_a_lead(tmp_path):
    accounts = """
#[derive(Accounts)]
pub struct SetFee<'info> {
    pub user: AccountInfo<'info>,
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump)]
    pub config: Account<'info, Config>,
}
"""
    target = _target(tmp_path, _program("SetFee", accounts))
    assert target is not None
    assert certify(target, CertifyConfig(max_depth=2)).violations


SPEND_ACCOUNTS = """
#[derive(Accounts)]
pub struct Spend<'info> {
    pub member: Signer<'info>,
    #[account(mut, seeds = [b"limit"], bump)]
    pub limit: Account<'info, Limit>,
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}
"""

SPEND_GUARD = """
impl Spend<'_> {
    fn validate(&self) -> Result<()> {
        require!(self.limit.members.contains(&self.member.key()), ErrorCode::Unauthorized);
        require_keys_eq!(self.destination.key(), self.limit.destination, ErrorCode::InvalidDestination);
        Ok(())
    }
}
"""


def test_an_account_pinned_to_a_bound_account_is_bound(tmp_path):
    """The destination is fixed by the spending limit, so it is not the caller's."""
    target = _target(tmp_path, _program("Spend", SPEND_ACCOUNTS, SPEND_GUARD))
    assert target is not None
    assert not certify(target, CertifyConfig(max_depth=2)).violations


def test_an_unpinned_destination_stays_a_lead(tmp_path):
    guard = """
impl Spend<'_> {
    fn validate(&self) -> Result<()> {
        require!(self.limit.members.contains(&self.member.key()), ErrorCode::Unauthorized);
        Ok(())
    }
}
"""
    target = _target(tmp_path, _program("Spend", SPEND_ACCOUNTS, guard))
    assert target is not None
    assert certify(target, CertifyConfig(max_depth=2)).violations


def test_a_pda_seeded_on_a_caller_argument_stays_a_lead(tmp_path):
    """`args.index` is chosen by the caller, so the PDA is not a singleton."""
    accounts = """
#[derive(Accounts)]
pub struct SetFee<'info> {
    #[account(mut, seeds = [b"vault", args.index.to_le_bytes().as_ref()], bump)]
    pub config: Account<'info, Config>,
}
"""
    target = _target(tmp_path, _program("SetFee", accounts))
    assert target is not None
    assert certify(target, CertifyConfig(max_depth=2)).violations


# --------------------------------------------------------------------------- #
# The pre-`constraint` idiom (Squads V3): derive the PDA in the handler and
# reject a mismatch by hand.
# --------------------------------------------------------------------------- #

INLINE_PDA_ACCOUNTS = """
#[derive(Accounts)]
pub struct CreateProxy<'info> {
    pub user: Account<'info, User>,
    #[account(mut)]
    pub delegate: AccountInfo<'info>,
    #[account(mut, constraint = user.origin_key == creator.key())]
    pub creator: Signer<'info>,
}
"""

INLINE_PDA_CHECK = """
impl CreateProxy<'_> {
    fn validate(&self) -> Result<()> {
        let delegate_seeds = &[
            b"squad",
            self.user.key().as_ref(),
            self.creator.key().as_ref(),
            b"delegate",
        ];
        let (delegate_pda, _bump) =
            Pubkey::find_program_address(delegate_seeds, ctx.program_id);
        if delegate_pda != self.delegate.key() {
            return err!(ErrorCode::InvalidAccount);
        }
        Ok(())
    }
}
"""


def test_an_inline_pda_check_pins_the_account(tmp_path):
    target = _target(tmp_path, _program("CreateProxy", INLINE_PDA_ACCOUNTS,
                                        INLINE_PDA_CHECK))
    assert target is not None
    assert not certify(target, CertifyConfig(max_depth=2)).violations


def test_without_the_inline_check_the_account_is_a_lead(tmp_path):
    target = _target(tmp_path, _program("CreateProxy", INLINE_PDA_ACCOUNTS))
    assert target is not None
    assert certify(target, CertifyConfig(max_depth=2)).violations


def test_an_inline_mismatch_that_only_logs_pins_nothing(tmp_path):
    check = """
impl CreateProxy<'_> {
    fn validate(&self) -> Result<()> {
        let delegate_seeds = &[
            b"squad",
            self.user.key().as_ref(),
            self.creator.key().as_ref(),
            b"delegate",
        ];
        let (delegate_pda, _bump) =
            Pubkey::find_program_address(delegate_seeds, ctx.program_id);
        if delegate_pda != self.delegate.key() {
            msg!("mismatch");
        }
        Ok(())
    }
}
"""
    target = _target(tmp_path, _program("CreateProxy", INLINE_PDA_ACCOUNTS, check))
    assert target is not None
    assert certify(target, CertifyConfig(max_depth=2)).violations


# --------------------------------------------------------------------------- #
# Inter-program trust: the caller does not bind the account, the callee does.
# --------------------------------------------------------------------------- #

DELEGATING_HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod proxy {
    use super::*;
    pub fn run(ctx: Context<Forward>) -> Result<()> {
        let accounts = Forwarded {
            record: ctx.accounts.record.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        let context = CpiContext::new(ctx.accounts.callee.to_account_info(), accounts);
        callee::cpi::write(context, 1)?;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Forward {
    /// CHECK: the callee checks this record
    #[account(mut)]
    pub record: AccountInfo<'info>,
    pub authority: Signer<'info>,
    pub callee: Program<'info, Callee>,
}
"""

CALLEE_BOUND = """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Forwarded<'info> {
    #[account(mut, has_one = authority)]
    pub record: Account<'info, Record>,
    pub authority: Signer<'info>,
}
"""

CALLEE_UNBOUND = """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Forwarded<'info> {
    #[account(mut)]
    pub record: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
"""


def _target_with_callee(tmp_path, caller, callee):
    caller_dir = tmp_path / "caller"
    callee_dir = tmp_path / "callee"
    for directory, source in ((caller_dir, caller), (callee_dir, callee)):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "lib.rs").write_text(source, encoding="utf-8")
    return build_solana_target(ingest_rust(caller_dir),
                               callees=[ingest_rust(callee_dir)])


def test_a_callee_that_binds_the_account_closes_the_gap(tmp_path):
    target = _target_with_callee(tmp_path, DELEGATING_HEAD, CALLEE_BOUND)
    assert target is not None
    assert not certify(target, CertifyConfig(max_depth=2)).violations
    op = target._ops["lib.run"]
    assert ("record", "lib.Forwarded.record") in op.delegated


def test_a_callee_that_does_not_bind_it_leaves_the_lead(tmp_path):
    target = _target_with_callee(tmp_path, DELEGATING_HEAD, CALLEE_UNBOUND)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == "authorization" for v in cert.violations)


def test_without_the_callee_report_the_lead_stands(tmp_path):
    target = _target(tmp_path, DELEGATING_HEAD)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == "authorization" for v in cert.violations)


# The pin lives on the *other* account's attributes: `has_one = treasury` on
# `config` is what stops the caller choosing `treasury`, which carries only `mut`.
PINNED_SIBLING = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = treasury)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub treasury: SystemAccount<'info>,
}
"""

# A pin that names no field of the struct is a typo, not a grant: nothing is
# bound and the reader does not crash on it.
PIN_NAMES_NOTHING = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = missing_field)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub treasury: SystemAccount<'info>,
}
"""

# A pin names one sibling, not every mutable account beside it.
PIN_NAMES_ONE = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = treasury)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub treasury: SystemAccount<'info>,
    #[account(mut)]
    pub anywhere: SystemAccount<'info>,
}
"""


def test_a_config_declared_has_one_binds_its_sibling(tmp_path):
    target = _target(tmp_path, PINNED_SIBLING)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not cert.violations, "config.treasury == treasury.key() pins the treasury"


def test_a_pin_that_names_no_field_binds_nothing(tmp_path):
    target = _target(tmp_path, PIN_NAMES_NOTHING)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert cert.violations, "a has_one naming no sibling cannot pin the treasury"


def test_the_pin_names_one_sibling_only(tmp_path):
    target = _target(tmp_path, PIN_NAMES_ONE)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    owner = cert.violations[0]["observed"]["owner"]
    assert owner["anywhere"] == "victim", "an account the pin does not name stays unbound"
    assert owner["treasury"] == "attacker", "the pinned sibling is the caller's own write"


# A helper that returns the account only when its key matches a stored one is a
# pin, even though the comparison lives in the callee and names a pattern binding
# of the parameter the caller fills.
HELPER_PROGRAM = """
use anchor_lang::prelude::*;
fn pinned_account<'a, 'info>(
    config: &Config,
    passed: &'a Option<UncheckedAccount<'info>>,
) -> Result<Option<&'a UncheckedAccount<'info>>> {
    match (config.enabled(), passed) {
        (true, Some(a)) if a.key() %s %s => Ok(Some(a)),
        (false, None) => Ok(None),
        _ => err!(Error::Mismatch),
    }
}
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let _ = pinned_account(&ctx.accounts.config, %s)?;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub leader: Option<UncheckedAccount<'info>>,
    #[account(mut)]
    pub vault: UncheckedAccount<'info>,
}
"""


def _helper_owner(tmp_path, op, compare, call):
    cert = certify(_target(tmp_path, HELPER_PROGRAM % (op, compare, call)),
                   CertifyConfig(max_depth=2))
    assert cert.violations, "the unbound account is still reported"
    return cert.violations[0]["observed"]["owner"]


def test_a_helper_that_pins_by_key_equality_binds_its_argument(tmp_path):
    owner = _helper_owner(tmp_path, "==", "config.owner", "&ctx.accounts.leader")
    assert owner["leader"] == "attacker", "the helper pins the leader to config.owner"
    assert owner["vault"] == "victim", "an account the helper never names stays unbound"


def test_a_helper_inequality_pins_nothing(tmp_path):
    owner = _helper_owner(tmp_path, "!=", "config.owner", "&ctx.accounts.leader")
    assert owner["leader"] == "victim", "an inequality binds no account"


def test_a_call_that_passes_another_account_pins_nothing(tmp_path):
    owner = _helper_owner(tmp_path, "==", "config.owner", "&ctx.accounts.vault")
    assert owner["leader"] == "victim", "the compared position holds another account"


def test_a_comparison_against_an_unbound_account_pins_nothing(tmp_path):
    owner = _helper_owner(tmp_path, "==", "vault.owner", "&ctx.accounts.leader")
    assert owner["leader"] == "victim", "the caller picks both sides"
    assert owner["vault"] == "victim", "and the account it compares against is unbound too"


# -- an admin membership check is not an unprivileged route ------------------ #
#: Exponent's `add_farm` / `add_emission`: the accounts struct declares a
#: writable account no attribute binds, and the only authorization is a
#: membership test inside `validate()` -- `hot_admin.is_admin(signer.key())?` --
#: reached through `#[access_control(...)]`. The model read the body but knew no
#: pattern for `is_admin`, so the instruction stayed on the attacker's surface
#: and the certification reported "authorization broken in 1 step(s)" on an
#: instruction no unprivileged caller can reach.
ADMIN_HEAD = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn add_farm(ctx: Context<AddFarm>) -> Result<()> { Ok(()) }
    pub fn deposit(ctx: Context<Deposit>) -> Result<()> { Ok(()) }
}
"""

ADMIN_GATED = ADMIN_HEAD + """
#[derive(Accounts)]
pub struct AddFarm<'info> {
    #[account(mut, realloc = MarketTwo::size_of(8), realloc::payer = fee_payer)]
    pub market: Account<'info, MarketTwo>,
    pub signer: Signer<'info>,
    #[account(mut)]
    pub fee_payer: Signer<'info>,
    pub admin_state: Account<'info, Admin>,
}

impl AddFarm<'_> {
    fn validate(&self) -> Result<()> {
        self.admin_state.principles.hot_admin.is_admin(&self.signer.key())?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub market: AccountInfo<'info>,
    pub owner: Signer<'info>,
}
"""

#: The same two instructions with the membership check removed: the skip must be
#: caused by the check, not by the shape of the struct.
ADMIN_GATED_WITHOUT_CHECK = ADMIN_GATED.replace(
    "self.admin_state.principles.hot_admin.is_admin(&self.signer.key())?;", "")


def test_an_admin_gated_instruction_is_not_the_attackers_route(tmp_path):
    target = _target(tmp_path, ADMIN_GATED)
    assert target is not None
    names = [op.name for op in target.ops()]
    assert not any("add_farm" in name for name in names), (
        "an unprivileged caller cannot satisfy an admin membership test")
    reasons = dict(target.skipped_instructions)
    reason = next((text for label, text in reasons.items() if "add_farm" in label), "")
    assert "admin" in reason.lower(), (
        "the exclusion is named, not silent -- a gap is never a silence")
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not any("add_farm" in str(v.get("sequence", "")) for v in cert.violations)


def test_without_the_membership_check_the_instruction_is_modelled(tmp_path):
    """The counterfactual: remove `is_admin` and the same struct is reachable."""
    target = _target(tmp_path, ADMIN_GATED_WITHOUT_CHECK)
    assert target is not None
    names = [op.name for op in target.ops()]
    assert any("add_farm" in name for name in names), (
        "with no membership test the writable account is the attacker's route")
    cert = certify(target, CertifyConfig(max_depth=2))
    assert cert.violations, "and the unbound writable account is reported"


def test_a_reachable_unbound_account_is_still_reported_beside_a_gated_one(tmp_path):
    """Skipping the gated instruction must not silence the other instruction."""
    target = _target(tmp_path, ADMIN_GATED)
    assert target is not None
    cert = certify(target, CertifyConfig(max_depth=2))
    assert cert.violations, "the ungated instruction still breaks authorization"

# -- what Anchor validates vs what nothing validates ------------------------- #
#: `Account<'info, T>` and `InterfaceAccount<'info, T>` are type-checked by
#: Anchor: the program owner is verified and the data is deserialized, so an
#: unbound one is normally the *caller's own* account. `AccountInfo` and
#: `UncheckedAccount` are validated by nothing, which is the class the doctrine
#: names. Measured on a live program: 341 unbound writable accounts, 178 raw
#: and 163 typed, and the 163 were overwhelmingly the caller's own `*_dst`.
TYPED_UNBOUND = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"""

RAW_UNBOUND = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub authority: Signer<'info>,
"""


def _violated(target) -> set:
    cert = certify(target, CertifyConfig(max_depth=2))
    return {v["invariant_id"] for v in cert.violations}


def test_a_typed_unbound_account_is_a_lead_not_an_authorization_break(tmp_path):
    ids = _violated(_target(tmp_path, TYPED_UNBOUND))
    assert "authorization" not in ids, (
        "Anchor validates the owner and layout, so this is not the attack class")
    assert "unbound-account" in ids, "and it is reported, never silently dropped"


def test_a_raw_unbound_account_is_the_authorization_break(tmp_path):
    ids = _violated(_target(tmp_path, RAW_UNBOUND))
    assert "authorization" in ids, (
        "an AccountInfo nothing binds and nothing validates is the attack class")
