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
