"""Acceptance bar for Solana / Anchor ingestion.

The Rust scanner began as a Substrate scanner: it looked for
``#[pallet::call]`` dispatchables and judged FRAME weights and ``ensure!``
origins. That is blind to a Solana program, where the reachable surface is an
Anchor instruction and the authorization lives in the ``#[derive(Accounts)]``
struct. Pointing it at a real Anchor program therefore reported thousands of
functions and **zero** dispatchables -- a false "clean".

These tests pin the properties that make the Anchor path trustworthy:

* a ``#[program]`` handler and any ``Context<T>`` function are dispatchables,
  and the ``Accounts`` struct is recovered with its per-field constraints,
  including multi-line ``#[account(...)]`` attributes;
* a raw writable ``UncheckedAccount``/``AccountInfo`` with no
  address/owner/seeds/has_one/constraint is a lead, while each guarded twin
  (``has_one``, ``seeds``, ``address``) stays silent;
* an unchecked CPI is a lead, while a program-id check clears it;
* a read after a caller-routed CPI through a path that does not re-check the
  account owner (``LazyAccount`` reads, ``AccountLoader::load_init``) is a lead,
  while ``unload``, a pinned program id and a checked ``AccountLoader::load``
  clear it;
* a ``realloc`` whose ``realloc::payer`` is not a ``Signer`` is a lead, because a
  shrink credits that account's excess lamports with no signature check while
  growth is refused unsigned;
* FRAME-only rules (origin, weight, and the block-author/block-weight denial
  shapes: a panic and a bounded storage iteration) do not fire on Anchor, and a
  unary deref is not read as a multiplication;
* every rule maps to a category in the objective catalog.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.ingest.rust import ingest_rust
from blackheart.ingest.rust_flags import RUST_RULES, evaluate_rust
from blackheart.objectives import _OBJECTIVE_CATALOG


VULNERABLE = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        instructions::withdraw(ctx, amount)
    }
}

pub mod instructions {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let _ = (ctx, amount);
        Ok(())
    }

    pub fn cpi_unsafe(ctx: Context<Guard>) -> Result<()> {
        let ix = 0;
        invoke(&ix, &[])?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: UncheckedAccount<'info>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct Guard<'info> {
    pub authority: Signer<'info>,
}
"""


GUARDED = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;
    pub fn withdraw(ctx: Context<Guarded>) -> Result<()> {
        instructions::withdraw(ctx)
    }
    pub fn withdraw_safe(ctx: Context<GuardedConstraint>) -> Result<()> {
        instructions::withdraw_safe(ctx)
    }
    pub fn withdraw_pda(ctx: Context<GuardedPda>) -> Result<()> {
        instructions::withdraw_pda(ctx)
    }
    pub fn withdraw_fixed(ctx: Context<GuardedAddress>) -> Result<()> {
        instructions::withdraw_fixed(ctx)
    }
    pub fn cpi_safe(ctx: Context<Guarded>) -> Result<()> {
        instructions::cpi_safe(ctx)
    }
    pub fn cross_bound(ctx: Context<CrossBound>) -> Result<()> {
        instructions::cross_bound(ctx)
    }
}

pub mod instructions {
    use super::*;

    pub fn withdraw(ctx: Context<Guarded>) -> Result<()> {
        let _ = ctx;
        Ok(())
    }

    pub fn withdraw_safe(ctx: Context<GuardedConstraint>) -> Result<()> {
        let _ = ctx;
        Ok(())
    }

    pub fn withdraw_pda(ctx: Context<GuardedPda>) -> Result<()> {
        let _ = ctx;
        Ok(())
    }

    pub fn withdraw_fixed(ctx: Context<GuardedAddress>) -> Result<()> {
        let _ = ctx;
        Ok(())
    }

    pub fn cpi_safe(ctx: Context<Guarded>) -> Result<()> {
        check!(ctx.accounts.authority.key() == expected)?;
        let ix = 0;
        invoke(&ix, &[])?;
        Ok(())
    }

    pub fn cross_bound(ctx: Context<CrossBound>) -> Result<()> {
        let _ = ctx;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Guarded<'info> {
    #[account(
        mut,
        has_one = authority @ ErrorCode::Unauthorized,
    )]
    pub vault: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct GuardedConstraint<'info> {
    #[account(
        mut,
        constraint = vault.key() == expected,
    )]
    pub vault: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct GuardedPda<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct GuardedAddress<'info> {
    #[account(mut, address = crate::ID)]
    pub vault: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct CrossBound<'info> {
    #[account(
        has_one = integration_acc_3 @ ErrorCode::InvalidUser,
    )]
    pub bank: AccountLoader<'info, Bank>,
    #[account(mut)]
    pub integration_acc_3: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
"""


# `realloc` is asymmetric: growth debits the payer through the system program, which
# refuses an unsigned sender, while a shrink credits the excess lamports to the payer
# directly, with no signature check and no limit to the rent saved.
REALLOC = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn trim_unsafe(ctx: Context<TrimUnsafe>, space: u64) -> Result<()> {
        ctx.accounts.data.realloc(space, false)?;
        Ok(())
    }

    pub fn trim_safe(ctx: Context<TrimSafe>, space: u64) -> Result<()> {
        ctx.accounts.data.realloc(space, false)?;
        Ok(())
    }

    pub fn trim_program_owned(ctx: Context<TrimProgramOwned>, space: u64) -> Result<()> {
        ctx.accounts.data.realloc(space, false)?;
        Ok(())
    }

    pub fn trim_self(ctx: Context<TrimSelf>, space: u64) -> Result<()> {
        ctx.accounts.data.realloc(space, false)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct TrimUnsafe<'info> {
    #[account(mut, realloc = space, realloc::payer = user, realloc::zero = false)]
    pub data: Account<'info, Profile>,
    /// CHECK: the caller names who receives the refund
    pub user: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct TrimSafe<'info> {
    #[account(mut, realloc = space, realloc::payer = payer, realloc::zero = false)]
    pub data: Account<'info, Profile>,
    pub payer: Signer<'info>,
}

#[derive(Accounts)]
pub struct TrimProgramOwned<'info> {
    #[account(mut, realloc = space, realloc::payer = config, realloc::zero = false)]
    pub data: Account<'info, Profile>,
    #[account(mut)]
    pub config: Account<'info, Config>,
}

#[derive(Accounts)]
pub struct TrimSelf<'info> {
    #[account(mut, realloc = space, realloc::payer = data, realloc::zero = false)]
    pub data: Account<'info, Profile>,
}
"""


# An instruction the program builds itself names its own callee (`system_instruction::`
# and friends), so it is not a caller-routed CPI and must not be a lead.
LOCAL_INSTRUCTION = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn pay(ctx: Context<Pay>, amount: u64) -> Result<()> {
        invoke(
            &system_instruction::transfer(ctx.accounts.from.key, ctx.accounts.to.key, amount),
            &[
                ctx.accounts.from.to_account_info(),
                ctx.accounts.to.to_account_info(),
            ],
        )?;
        Ok(())
    }

    pub fn pay_local(ctx: Context<Pay>, amount: u64) -> Result<()> {
        let ix =
            system_instruction::transfer(ctx.accounts.from.key, ctx.accounts.to.key, amount);
        invoke(
            &ix,
            &[
                ctx.accounts.from.to_account_info(),
                ctx.accounts.to.to_account_info(),
            ],
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Pay<'info> {
    #[account(mut)]
    pub from: Signer<'info>,
    #[account(mut)]
    pub to: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}
"""


# Solana semantics: a panic reverts only the caller's own instruction (the
# transaction is atomic and the caller pays), a stored vector is bounded by the
# account size, and `*account.owner` is a deref, not a multiplication. None of the
# FRAME-shaped rules is a lead on Anchor.
FRAME_SHAPES = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn frame_shapes(ctx: Context<Frame>) -> Result<()> {
        let first = ctx.accounts.vault.keys.iter().next().unwrap();
        let _ = first;
        for key in ctx.accounts.vault.keys.iter() {
            let _ = key;
        }
        if *ctx.accounts.vault.to_account_info().owner != crate::ID {
            return Err(ErrorCode::Unauthorized.into());
        }
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Frame<'info> {
    pub vault: Account<'info, Vault>,
}
"""


# A membership change's consent lives in the Accounts struct, not the body.
MULTISIG_GUARDED = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn add_member(ctx: Context<AddMember>, new_member: Pubkey) -> Result<()> {
        ctx.accounts.multisig.add_member(new_member);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct AddMember<'info> {
    #[account(mut, seeds = [b"multisig"], bump, signer)]
    pub multisig: Account<'info, Multisig>,
}
"""

MULTISIG_UNGUARDED = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn add_member(ctx: Context<AddMember>, new_member: Pubkey) -> Result<()> {
        ctx.accounts.multisig.add_member(new_member);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct AddMember<'info> {
    #[account(mut)]
    pub multisig: Account<'info, Multisig>,
}
"""


def _scan(tmp_path: Path, source: str):
    (tmp_path / "lib.rs").write_text(source, encoding="utf-8")
    return ingest_rust(tmp_path)


# The framework re-checks the account owner on `AccountLoader::load`/`load_mut` and on
# `Account::reload`, but not on a `LazyAccount` read or on `AccountLoader::load_init`.
# A handler that routes a CPI to a caller-chosen program and then reads through one of
# the unchecked paths reads data the CPI reassigned to another program.
STALE_READ = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn stale(ctx: Context<Vault>) -> Result<()> {
        let ix = 0;
        invoke(&ix, &[])?;
        let _authority = *ctx.accounts.vault.load_authority()?;
        Ok(())
    }

    pub fn unloaded(ctx: Context<Vault>) -> Result<()> {
        let ix = 0;
        invoke(&ix, &[])?;
        ctx.accounts.vault.unload()?;
        let _authority = *ctx.accounts.vault.load_authority()?;
        Ok(())
    }

    pub fn pinned(ctx: Context<Vault>) -> Result<()> {
        if ctx.accounts.program.key() != &spl_token::ID {
            return err!(ErrorCode::ConstraintRaw);
        }
        let ix = 0;
        invoke(&ix, &[])?;
        let _authority = *ctx.accounts.vault.load_authority()?;
        Ok(())
    }

    pub fn loader_load(ctx: Context<Loader>) -> Result<()> {
        let ix = 0;
        invoke(&ix, &[])?;
        let _value = ctx.accounts.vault.load()?.value;
        Ok(())
    }

    pub fn stale_ctx(ctx: Context<CtxVault>) -> Result<()> {
        let accounts = CpiContext::new(
            ctx.accounts.unknown_program.to_account_info(),
            (),
        );
        let _authority = *ctx.accounts.vault.load_authority()?;
        Ok(())
    }

    pub fn typed_program_ctx(ctx: Context<TypedVault>) -> Result<()> {
        let accounts = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            (),
        );
        let _authority = *ctx.accounts.vault.load_authority()?;
        Ok(())
    }

    pub fn no_cpi(ctx: Context<Vault>) -> Result<()> {
        let _authority = *ctx.accounts.vault.load_authority()?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Vault<'info> {
    #[account(mut)]
    pub vault: LazyAccount<'info, VaultData>,
    pub program: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct CtxVault<'info> {
    #[account(mut)]
    pub vault: LazyAccount<'info, VaultData>,
    pub unknown_program: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct TypedVault<'info> {
    #[account(mut)]
    pub vault: LazyAccount<'info, VaultData>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct Loader<'info> {
    #[account(mut)]
    pub vault: AccountLoader<'info, VaultData>,
    pub program: AccountInfo<'info>,
}

#[account]
pub struct VaultData {
    pub authority: Pubkey,
}
"""


def test_anchor_handlers_are_dispatchables_with_their_accounts(tmp_path):
    report = _scan(tmp_path, VULNERABLE)
    module = report.modules[0]
    assert module.anchor is True

    instructions = {f.name for f in report.dispatchables}
    assert {"withdraw", "cpi_unsafe"} <= instructions

    withdraw = next(f for f in report.dispatchables if f.name == "withdraw")
    assert withdraw.accounts_struct == "Withdraw"
    struct = module.accounts_for("Withdraw")
    assert struct is not None
    assert [f.name for f in struct.fields] == ["vault", "authority"]
    assert "UncheckedAccount" in struct.field("vault").type


def test_multiline_account_attributes_are_joined(tmp_path):
    report = _scan(tmp_path, GUARDED)
    module = report.modules[0]
    has_one = module.accounts_for("Guarded").field("vault")
    assert "has_one = authority" in has_one.attrs
    constraint = module.accounts_for("GuardedConstraint").field("vault")
    assert "constraint = vault.key() == expected" in constraint.attrs


def test_unchecked_writable_account_is_a_lead(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, VULNERABLE))
    leads = [f for f in flags if f.rule == "anchor-unchecked-writable-account"]
    assert leads, "a raw writable UncheckedAccount with no binding must be a lead"
    assert all("vault: UncheckedAccount" in f.evidence for f in leads)
    assert {f.function for f in leads} >= {"withdraw"}
    assert all(f.path == "lib.rs" and f.line > 0 for f in leads)


def test_each_guarded_account_is_silent(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, GUARDED))
    assert not [f for f in flags if f.rule == "anchor-unchecked-writable-account"]
    assert not [f for f in flags if f.rule == "anchor-unchecked-cpi"]


def test_cross_field_has_one_binds_the_raw_account(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, GUARDED))
    assert not [
        f
        for f in flags
        if f.rule == "anchor-unchecked-writable-account" and "integration_acc_3" in f.evidence
    ]


def test_unchecked_cpi_is_a_lead(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, VULNERABLE))
    leads = [f for f in flags if f.rule == "anchor-unchecked-cpi"]
    assert [f.function for f in leads] == ["cpi_unsafe"]


def test_a_read_after_a_caller_routed_cpi_is_a_lead(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, STALE_READ))
    leads = {f.function: f for f in flags if f.rule == "anchor-stale-read-after-cpi"}
    assert set(leads) == {"stale", "stale_ctx"}
    assert all("load_authority" in f.evidence for f in leads.values())


def test_unload_a_pinned_id_and_a_checked_loader_clear_the_stale_read(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, STALE_READ))
    flagged = {f.function for f in flags if f.rule == "anchor-stale-read-after-cpi"}
    guarded = {"unloaded", "pinned", "typed_program_ctx", "loader_load", "no_cpi"}
    assert not (flagged & guarded), f"guarded twins must stay silent, got {flagged & guarded}"


def test_a_negative_program_id_comparison_pins_the_cpi(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, STALE_READ))
    assert "pinned" not in {f.function for f in flags if f.rule == "anchor-unchecked-cpi"}


def test_a_realloc_payer_that_is_not_a_signer_is_a_lead(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, REALLOC))
    leads = {f.function: f for f in flags if f.rule == "anchor-realloc-unsigned-payer"}
    assert set(leads) == {"trim_unsafe", "trim_program_owned"}
    assert "`user`" in leads["trim_unsafe"].evidence
    assert "UncheckedAccount" in leads["trim_unsafe"].evidence
    assert "`config`" in leads["trim_program_owned"].evidence


def test_a_signer_payer_and_a_self_payer_stay_silent(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, REALLOC))
    flagged = {f.function for f in flags if f.rule == "anchor-realloc-unsigned-payer"}
    assert not (flagged & {"trim_safe", "trim_self"}), flagged


def test_a_locally_built_instruction_is_not_a_caller_routed_cpi(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, LOCAL_INSTRUCTION))
    assert not [f for f in flags if f.rule == "anchor-unchecked-cpi"]


def test_a_multisig_change_is_judged_by_its_struct_not_its_body(tmp_path):
    """The rule is Substrate-only: on Anchor consent is in the Accounts struct."""
    for source in (MULTISIG_GUARDED, MULTISIG_UNGUARDED):
        flags = evaluate_rust(_scan(tmp_path, source))
        assert "anchor-multisig-unchecked" not in {f.rule for f in flags}


def test_frame_shaped_rules_do_not_fire_on_anchor(tmp_path):
    """A panic, a bounded iteration and a deref are not leads on Solana."""
    flags = evaluate_rust(_scan(tmp_path, FRAME_SHAPES))
    rules = {f.rule for f in flags}
    assert not (rules & {"panic-in-dispatchable", "unbounded-storage-iteration"}), rules
    assert "multiplication-without-checked" not in rules, rules


def test_frame_only_rules_do_not_fire_on_anchor(tmp_path):
    flags = evaluate_rust(_scan(tmp_path, VULNERABLE))
    rules = {f.rule for f in flags}
    assert "no-origin-check" not in rules
    assert "missing-weight-annotation" not in rules


def test_every_rule_category_exists_in_the_objective_catalog():
    for rule in RUST_RULES:
        assert rule.category in _OBJECTIVE_CATALOG, rule.category


def test_cli_ingest_reports_anchor_dispatchables_and_leads(tmp_path):
    (tmp_path / "lib.rs").write_text(VULNERABLE, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(tmp_path), "--language", "rust", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    assert payload["dispatchables"] >= 2
    assert payload["leads"] >= 2


def _authorization_verdicts(tmp_path: Path, source: str):
    from blackheart.interrogate import interrogate

    (tmp_path / "lib.rs").write_text(source, encoding="utf-8")
    verdicts, language, errors = interrogate(str(tmp_path), "rust")
    assert language == "rust"
    assert errors == ()
    return [v for v in verdicts if v.claim.key.startswith("authorization:")]


def test_anchor_authorization_is_judged_by_the_accounts_struct(tmp_path):
    verdicts = _authorization_verdicts(tmp_path, VULNERABLE)
    withdraw = [v for v in verdicts if v.claim.subject.endswith(".withdraw")]
    assert withdraw
    for v in withdraw:
        assert v.status == "FALSIFIED"
        assert "unbound writable account" in v.method
        assert "no origin check in the dispatchable body" not in v.counterexample
        assert "Accounts struct" in v.claim.statement


def test_guarded_anchor_accounts_never_produce_a_false_authorization_claim(tmp_path):
    verdicts = _authorization_verdicts(tmp_path, GUARDED)
    assert verdicts, "the guarded fixture has dispatchables"
    assert not [v for v in verdicts if v.status == "FALSIFIED"]
    assert {v.status for v in verdicts} <= {"SURVIVED", "UNTESTABLE"}


def test_anchor_has_no_frame_weight_claim(tmp_path):
    from blackheart.interrogate import interrogate

    (tmp_path / "lib.rs").write_text(VULNERABLE, encoding="utf-8")
    verdicts, _, _ = interrogate(str(tmp_path), "rust")
    assert not [v for v in verdicts if v.claim.key.startswith("weighted:")]


TYPED_STATE = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;
    pub fn open(ctx: Context<Open>) -> Result<()> { Ok(()) }
}

#[derive(Accounts)]
pub struct Open<'info> {
    #[account(mut)]
    pub pool_state: AccountLoader<'info, PoolState>,
}
"""

RAW_STATE = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;
    pub fn open(ctx: Context<Open>) -> Result<()> { Ok(()) }
}

#[derive(Accounts)]
pub struct Open<'info> {
    /// CHECK:
    #[account(mut)]
    pub vault: UncheckedAccount<'info>,
}
"""


def test_a_typed_program_account_is_not_called_forgeable(tmp_path):
    """``AccountLoader<PoolState>`` is owner- and discriminator-checked by Anchor.

    Saying "the caller may substitute an account they control" about it is false,
    and at `high` it buried the raw leads: on Raydium CLMM 24 of 33 leads were this
    shape. The honest claim is that nothing binds the account to the pool the
    instruction requires, at `medium`.
    """
    flags = [f for f in evaluate_rust(_scan(tmp_path, TYPED_STATE))
             if f.rule == "anchor-pda-unchecked"]
    assert flags, "a written typed state account with no seeds is still a lead"
    assert all(f.severity_hint == "medium" for f in flags)
    assert all("substitute an account they control" not in f.evidence for f in flags)
    assert any("AccountLoader" in f.evidence for f in flags)


def test_a_raw_account_keeps_the_substitution_claim(tmp_path):
    flags = [f for f in evaluate_rust(_scan(tmp_path, RAW_STATE))
             if f.rule == "anchor-pda-unchecked"]
    assert flags and flags[0].severity_hint == "high"
    assert "substitute an account they control" in flags[0].evidence


def test_a_typed_spl_account_is_a_lead_about_its_mint_and_authority(tmp_path):
    """The owner check for an SPL account is the token program's, so any account of
    that program passes; dropping this shape silently was a blind spot."""
    src = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;
    pub fn open(ctx: Context<Open>) -> Result<()> { Ok(()) }
}

#[derive(Accounts)]
pub struct Open<'info> {
    #[account(mut)]
    pub vault: Account<'info, TokenAccount>,
}
"""
    flags = [f for f in evaluate_rust(_scan(tmp_path, src))
             if f.rule == "anchor-pda-unchecked"]
    assert flags, "a written, unbound SPL vault must still be a lead"
    assert flags[0].severity_hint == "medium"
    assert "mint and authority" in flags[0].evidence


def test_a_signer_is_never_reported_as_substitutable(tmp_path):
    """A `Signer` is the caller's own account; there is nothing to substitute.

    Raydium's `pool_creator: Signer` was reported this way before the rule split.
    """
    src = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;
    pub fn create(ctx: Context<Create>) -> Result<()> { Ok(()) }
}

#[derive(Accounts)]
pub struct Create<'info> {
    #[account(mut)]
    pub pool_creator: Signer<'info>,
}
"""
    assert not [f for f in evaluate_rust(_scan(tmp_path, src))
                if f.rule == "anchor-pda-unchecked"]
