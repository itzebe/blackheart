"""Solana depth: the six Anchor classes the executable model does not cover.

Each rule must fire on the vulnerable shape and stay silent on its guarded twin.
The twins differ only in the check that closes the class (a bound close
destination, a mint identity, a real sysvar type, ``init`` instead of
``init_if_needed``, seeds/bump, an extension check), so a rule that fires on the
twin is a false positive, not recall.

``anchor-multisig-unchecked`` is not here: on Anchor the consent lives in the
Accounts struct (a `Signer` bound by `has_one`/`constraint`, or an `impl`
`validate()`), which a body-level rule cannot see -- every membership change in
the in-scope Squads tree is guarded that way. The rule is Substrate-only.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.rust import ingest_rust
from blackheart.ingest.rust_flags import RUST_RULES, evaluate_rust


VULNERABLE = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn close_it(ctx: Context<CloseUnbound>) -> Result<()> {
        Ok(())
    }
    pub fn mint_it(ctx: Context<MintUnbound>) -> Result<()> {
        token::mint_to(&ctx.accounts.mint, 1)?;
        Ok(())
    }
    pub fn read_clock(ctx: Context<SysvarUnchecked>) -> Result<()> {
        Ok(())
    }
    pub fn init_cfg(ctx: Context<InitIfNeeded>) -> Result<()> {
        Ok(())
    }
    pub fn write_state(ctx: Context<PdaUnchecked>) -> Result<()> {
        Ok(())
    }
    pub fn hook(ctx: Context<Token2022>) -> Result<()> {
        let _ = TransferHook;
        Ok(())
    }
    pub fn change(ctx: Context<Multisig>) -> Result<()> {
        set_threshold(1)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CloseUnbound<'info> {
    #[account(mut, close = rent_to)]
    pub vault: Account<'info, Vault>,
    /// CHECK: destination
    pub rent_to: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct MintUnbound<'info> {
    #[account(mut)]
    pub mint: Account<'info, Mint>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SysvarUnchecked<'info> {
    pub clock: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct InitIfNeeded<'info> {
    #[account(init_if_needed, payer = authority)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct PdaUnchecked<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct Token2022<'info> {
    pub mint: Account<'info, Mint>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct Multisig<'info> {
    pub authority: Signer<'info>,
}
"""


GUARDED = """
use anchor_lang::prelude::*;

#[program]
pub mod demo {
    use super::*;

    pub fn close_it(ctx: Context<CloseBound>) -> Result<()> {
        Ok(())
    }
    pub fn mint_it(ctx: Context<MintBound>) -> Result<()> {
        token::mint_to(&ctx.accounts.mint, 1)?;
        Ok(())
    }
    pub fn read_clock(ctx: Context<SysvarReal>) -> Result<()> {
        Ok(())
    }
    pub fn init_cfg(ctx: Context<InitOnce>) -> Result<()> {
        Ok(())
    }
    pub fn write_state(ctx: Context<PdaBound>) -> Result<()> {
        Ok(())
    }
    pub fn hook(ctx: Context<Token2022Checked>) -> Result<()> {
        check_extension(&ctx.accounts.mint)?;
        Ok(())
    }
    pub fn change(ctx: Context<MultisigChecked>) -> Result<()> {
        require!(ctx.accounts.authority.is_signer, ErrorCode::Unauthorized);
        set_threshold(1)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CloseBound<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump, close = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct MintBound<'info> {
    #[account(mut, address = crate::KNOWN_MINT)]
    pub mint: Account<'info, Mint>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SysvarReal<'info> {
    pub clock: Sysvar<'info, Clock>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct InitOnce<'info> {
    #[account(init, payer = authority)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct PdaBound<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct Token2022Checked<'info> {
    pub mint: Account<'info, Mint>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct MultisigChecked<'info> {
    pub authority: Signer<'info>,
}
"""

NEW_RULES = (
    "anchor-close-unbound",
    "anchor-mint-unbound",
    "anchor-sysvar-unchecked",
    "anchor-init-if-needed",
    "anchor-pda-unchecked",
    "anchor-token2022-unvalidated",
)


def _scan(tmp_path: Path, source: str):
    (tmp_path / "lib.rs").write_text(source, encoding="utf-8")
    return ingest_rust(tmp_path)


def _rules_fired(flags) -> set[str]:
    return {flag.rule for flag in flags}


def test_every_new_rule_fires_on_the_vulnerable_shapes(tmp_path: Path) -> None:
    fired = _rules_fired(evaluate_rust(_scan(tmp_path, VULNERABLE)))
    for rule in NEW_RULES:
        assert rule in fired, f"{rule} did not fire on its vulnerable shape"


def test_every_new_rule_is_silent_on_its_guarded_twin(tmp_path: Path) -> None:
    fired = _rules_fired(evaluate_rust(_scan(tmp_path, GUARDED)))
    for rule in NEW_RULES:
        assert rule not in fired, f"{rule} fired on its guarded twin"


def test_the_new_rules_are_registered_and_categorised() -> None:
    by_name = {rule.name: rule for rule in RUST_RULES}
    for rule in NEW_RULES:
        assert rule in by_name
        assert by_name[rule].category
        assert by_name[rule].rationale and by_name[rule].question


def test_a_check_comment_never_clears_a_lead(tmp_path: Path) -> None:
    # The vulnerable source carries `/// CHECK:` on the close destination; an
    # assertion is not a check, so the rule must still fire.
    flags = evaluate_rust(_scan(tmp_path, VULNERABLE))
    assert "anchor-close-unbound" in _rules_fired(flags)
