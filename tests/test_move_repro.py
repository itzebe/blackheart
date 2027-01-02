"""The Move adapter compiles and runs a reproduction with ``aptos move test``.

The vulnerable twin credits without a matching debit, so the generated test
breaks conservation and the run is ``REPRODUCED``. The guarded twin debits
before crediting, so the test passes and the run is ``FAIL``. Exercised against
the real Aptos CLI installed on this host.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.repro import move as move_mod
from blackheart.repro.lang import LanguageReproSpec, run_language_repro

VULNERABLE = """
module mprobe::token {
    struct Token has drop {
        alice: u64,
        bob: u64,
        total: u64,
    }

    public fun new(): Token {
        Token { alice: 100, bob: 100, total: 200 }
    }

    public fun transfer(token: &mut Token, to: u8, amount: u64) {
        if (to == 0) {
            token.alice = token.alice + amount;
        } else {
            token.bob = token.bob + amount;
        }
    }

    public fun alice(t: &Token): u64 { t.alice }
    public fun bob(t: &Token): u64 { t.bob }
    public fun total(t: &Token): u64 { t.total }
}
"""

GUARDED = """
module mprobe::token {
    struct Token has drop {
        alice: u64,
        bob: u64,
        total: u64,
    }

    public fun new(): Token {
        Token { alice: 100, bob: 100, total: 200 }
    }

    public fun transfer(token: &mut Token, to: u8, amount: u64) {
        if (to == 0) {
            token.bob = token.bob - amount;
            token.alice = token.alice + amount;
        } else {
            token.alice = token.alice - amount;
            token.bob = token.bob + amount;
        }
    }

    public fun alice(t: &Token): u64 { t.alice }
    public fun bob(t: &Token): u64 { t.bob }
    public fun total(t: &Token): u64 { t.total }
}
"""

needs_aptos = pytest.mark.skipif(
    move_mod._aptos() is None, reason="aptos is not installed")


def _spec(path: Path) -> LanguageReproSpec:
    return LanguageReproSpec(
        language="move", source=str(path), class_name="token",
        steps=({"action": "transfer", "args": [0, 1]},))


@needs_aptos
def test_move_vulnerable_is_reproduced(tmp_path: Path):
    path = tmp_path / "token.move"
    path.write_text(VULNERABLE, encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "REPRODUCED", outcome.detail


@needs_aptos
def test_move_guarded_does_not_reproduce(tmp_path: Path):
    path = tmp_path / "token.move"
    path.write_text(GUARDED, encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "FAIL", outcome.detail


def test_move_missing_toolchain_is_unavailable(tmp_path: Path, monkeypatch):
    path = tmp_path / "token.move"
    path.write_text(VULNERABLE, encoding="utf-8")
    monkeypatch.setattr("blackheart.repro.move._aptos", lambda: None)
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "UNAVAILABLE"


def test_move_source_without_module_is_unmodelled(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("blackheart.repro.move._aptos", lambda: "/usr/bin/aptos")
    path = tmp_path / "token.move"
    path.write_text("// not a module\n", encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "UNMODELLED"


# --- Sui dialect ------------------------------------------------------------
#
# Sui is Move with a different toolchain (`sui move test`), a 2024 edition that
# requires `public struct` and a `mut` binding to take `&mut` of a local, and a
# package that resolves its framework itself. The same Token shape and the same
# conservation assertion must discriminate on it.

SUI_VULNERABLE = """
module mprobe::token;

public struct Token has drop {
    alice: u64,
    bob: u64,
    total: u64,
}

public fun new(): Token {
    Token { alice: 100, bob: 100, total: 200 }
}

public fun transfer(token: &mut Token, to: u8, amount: u64) {
    if (to == 0) {
        token.alice = token.alice + amount;
    } else {
        token.bob = token.bob + amount;
    }
}

public fun alice(t: &Token): u64 { t.alice }
public fun bob(t: &Token): u64 { t.bob }
public fun total(t: &Token): u64 { t.total }
"""

SUI_GUARDED = SUI_VULNERABLE.replace(
    "        token.alice = token.alice + amount;",
    "        token.bob = token.bob - amount;\n        token.alice = token.alice + amount;",
).replace(
    "        token.bob = token.bob + amount;",
    "        token.alice = token.alice - amount;\n        token.bob = token.bob + amount;",
)

needs_sui = pytest.mark.skipif(
    move_mod._sui() is None, reason="sui is not installed")


def _sui_spec(path: Path) -> LanguageReproSpec:
    return LanguageReproSpec(
        language="move", source=str(path), class_name="token", dialect="sui",
        steps=({"action": "transfer", "args": [0, 1]},))


def test_sui_is_detected_from_the_framework_modules():
    spec = LanguageReproSpec(language="move", source="x.move", class_name="token")
    # A module that names a Sui framework module is Sui without being told.
    assert move_mod.dialect_for(spec, "module a::b;\nuse sui::clock::Clock;\n") == "sui"
    assert move_mod.dialect_for(
        spec, "module a::b;\nuse tx_context::TxContext;\n") == "sui"
    # A plain Token shape names no framework module, so it keeps the Aptos
    # default this adapter had before Sui was supported.
    assert move_mod.dialect_for(spec, VULNERABLE) == "aptos"


def test_a_declared_dialect_wins_over_detection():
    spec = LanguageReproSpec(language="move", source="x.move", class_name="token",
                             dialect="aptos")
    assert move_mod.dialect_for(spec, SUI_VULNERABLE) == "aptos"


def test_sui_may_be_spelled_as_the_language():
    spec = LanguageReproSpec.from_dict(
        {"language": "sui", "source": "x.move", "class_name": "token"})
    assert (spec.language, spec.dialect) == ("move", "sui")
    assert spec.to_dict()["dialect"] == "sui"


def test_the_sui_package_does_not_claim_a_framework_address():
    spec = LanguageReproSpec(language="move", source="x.move", class_name="token")
    toml, test = move_mod.render_package(spec, SUI_VULNERABLE, "sui")
    assert 'edition = "2024"' in toml
    assert 'mprobe = "0x0"' in toml
    assert "let mut token" in test


@needs_sui
def test_sui_vulnerable_is_reproduced(tmp_path: Path):
    path = tmp_path / "token.move"
    path.write_text(SUI_VULNERABLE, encoding="utf-8")
    outcome = run_language_repro(_sui_spec(path))
    assert outcome.status == "REPRODUCED", outcome.detail


@needs_sui
def test_sui_guarded_does_not_reproduce(tmp_path: Path):
    path = tmp_path / "token.move"
    path.write_text(SUI_GUARDED, encoding="utf-8")
    outcome = run_language_repro(_sui_spec(path))
    assert outcome.status == "FAIL", outcome.detail


def test_sui_missing_toolchain_is_unavailable(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("blackheart.repro.move._sui", lambda: None)
    path = tmp_path / "token.move"
    path.write_text(SUI_VULNERABLE, encoding="utf-8")
    outcome = run_language_repro(_sui_spec(path))
    assert outcome.status == "UNAVAILABLE"
    assert "sui" in outcome.detail
