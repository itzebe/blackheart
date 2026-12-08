"""The Cairo adapter compiles and runs a reproduction with ``scarb cairo-test``.

The vulnerable twin credits without a matching debit, so the generated test
breaks conservation and the run is ``REPRODUCED``. The guarded twin debits
before crediting, so the test passes and the run is ``FAIL``. The adapter is
exercised against the real Scarb toolchain installed on this host.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from blackheart.repro.lang import LanguageReproSpec, run_language_repro

VULNERABLE = """
#[derive(Drop)]
pub struct Token {
    pub alice: u128,
    pub bob: u128,
    pub total: u128,
}

pub fn transfer(ref self: Token, to: u8, amount: u128) {
    if to == 0 {
        self.alice += amount;
    } else {
        self.bob += amount;
    }
}
"""

GUARDED = """
#[derive(Drop)]
pub struct Token {
    pub alice: u128,
    pub bob: u128,
    pub total: u128,
}

pub fn transfer(ref self: Token, to: u8, amount: u128) {
    if to == 0 {
        self.bob -= amount;
        self.alice += amount;
    } else {
        self.alice -= amount;
        self.bob += amount;
    }
}
"""

needs_scarb = pytest.mark.skipif(
    shutil.which("scarb") is None, reason="scarb is not installed")


def _spec(path: Path) -> LanguageReproSpec:
    return LanguageReproSpec(
        language="cairo", source=str(path), class_name="Token",
        steps=({"action": "transfer", "args": [0, 1]},))


@needs_scarb
def test_cairo_vulnerable_is_reproduced(tmp_path: Path):
    path = tmp_path / "token.cairo"
    path.write_text(VULNERABLE, encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "REPRODUCED", outcome.detail


@needs_scarb
def test_cairo_guarded_does_not_reproduce(tmp_path: Path):
    path = tmp_path / "token.cairo"
    path.write_text(GUARDED, encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "FAIL", outcome.detail


def test_cairo_missing_toolchain_is_unavailable(tmp_path: Path, monkeypatch):
    path = tmp_path / "token.cairo"
    path.write_text(VULNERABLE, encoding="utf-8")
    monkeypatch.setattr("blackheart.repro.cairo.shutil.which", lambda _n: None)
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "UNAVAILABLE"
