"""A JavaScript/TypeScript tree yields its own balance-accounting model.

The model is derived from the class's method bodies (not hand-written), and the
bounded-exhaustive certifier must find the double-credit bug in the vulnerable
twin while the guarded twin (a debit before the credit) stays clean.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.source_model import ModelNotDerivable, derive_model_target

VULNERABLE = """
export class Token {
  constructor() {
    this.balances = {};
    this.total = 0;
  }
  transfer(from, to, amount) {
    this.balances[to] += amount;
  }
}
"""

GUARDED = """
export class Token {
  constructor() {
    this.balances = {};
    this.total = 0;
  }
  transfer(from, to, amount) {
    if (this.balances[from] < amount) throw new Error("insufficient");
    this.balances[from] -= amount;
    this.balances[to] += amount;
  }
}
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_vulnerable_double_credit_is_found(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.js", VULNERABLE)))
    assert model.language == "javascript"
    assert model.kind == "javascript"
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert cert.broke
    assert any(v["invariant_id"] == "conservation" for v in cert.violations)


def test_guarded_twin_is_clean(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.js", GUARDED)))
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert not cert.broke


def test_typescript_is_recognised(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.ts", VULNERABLE)))
    assert model.language == "typescript"


def test_a_tree_without_a_balances_class_is_not_derivable(tmp_path: Path):
    path = _write(tmp_path, "util.js", "export function add(a, b) { return a + b; }\n")
    with pytest.raises(ModelNotDerivable):
        derive_model_target(str(path))
