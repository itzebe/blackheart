"""A Python tree yields its own balance-accounting model.

The model is derived from the class's method bodies (not hand-written), and the
bounded-exhaustive certifier must find the double-credit bug in the vulnerable
twin while the guarded twin (a debit before the credit) stays clean.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.source_model import ModelNotDerivable, derive_model_target

VULNERABLE = '''
class Token:
    def __init__(self):
        self.balances = {}
        self.total = 0

    def transfer(self, sender, to, amount):
        self.balances[to] += amount
'''

GUARDED = '''
class Token:
    def __init__(self):
        self.balances = {}
        self.total = 0

    def transfer(self, sender, to, amount):
        if self.balances[sender] < amount:
            raise ValueError("insufficient")
        self.balances[sender] -= amount
        self.balances[to] += amount
'''


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_vulnerable_python_class_is_modelled_and_breaks(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.py", VULNERABLE)))
    assert model.language == "python"
    assert model.kind == "python"
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert cert.broke
    assert any(v["invariant_id"] == "conservation" for v in cert.violations)


def test_guarded_python_class_is_clean(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.py", GUARDED)))
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert not cert.broke


def test_python_tree_without_a_balances_class_is_not_derivable(tmp_path: Path):
    path = _write(tmp_path, "util.py", "def add(a, b):\n    return a + b\n")
    with pytest.raises(ModelNotDerivable):
        derive_model_target(str(path))


needs_python = pytest.mark.skipif(shutil.which("python3") is None,
                                  reason="python3 is not installed")


TOTAL_SUPPLY = '''
class Token:
    def __init__(self):
        self.balances = {}
        self.total_supply = 0

    def mint(self, to, amount):
        self.balances[to] += amount
        self.total_supply += amount
'''

TOTAL_SUPPLY_VULNERABLE = '''
class Token:
    def __init__(self):
        self.balances = {}
        self.total_supply = 0

    def transfer(self, sender, to, amount):
        self.balances[to] += amount
'''


def test_python_total_supply_is_modelled_as_total(tmp_path: Path):
    from blackheart.ingest.py_synth import synthesize_python

    synthesis = synthesize_python(_write(tmp_path, "token.py", TOTAL_SUPPLY))
    assert synthesis.target is not None
    assert "mint" in synthesis.modelled
    assert not any(name == "mint" for name, _ in synthesis.unmodelled)


def test_python_total_supply_conservation_break_is_caught(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.py", TOTAL_SUPPLY_VULNERABLE)))
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert cert.broke


GUARDED_MINT = '''
class Token:
    def __init__(self):
        self.balances = {}
        self.total_supply = 0

    def mint(self, to, amount):
        if amount > 100:
            raise ValueError("too much")
        self.balances[to] += amount
        self.total_supply += amount
'''

UNGUARDED_DEPOSIT = '''
class Vault:
    def __init__(self):
        self.balances = {}
        self.total = 0

    def deposit(self, to, amount):
        self.balances[to] += amount
        self.total += amount
'''


def test_python_unguarded_mint_breaks_supply_authorization(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.py", TOTAL_SUPPLY)))
    assert model.target._unauth_mint == frozenset({"mint"})
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert cert.broke
    assert any(v["invariant_id"] == "supply-authorization" for v in cert.violations)


def test_python_mint_with_a_guard_is_not_flagged(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.py", GUARDED_MINT)))
    assert model.target._unauth_mint == frozenset()
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert not cert.broke


def test_python_unguarded_deposit_is_not_a_mint(tmp_path: Path):
    model = derive_model_target(str(_write(tmp_path, "token.py", UNGUARDED_DEPOSIT)))
    assert model.target._unauth_mint == frozenset()
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert not cert.broke


@needs_python
def test_hunt_source_repro_python(tmp_path: Path):
    _write(tmp_path, "token.py", VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "hunt", "--source", str(tmp_path),
         "--depth", "3", "--runs", "40", "--repro", "--json"],
        capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload.get("reproduction", {}).get("status") == "REPRODUCED"
