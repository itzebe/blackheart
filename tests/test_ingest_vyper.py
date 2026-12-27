"""Vyper ingestion must read the decorator-based surface and flag only real gaps."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.ingest import detect_language
from blackheart.ingest.vyper import evaluate_vyper, scan_vyper

SAMPLE = '''# a small vault
owner: public(address)
balance: public(uint256)

@external
def withdraw(amount: uint256):
    self.balance -= amount
    send(msg.sender, amount)

@external
@payable
def deposit():
    self.balance += msg.value

@external
@nonreentrant("lock")
def safe_withdraw(amount: uint256):
    self.balance -= amount
    send(msg.sender, amount)

@external
def takeover():
    self.owner = msg.sender
'''


def test_scanner_recovers_functions_and_state():
    report = scan_vyper(SAMPLE, "vault.vy")
    names = [f.name for f in report.functions]
    assert names == ["withdraw", "deposit", "safe_withdraw", "takeover"]
    assert report.state_vars == {"owner": "public(address)", "balance": "public(uint256)"}
    assert report.functions[2].nonreentrant


def test_rules_flag_the_unguarded_and_clear_the_guarded_twin():
    report = scan_vyper(SAMPLE, "vault.vy")
    flags = evaluate_vyper(report)
    rules = {(f.rule, f.function) for f in flags}
    assert ("vyper-missing-nonreentrant", "withdraw") in rules  # writes state and send()
    # deposit writes state but makes no external call: there is no callee to re-enter.
    assert ("vyper-missing-nonreentrant", "deposit") not in rules
    assert ("vyper-missing-nonreentrant", "safe_withdraw") not in rules
    assert ("vyper-payable-without-guard", "deposit") in rules
    # takeover writes owner but checks msg.sender: it is the guarded form.
    assert ("vyper-unguarded-privileged-write", "takeover") not in rules
    assert ("vyper-ownerless-init", "withdraw") in rules
    assert all(f.category for f in flags)


def test_a_constructor_assignment_is_not_an_unprivileged_write():
    # A deployment-time assignment is not reachable by an arbitrary caller, so
    # it must not read as "any caller may take the privileged slot".
    sample = '''owner: public(address)
admin: public(address)

@external
def __init__(owner: address):
    self.owner = owner
    self.admin = owner

@external
def set_admin(_admin: address):
    self.admin = _admin
'''
    flags = evaluate_vyper(scan_vyper(sample, "c.vy"))
    rules = {(f.rule, f.function) for f in flags}
    assert ("vyper-unguarded-privileged-write", "__init__") not in rules
    assert ("vyper-unguarded-privileged-write", "set_admin") in rules


def test_reentrancy_lead_requires_an_external_call():
    # A state write alone is not a reentrancy lead; a state write plus a real
    # external call (raw_call/send/extcall/interface call) is. This is the
    # guarded twin: the same write, one with a callee and one without.
    src = '''balance: public(uint256)

@external
def quiet(x: uint256):
    self.balance = x

@external
def dangerous(x: uint256):
    self.balance = x
    raw_call(msg.sender, b"")
'''
    flags = evaluate_vyper(scan_vyper(src, "twin.vy"))
    rules = {(f.rule, f.function) for f in flags}
    assert ("vyper-missing-nonreentrant", "dangerous") in rules
    assert ("vyper-missing-nonreentrant", "quiet") not in rules


def test_interface_stubs_and_comment_apostrophes_do_not_swallow_functions():
    # An indented ``def`` inside ``interface`` is a stub, not a function; and a
    # lone apostrophe in a comment must not start a "string" that blanks the
    # functions below it (both once lost the whole Curve pool surface).
    src = '''# Curve's pool - don't lose the functions below this comment
interface Factory:
    def admin() -> address: view
    def views_implementation() -> address: view

owner: public(address)

@external
def set_owner(new_owner: address):
    self.owner = new_owner

@external
def get_owner() -> address:
    return self.owner
'''
    report = scan_vyper(src, "pool.vy")
    assert [f.name for f in report.functions] == ["set_owner", "get_owner"]


def test_a_multiline_signature_is_recovered():
    # ``def exchange(\n  i: int128,\n ...`` must not be dropped because its
    # closing ``)`` is on a later line -- that hid every core swap function.
    src = '''
@external
def exchange(
    i: int128,
    j: int128,
    dx: uint256,
) -> uint256:
    return dx
'''
    report = scan_vyper(src, "pool.vy")
    assert [f.name for f in report.functions] == ["exchange"]
    assert "i: int128" in report.functions[0].params


def test_every_vyper_category_exists_in_the_objective_catalog():
    from blackheart.objectives import _OBJECTIVE_CATALOG

    report = scan_vyper(SAMPLE, "vault.vy")
    for flag in evaluate_vyper(report):
        assert flag.category in _OBJECTIVE_CATALOG


def test_detection_prefers_a_pure_vyper_tree(tmp_path: Path):
    (tmp_path / "Vault.vy").write_text(SAMPLE, encoding="utf-8")
    assert detect_language(str(tmp_path)) == "vyper"
    (tmp_path / "Other.sol").write_text("contract A {}", encoding="utf-8")
    assert detect_language(str(tmp_path)) == "unknown"


def test_cli_ingests_a_vyper_file(tmp_path: Path):
    target = tmp_path / "Vault.vy"
    target.write_text(SAMPLE, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target), "--language", "vyper"],
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "Vyper surface" in result.stdout
    assert "vyper-missing-nonreentrant" in result.stdout


def test_cli_synthesize_models_a_vyper_contract(tmp_path: Path):
    # ``--synthesize`` used to be accepted and silently ignored for Vyper: the
    # Vyper branch returned before the shared synthesis block. A model that did
    # not run must not look like one that did.
    target = tmp_path / "Vault.vy"
    target.write_text(SAMPLE, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--language", "vyper", "--synthesize", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["synthesis"], payload.keys()
    entry = payload["synthesis"][0]
    assert entry["contract"] == "Vault"
    assert entry["modelled_ops"]
    assert payload["model_coverage"]["Vault"]["complete"] is False


def test_cli_exec_is_refused_for_vyper(tmp_path: Path):
    # Foundry execution renders a Solidity test; refusing is honest, silently
    # ignoring the flag is not.
    target = tmp_path / "Vault.vy"
    target.write_text(SAMPLE, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--language", "vyper", "--synthesize", "--exec"],
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 2
    assert "not supported for --language vyper" in result.stderr
