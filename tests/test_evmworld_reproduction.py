"""Permanent acceptance bar for the evmworld reproduction engine.

Pins the three things that make it a usable *distinct-engine* cross-check:
  1. it reproduces a theft from a bytecode spec on blackheart's own EVM;
  2. it FAILS on a target that does not actually pay (discrimination);
  3. the crew verifier, run with ``--engine evmworld``, records an independent
     verification because ``evmworld`` (bytecode-interpreter) is a different
     semantics from the declarative-model producer.
"""
from blackheart import semantics
from blackheart.crew.model import CrewConfig, UnitRole, UnitSpec
from blackheart.crew.units import UnitContext, _verify
from blackheart.evm_repro import reproduce


def _init_code(runtime: bytes) -> bytes:
    """Init code that returns ``runtime``: PUSHn; PUSH1 0; MSTORE; PUSH1 n; PUSH1 32-n; RETURN."""
    n = len(runtime)
    assert 1 <= n <= 32
    return (bytes([0x5F + n]) + runtime + b"\x60\x00\x52"
            + bytes([0x60, n]) + bytes([0x60, 32 - n]) + b"\xf3")


# pays its whole native balance to any caller (SELFBALANCE, CALLER, GAS, CALL)
_VULN_BANK = bytes.fromhex("600060006000600047335af100")
# a target that does nothing (STOP) -- the attack must NOT reproduce
_NOOP = bytes.fromhex("00")


def _bank_spec(runtime: bytes, amount: int = 1000) -> dict:
    return {
        "name": "pays-anyone-bank",
        "accounts": {"owner": "1000000000000000000", "attacker": "0"},
        "deploy": [{"name": "bank", "init_code": "0x" + _init_code(runtime).hex(),
                    "value": str(amount)}],  # fund the bank at deploy
        "calls": [
            {"from": "attacker", "to": "bank", "calldata": "0x", "value": "0"},  # attack
        ],
        "assertions": [
            {"kind": "call_succeeded", "index": 0},
            {"kind": "native_balance_at_least", "account": "attacker", "amount": str(amount)},
        ],
    }


def test_engine_reproduces_a_theft_on_evmworld():
    result = reproduce(_bank_spec(_VULN_BANK))
    assert result.status == "REPRODUCED", result.reason
    assert result.engine == "evmworld"
    assert result.semantics == "bytecode-interpreter"


def test_engine_fails_when_the_target_does_not_pay():
    result = reproduce(_bank_spec(_NOOP))
    assert result.status == "FAIL"


def test_evmworld_and_statespace_are_distinct_semantics():
    assert semantics.distinct_semantics("statespace", "evmworld") is True


_EVM_SOURCE = "tests/fixtures/solvency"  # a real Solidity tree (so evmworld applies)


def _verify_with(**kwargs):
    config = CrewConfig(**kwargs)
    return _verify(UnitSpec(name="verify", role=UnitRole.VERIFY, engine="evmworld"),
                   UnitContext(config=config))


def test_crew_engine_evmworld_records_a_distinct_engine_verification():
    out = _verify_with(source=_EVM_SOURCE, engine="evmworld",
                       repro_spec=_bank_spec(_VULN_BANK))
    assert out.verdict == "VERIFIED"
    finding = out.payload[0]
    assert finding["disposition"] == "INDEPENDENTLY_VERIFIED"
    assert finding["independence"]["producer_semantics"] == "declarative-model"
    assert finding["independence"]["verifier_semantics"] == "bytecode-interpreter"
    assert finding["independence"]["distinct"] is True


def test_crew_evmworld_refuses_a_non_evm_target():
    # evmworld runs EVM bytecode; a registry target is a declarative model, not bytecode.
    out = _verify_with(target="bank", engine="evmworld", repro_spec=_bank_spec(_VULN_BANK))
    assert out.verdict == "UNVERIFIED"
    assert out.status == "BLOCKED"
    assert "EVM" in out.summary


def test_crew_evmworld_refuses_a_non_evm_source(tmp_path):
    (tmp_path / "main.go").write_text("package main\nfunc main() {}\n")
    out = _verify_with(source=str(tmp_path), engine="evmworld",
                       repro_spec=_bank_spec(_VULN_BANK))
    assert out.verdict == "UNVERIFIED"
    assert out.status == "BLOCKED"


def test_crew_evmworld_refuses_a_tree_where_non_evm_dominates(tmp_path):
    (tmp_path / "Bank.sol").write_text("contract Bank {}\n")
    for i in range(5):
        (tmp_path / f"m{i}.go").write_text("package main\n")
    out = _verify_with(source=str(tmp_path), engine="evmworld",
                       repro_spec=_bank_spec(_VULN_BANK))
    assert out.verdict == "UNVERIFIED"
    assert out.status == "BLOCKED"
    assert "non-EVM" in out.summary


def test_crew_evmworld_allows_an_evm_dominant_mixed_tree(tmp_path):
    for i in range(3):
        (tmp_path / f"C{i}.sol").write_text("contract C {}\n")
    (tmp_path / "tool.go").write_text("package main\n")
    out = _verify_with(source=str(tmp_path), engine="evmworld",
                       repro_spec=_bank_spec(_VULN_BANK))
    assert out.verdict == "VERIFIED"


def test_crew_evmworld_without_spec_is_unverified():
    out = _verify_with(source=_EVM_SOURCE, engine="evmworld")
    assert out.verdict == "UNVERIFIED"
    assert out.status == "BLOCKED"
