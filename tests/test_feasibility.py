"""Live feasibility is honest: FEASIBLE only when every read holds, UNKNOWN otherwise.

Every test injects a fake chain client and a fake Sourcify client, so nothing
here touches the network. The bytecode is a hand-built dispatcher so the
selector check exercises the real ``analyse_selectors`` reachability path.
"""

import pytest

from blackheart.feasibility import (
    FEASIBLE,
    INFEASIBLE,
    UNKNOWN,
    FeasibilitySpec,
    assess,
    spec_from_witness,
    witness_contracts,
)
from blackheart.watch.source import SourceBundle

TARGET = "0x" + "11" * 20
TOKEN = "0x" + "22" * 20
TOKEN2 = "0x" + "33" * 20
SELECTOR = "0xdeadbeef"


def dispatcher(selector: str) -> str:
    # PUSH4 <sel> EQ PUSH1 0x0a JUMPI STOP JUMPDEST STOP
    body = selector.removeprefix("0x")
    return "0x63" + body + "14" + "600a" + "57" + "00" + "5b" + "00"


class FakeChain:
    def __init__(self, *, chain_id=1, code=None, balances=None, raise_on=()):
        self.chain_id = chain_id
        self.code = {k.lower(): v for k, v in (code or {}).items()}
        self.balances = {k.lower(): v for k, v in (balances or {}).items()}
        self.raise_on = set(raise_on)

    def call(self, method, params):
        if method in self.raise_on:
            raise RuntimeError("rpc down")
        if method == "eth_chainId":
            return hex(self.chain_id)
        if method == "eth_getCode":
            return self.code.get(params[0].lower(), "0x")
        if method == "eth_call":
            return hex(self.balances.get(params[0]["to"].lower(), 0))
        raise AssertionError(f"unexpected method {method}")


class FakeSource:
    def __init__(self, status="verified"):
        self.status = status

    def fetch(self, chain_id, address):
        files = {"Bank.sol": "contract Bank {}"} if self.status == "verified" else {}
        return SourceBundle(chain_id=chain_id, address=address,
                            ok=self.status == "verified", status=self.status,
                            files=files, compiler="0.8.24",
                            compiler_version="0.8.24")


def _spec(**overrides):
    base = dict(chain="mainnet", at_block=21_000_000, target_name="Bank",
                target_address=TARGET, chain_id=1, assets=(("TKN", TOKEN),),
                required_selectors=(SELECTOR,), require_verified_source=True)
    base.update(overrides)
    return FeasibilitySpec(**base)


def _healthy(**overrides):
    chain = FakeChain(code={TARGET: dispatcher(SELECTOR), TOKEN: "0x6000"},
                      balances={TOKEN: 500})
    return assess(_spec(**overrides), client=chain, source_client=FakeSource())


def test_feasible_when_code_selector_source_and_value_hold():
    report = _healthy()
    assert report.status == FEASIBLE, report.to_dict()
    assert report.feasible
    assert report.value_by_asset() == {"TKN": 500}


def test_value_at_risk_is_reported_per_asset_in_raw_units():
    chain = FakeChain(code={TARGET: dispatcher(SELECTOR), TOKEN: "0x6000",
                            TOKEN2: "0x6000"},
                      balances={TOKEN: 500, TOKEN2: 7})
    report = assess(_spec(assets=(("A", TOKEN), ("B", TOKEN2))),
                    client=chain, source_client=FakeSource())
    assert report.status == FEASIBLE
    assert report.value_by_asset() == {"A": 500, "B": 7}


def test_infeasible_when_target_holds_nothing():
    chain = FakeChain(code={TARGET: dispatcher(SELECTOR), TOKEN: "0x6000"},
                      balances={TOKEN: 0})
    report = assess(_spec(), client=chain, source_client=FakeSource())
    assert report.status == INFEASIBLE
    assert any("holds 0" in r for r in report.reasons)


def test_infeasible_when_selector_is_data_only():
    chain = FakeChain(code={TARGET: "0x63" + SELECTOR.removeprefix("0x") + "00" * 6,
                            TOKEN: "0x6000"}, balances={TOKEN: 500})
    report = assess(_spec(), client=chain, source_client=FakeSource())
    assert report.status == INFEASIBLE
    assert any(r.startswith("selector:") for r in report.reasons)


def test_infeasible_when_there_is_no_code():
    chain = FakeChain(code={TOKEN: "0x6000"}, balances={TOKEN: 500})
    report = assess(_spec(), client=chain, source_client=FakeSource())
    assert report.status == INFEASIBLE
    assert any(r.startswith("code:") for r in report.reasons)


def test_infeasible_on_a_different_chain():
    chain = FakeChain(chain_id=5, code={TARGET: dispatcher(SELECTOR), TOKEN: "0x6000"},
                      balances={TOKEN: 500})
    report = assess(_spec(), client=chain, source_client=FakeSource())
    assert report.status == INFEASIBLE
    assert any(r.startswith("chain:") for r in report.reasons)


def test_unknown_when_the_rpc_fails():
    chain = FakeChain(raise_on=("eth_chainId",))
    report = assess(_spec(), client=chain, source_client=FakeSource())
    assert report.status == UNKNOWN


def test_unknown_when_the_source_is_not_verified():
    chain = FakeChain(code={TARGET: dispatcher(SELECTOR), TOKEN: "0x6000"},
                      balances={TOKEN: 500})
    report = assess(_spec(), client=chain, source_client=FakeSource("not_verified"))
    assert report.status == UNKNOWN
    assert any(r.startswith("verified_source:") for r in report.reasons)


def test_unknown_without_a_pinned_block():
    report = assess(_spec(at_block=0), client=FakeChain(), source_client=FakeSource())
    assert report.status == UNKNOWN
    assert any(r.startswith("pinned_block:") for r in report.reasons)


def test_unknown_when_no_asset_is_declared():
    chain = FakeChain(code={TARGET: dispatcher(SELECTOR)}, balances={})
    report = assess(_spec(assets=()), client=chain, source_client=FakeSource())
    assert report.status == UNKNOWN
    assert any(r.startswith("value_at_risk:") for r in report.reasons)


def test_witness_contracts_and_spec_from_witness():
    witness = {"minimal_sequence": [
        {"op": "SolvencyToken.mint", "params": {"to": "attacker"}},
        {"op": "VulnerableBank.deposit", "params": {"amount": 2}},
    ]}
    assert witness_contracts(witness) == ["SolvencyToken", "VulnerableBank"]
    spec = spec_from_witness(witness, chain="mainnet", at_block=10,
                             target="VulnerableBank", bindings={"VulnerableBank": TARGET})
    assert spec.target_address == TARGET
    with pytest.raises(ValueError):
        spec_from_witness(witness, chain="mainnet", at_block=10,
                          target="Missing", bindings={})


def test_cli_exit_codes_follow_the_status(monkeypatch):
    from blackheart.cli import main
    import blackheart.feasibility as feasibility

    def fake(status):
        return lambda spec, **kwargs: feasibility.FeasibilityReport(
            status, spec, [], [], ["reason"])

    for status, code in ((FEASIBLE, 0), (INFEASIBLE, 1), (UNKNOWN, 2)):
        monkeypatch.setattr(feasibility, "assess", fake(status))
        assert main(["feasibility", "--address", TARGET, "--at-block", "10",
                     "--no-require-source"]) == code


def test_cli_refuses_a_malformed_asset():
    from blackheart.cli import main

    assert main(["feasibility", "--address", TARGET, "--at-block", "10",
                 "--asset", "not-a-pair"]) == 2

