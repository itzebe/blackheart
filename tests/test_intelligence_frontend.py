"""Mission 10: automatic source -> model front-end, real-target intake, fork runs.

These tests exercise the layer added in Mission 10:

  * :mod:`blackheart.intelligence.solidity` -- the Solidity AST extractor,
  * :mod:`blackheart.intelligence.model_builder` -- source -> :class:`SystemModel`,
  * :mod:`blackheart.intelligence.intake` -- deployment verification + program gate,
  * :mod:`blackheart.intelligence.fork_case` -- model -> drivable fork case,
  * :mod:`blackheart.intelligence.real_targets` -- the Frax registry.

The offline tests run against the in-repo fixture under
``tests/fixtures/intelligence`` and need only ``solc``. The fork tests need a
network RPC and ``anvil``; they are marked ``slow`` and skip when unavailable --
a skip is not a pass.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from blackheart.intelligence.fork_case import (
    ForkCaseSpec,
    ForkContractBinding,
    build_fork_case,
)
from blackheart.intelligence.intake import (
    TargetContract,
    TargetDescriptor,
    take_in,
    verify_deployments,
)
from blackheart.intelligence.model_builder import build_model
from blackheart.intelligence.solidity import (
    DeploymentFact,
    extract_from_project,
    find_solc,
    verify_deployment,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "intelligence"


def _solc_available() -> bool:
    return find_solc() is not None


@pytest.fixture(scope="session")
def fixture_built() -> bool:
    """Compile the fixture once if needed. Returns True when artifacts exist."""
    artifact = FIXTURE / "out" / "Vault.sol" / "Vault.json"
    if artifact.exists():
        return True
    forge = shutil.which("forge") or "/home/openhands/.foundry/bin/forge"
    if not Path(forge).exists() and shutil.which("forge") is None:
        return False
    import subprocess
    try:
        subprocess.run([forge, "build"], cwd=FIXTURE, capture_output=True,
                       text=True, timeout=300)
    except Exception:  # noqa: BLE001 - a build failure just skips the ABI tests
        return False
    return artifact.exists()


pytestmark = pytest.mark.skipif(
    not _solc_available(),
    reason="no solc available (PATH or svm store); install solc to run these",
)


# --------------------------------------------------------------------------- #
# Solidity AST extraction
# --------------------------------------------------------------------------- #

def test_extracts_contracts_inheritance_and_functions():
    intel = extract_from_project(FIXTURE)
    assert set(intel.contracts) >= {"IOracle", "Owned", "Vault"}
    assert intel.contracts["Vault"].bases == ("Owned",)
    assert intel.contracts["IOracle"].kind == "interface"

    fns = {f.name: f for f in intel.contracts["Vault"].functions}
    assert fns["deposit"].mutability == "payable"
    assert fns["deposit"].has_modifier_gate is True
    # an unguarded public state transition must be visible as such
    assert fns["poke"].has_modifier_gate is False
    # inherited functions are attributed to the base that declares them
    assert "nominateNewOwner" in {f.name for f in intel.contracts["Owned"].functions}


def test_extracts_state_vars_and_external_calls():
    intel = extract_from_project(FIXTURE)
    vault = intel.contracts["Vault"]
    layouts = {s.name: s.layout for s in vault.state_vars}
    assert layouts["balances"] == "mapping"
    assert layouts["totalDeposits"] == "scalar"
    assert any(c.function == "poke" for c in vault.external_calls)


def test_extraction_is_deterministic():
    a = extract_from_project(FIXTURE)
    b = extract_from_project(FIXTURE)
    assert sorted(a.contracts) == sorted(b.contracts)
    assert a.contracts["Vault"].functions == b.contracts["Vault"].functions


def test_extracts_inline_guards_from_the_body():
    """Regression: a function gated only in its body (``require(...)``, a call to
    an internal ``_require*`` helper, or an explicit ``revert``) used to be
    reported as unguarded because only applied *modifiers* were extracted. An
    unresolved guard is an assumption to attack; it must not read as 'no guard'."""
    intel = extract_from_project(FIXTURE)
    fns = {f.name: f for f in intel.contracts["Vault"].functions}
    # ``withdraw`` has no access modifier but guards its body with require(...)
    assert "require" in fns["withdraw"].inline_guards
    assert fns["withdraw"].has_inline_gate is True
    # ``poke`` is genuinely unguarded: a call to ``oracle.price()`` is not a guard
    assert fns["poke"].inline_guards == ()
    assert fns["poke"].has_inline_gate is False


# --------------------------------------------------------------------------- #
# Model building
# --------------------------------------------------------------------------- #

def test_model_separates_privileged_from_unguarded_operations():
    built = build_model(extract_from_project(FIXTURE), "Vault")
    by_name = {o.name: o for o in built.model.operations}
    # the onlyOwner-guarded setter is attributed the owner role ...
    assert by_name["setOracle"].guard_roles == ("owner",)
    # ... while the unguarded state transitions carry no role
    assert by_name["poke"].guard_roles == ()
    assert by_name["deposit"].guard_roles == ()
    # the owner role exists as a privileged actor the verifier will reject
    owner = next(a for a in built.model.actors if a.name == "owner")
    assert owner.unprivileged is False


def test_model_uses_inheritance_closure_not_call_graph():
    built = build_model(extract_from_project(FIXTURE), "Vault")
    # Owned is a base: its functions are reachable on the deployed Vault
    names = {o.name for o in built.model.operations}
    assert "nominateNewOwner" in names
    # IOracle is only *called*: it must not contribute operations
    assert not any(o.name == "price" for o in built.model.operations)
    assert "IOracle" in built.model.dependencies


def test_model_confidence_is_per_element_and_honest():
    built = build_model(extract_from_project(FIXTURE), "Vault")
    states = {c.state for c in built.confidence}
    assert states <= {"CONFIRMED", "ASSUMED", "UNKNOWN"}
    summary = built.confidence_summary()
    assert summary.get("CONFIRMED", 0) > 0


def test_unknown_contract_is_an_explicit_error_not_a_silent_empty_model():
    intel = extract_from_project(FIXTURE)
    with pytest.raises(KeyError):
        build_model(intel, "NoSuchContract")


# --------------------------------------------------------------------------- #
# Deployment verification (no network needed for the failure path)
# --------------------------------------------------------------------------- #

def test_verify_deployment_reports_unreachable_rpc_as_unverified():
    fact = verify_deployment("http://127.0.0.1:1", "0x" + "00" * 20,
                             label="x", chain="test", timeout=2.0)
    assert isinstance(fact, DeploymentFact)
    assert fact.verified is False
    assert fact.detail


def test_verify_deployments_records_missing_address():
    d = TargetDescriptor(project="p", chain="c", rpc_url="http://127.0.0.1:1",
                         source_repo="r",
                         contracts=[TargetContract(key="k", label="l", address="")])
    facts = verify_deployments(d)
    assert len(facts) == 1 and facts[0].verified is False


# --------------------------------------------------------------------------- #
# Intake orchestration
# --------------------------------------------------------------------------- #

def test_intake_without_program_fails_closed_and_records_why():
    d = TargetDescriptor(project="p", chain="c", rpc_url="http://127.0.0.1:1",
                         source_repo="r", local_source=str(FIXTURE))
    intake = take_in(d, target_contract="Vault", verify=False)
    assert intake.authorized_for_local_testing() is False
    assert any("no bounty program" in u for u in intake.unknowns)
    # the model is still built: research can proceed locally, honestly
    assert intake.built_model is not None


def test_intake_without_source_is_an_explicit_error():
    d = TargetDescriptor(project="p", chain="c", rpc_url="http://127.0.0.1:1",
                         source_repo="r", local_source="")
    intake = take_in(d, target_contract="Vault", verify=False)
    assert intake.built_model is None
    assert any("no local source" in e for e in intake.errors)


# --------------------------------------------------------------------------- #
# Fork case construction (pure data; no network)
# --------------------------------------------------------------------------- #

def test_fork_case_binds_real_addresses_and_derives_ops_from_abi(fixture_built):
    if not fixture_built:
        pytest.skip("fixture not compiled; run: forge build in tests/fixtures/intelligence")
    built = build_model(extract_from_project(FIXTURE), "Vault")
    spec = ForkCaseSpec(
        name="fixture-fork", description="d", built=built,
        fork_url="http://127.0.0.1:1",
        contracts=[ForkContractBinding(
            key="vault", address="0x" + "11" * 20,
            artifact=str(FIXTURE / "out" / "Vault.sol" / "Vault.json"),
            label="Vault")],
        abi_source={"vault": "Vault"},
        address_bindings={"newOwner": ("0x" + "22" * 20,)},
    )
    case = build_fork_case(spec)
    # the contract is attached to the real address, never re-deployed
    assert case.contracts[0].attach == "0x" + "11" * 20
    names = {op.name for op in case.ops}
    assert {"deposit", "withdraw", "poke", "setOracle"} <= names
    # a payable operation carries its value parameter
    deposit = next(op for op in case.ops if op.name == "deposit")
    assert deposit.value_param == "value"
    assert "value" in deposit.domains
    # the caller-supplied address binding is honoured for the named parameter
    nominate = next(op for op in case.ops if op.name == "nominateNewOwner")
    assert "0x" + "22" * 20 in nominate.domains["newOwner"]


def test_fork_case_disambiguates_duplicate_function_names_across_contracts(fixture_built):
    if not fixture_built:
        pytest.skip("fixture not compiled")
    built = build_model(extract_from_project(FIXTURE), "Vault")
    art = str(FIXTURE / "out" / "Vault.sol" / "Vault.json")
    spec = ForkCaseSpec(
        name="dup", description="d", built=built, fork_url="http://127.0.0.1:1",
        contracts=[
            ForkContractBinding(key="a", address="0x" + "11" * 20, artifact=art),
            ForkContractBinding(key="b", address="0x" + "22" * 20, artifact=art),
        ],
        abi_source={"a": "Vault", "b": "Vault"},
    )
    case = build_fork_case(spec)
    names = [op.name for op in case.ops]
    assert len(names) == len(set(names)), "operation names must be unique"
