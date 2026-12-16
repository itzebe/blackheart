"""``blackheart delta-audit`` -- attack the change, not the whole protocol.

The delta surface (changed files/functions since a git ref) is computed, the
existing source pipeline runs over the tree, and the result is read into the
shared pursuit residual. These tests pin: the delta is real (cold vs git),
the pipeline's verdict flows through unchanged, and a delta-audit can never
report a negative ("clean"/"safe") -- ``assert_no_negative`` is enforced.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from blackheart.delta_audit import (
    DeltaAuditResult,
    DeltaSurface,
    _attribute_to_delta,
    _changed_contracts,
    compute_delta,
    delta_audit,
)
from blackheart.pursuit import PursuitContractError

HERE = Path(__file__).parent
REPO = HERE.parent
FIXTURE = HERE / "fixtures" / "share_issuance" / "VulnerableVault.sol"


def _git(d: str, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
        cwd=d, text=True,
    ).strip()


def test_cold_delta_enumerates_the_tree():
    surf = compute_delta(str(FIXTURE.parent), base_ref="")
    assert surf.cold is True
    assert any("VulnerableVault.sol" in f for f in surf.files)
    assert surf.functions == ()
    assert "cold audit" in surf.detail


def test_git_delta_finds_the_changed_file_and_function():
    with tempfile.TemporaryDirectory() as d:
        _git(d, "init", "-q")
        sol = Path(d) / "Vault.sol"
        sol.write_text(
            "contract V {\n"
            "    uint x;\n"
            "    function deposit(uint a) public {\n"
            "        x = a;\n"
            "    }\n"
            "}\n"
        )
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "v1")
        base = _git(d, "rev-parse", "HEAD")

        # Change the function signature (the line carries `function deposit`).
        sol.write_text(
            "contract V {\n"
            "    uint x;\n"
            "    function deposit(uint a) public payable {\n"
            "        x = a;\n"
            "    }\n"
            "}\n"
        )

        surf = compute_delta(d, base_ref=base)
        assert surf.cold is False
        assert any("Vault.sol" in f for f in surf.files)
        assert "deposit" in surf.functions
        assert "changed" in surf.detail


def test_no_change_since_ref_is_reported_not_a_clean():
    with tempfile.TemporaryDirectory() as d:
        _git(d, "init", "-q")
        (Path(d) / "A.sol").write_text("contract A { function f() public {} }\n")
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "v1")
        head = _git(d, "rev-parse", "HEAD")
        surf = compute_delta(d, base_ref=head)
        assert surf.cold is False
        assert surf.files == ()
        assert "no change" in surf.detail


def test_delta_audit_reproduces_a_vulnerable_fixture():
    r = delta_audit(
        str(FIXTURE),
        contract="VulnerableVault",
        depth=3,
        time_budget=60.0,
    )
    # The share-issuance fixture breaks its invariant under the certifier.
    assert r.status in ("CERTIFIED_LEAD", "REPRODUCED"), r.status
    assert r.residual is not None
    payload = r.to_dict()
    assert "delta" in payload and "pipeline" in payload and "residual" in payload
    assert payload["pipeline"]["status"]  # the pipeline's own verdict travelled
    assert "delta_hits" in payload


def test_a_delta_audit_cannot_report_a_negative():
    with pytest.raises(PursuitContractError):
        DeltaAuditResult(target="x", status="CLEAN")


def test_the_cli_registers_delta_audit():
    out = subprocess.run(
        [sys.executable, "-m", "blackheart", "delta-audit", "--help"],
        cwd=str(REPO), capture_output=True, text=True, timeout=120,
    )
    assert out.returncode == 0, out.stderr[-400:]
    assert "blackheart delta-audit" in out.stdout
    assert "--since" in out.stdout and "--source" in out.stdout
    assert "--require-delta" in out.stdout


def test_attribution_flags_a_delta_hit_and_not_an_outside_lead():
    surf = DeltaSurface(files=("src/Vault.sol",), functions=("deposit",), cold=False)
    in_delta = _attribute_to_delta(
        {"leads": [{"function": "deposit", "location": "/r/src/Vault.sol:42"}],
         "source_trace": []}, surf)
    assert in_delta["implicated"] and in_delta["leads_in_delta"] == 1
    assert "Vault.sol" in in_delta["matched_files"]

    outside = _attribute_to_delta(
        {"leads": [{"function": "withdraw", "location": "/r/src/Other.sol:9"}],
         "source_trace": []}, surf)
    assert not outside["implicated"]

    cold = _attribute_to_delta(
        {"leads": [{"function": "deposit", "location": "/r/src/Vault.sol:42"}],
         "source_trace": []}, DeltaSurface(cold=True, files=("a.sol",)))
    assert cold["cold"] and not cold["implicated"]


def test_require_delta_refuses_a_cold_run():
    r = delta_audit(str(FIXTURE), contract="VulnerableVault", require_delta=True)
    assert r.status == "BLOCKED"
    assert r.pipeline_status == "NO_DELTA"
    assert r.residual is not None and r.residual.kind == "NO_DELTA"


def test_no_change_is_incomplete_not_a_whole_tree_run():
    with tempfile.TemporaryDirectory() as d:
        _git(d, "init", "-q")
        (Path(d) / "A.sol").write_text("contract A { function f() public {} }\n")
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "v1")
        head = _git(d, "rev-parse", "HEAD")
        r = delta_audit(d, base_ref=head)
        assert r.status == "INCOMPLETE"
        assert r.pipeline_status == "NO_CHANGE"


def _changed_vault_repo() -> tuple[tempfile.TemporaryDirectory, str, str]:
    """A git repo with the vulnerable vault, committed then touched."""
    d = tempfile.TemporaryDirectory()
    _git(d.name, "init", "-q")
    sol = Path(d.name) / "VulnerableVault.sol"
    sol.write_text(FIXTURE.read_text())
    _git(d.name, "add", "-A")
    _git(d.name, "commit", "-q", "-m", "v1")
    base = _git(d.name, "rev-parse", "HEAD")
    sol.write_text(FIXTURE.read_text() + "\n// touched\n")
    return d, d.name, base


def test_targeted_pass_certifies_the_changed_contract_first():
    d, path, base = _changed_vault_repo()
    try:
        r = delta_audit(path, base_ref=base, depth=3, time_budget=60.0)
        assert r.status in ("CERTIFIED_LEAD", "REPRODUCED"), r.status
        assert any("targeted pass on VulnerableVault" in n for n in r.notes), r.notes
    finally:
        d.cleanup()


def test_scope_full_skips_the_targeted_pass():
    d, path, base = _changed_vault_repo()
    try:
        r = delta_audit(path, base_ref=base, scope="full", depth=2, time_budget=60.0)
        assert not any("targeted pass" in n for n in r.notes), r.notes
        assert any("full-model pass" in n for n in r.notes), r.notes
    finally:
        d.cleanup()


def test_changed_contracts_skips_harness_trees():
    with tempfile.TemporaryDirectory() as d:
        _git(d, "init", "-q")
        (Path(d) / "Vault.sol").write_text("contract Vault {}\n")
        (Path(d) / "mock").mkdir()
        (Path(d) / "mock" / "VaultMock.sol").write_text("contract VaultMock {}\n")
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "v1")
        base = _git(d, "rev-parse", "HEAD")
        (Path(d) / "Vault.sol").write_text("contract Vault { uint x; }\n")
        (Path(d) / "mock" / "VaultMock.sol").write_text("contract VaultMock { uint y; }\n")
        names = _changed_contracts(d, compute_delta(d, base_ref=base))
        assert "Vault" in names
        assert "VaultMock" not in names


def test_changed_contracts_ignores_prose_in_comments():
    with tempfile.TemporaryDirectory() as d:
        _git(d, "init", "-q")
        sol = Path(d) / "Vault.sol"
        sol.write_text("contract Vault {}\n")
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "v1")
        base = _git(d, "rev-parse", "HEAD")
        sol.write_text(
            "// the contract address and contract management are set below\n"
            "contract Vault { uint x; }\n")
        names = _changed_contracts(d, compute_delta(d, base_ref=base))
        assert "Vault" in names
        assert "address" not in names and "management" not in names


def test_changed_contracts_returns_only_contracts():
    with tempfile.TemporaryDirectory() as d:
        _git(d, "init", "-q")
        sol = Path(d) / "Mixed.sol"
        sol.write_text("interface IFoo {}\nlibrary L {}\ncontract Vault {}\n")
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "v1")
        base = _git(d, "rev-parse", "HEAD")
        sol.write_text(
            "interface IFoo {}\nlibrary L {}\ncontract Vault { uint x; }\n"
            "abstract contract Base {}\n")
        names = _changed_contracts(d, compute_delta(d, base_ref=base))
        assert "Vault" in names and "Base" in names
        assert "IFoo" not in names and "L" not in names
