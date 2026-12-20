"""A numeric witness is bound to a deployment only when the record proves it.

The ladder's ``BOUND`` rung is a claim about the runtime: the code the model read
is the code that is deployed. It is made from a ``deployment bind`` record and
nothing else, and every failure leaves the result ``UNBOUND`` with its reason.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from blackheart.mathref import (
    MathInvariant,
    WITNESS,
    bind_math_source,
    extract_function,
    run_math,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "math"
SOURCE = FIXTURES / "DeployedRounding.sol"
GUARDED = FIXTURES / "DeployedRoundingGuarded.sol"
ROUNDING = MathInvariant("rounding-z", "the division rounds up", "rounding",
                         "z", "x / y", direction="up")


def _record(**overrides) -> dict:
    record = {
        "status": "BOUND",
        "bound": True,
        "reason": "",
        "address": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        "chain_id": 31337,
        "component": "DeployedRounding",
        "repository": "blackheart",
        "commit": "a63a69f",
        "source_files": ["DeployedRounding.sol"],
        "source_origin": "local-source",
        "truth": {
            "status": "SOURCE_VERIFIED",
            "address": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
            "chain_id": 31337,
            "block_number": 1,
            "code_sha256": "e9e1f578d180bc39" + "0" * 48,
            "source_bound": True,
            "source_fingerprint": "abc123",
            "source_files": ["DeployedRounding.sol"],
        },
    }
    record.update(overrides)
    return record


def _run(path: Path, contract: str, binding: dict) -> object:
    extracted = extract_function(str(path), "divUp", contract=contract,
                                 params={"x": (1, 2, 3), "y": (1, 2, 3)},
                                 invariants=(ROUNDING,))
    assert extracted.ok, extracted.reason
    return run_math(extracted.model, binding=binding)


def test_a_bound_record_binds_the_witness():
    result = _run(SOURCE, "DeployedRounding", _record())
    assert result.verdict == WITNESS, result.verdict_line()
    assert result.bound
    assert result.binding["chain_id"] == 31337
    assert result.binding["address"].startswith("0x5FbD")
    assert "BOUND to 0x5FbD" in result.verdict_line()
    assert result.to_dict()["bound"] is True


def test_a_blocked_record_never_binds():
    binding = bind_math_source(_record(status="BLOCKED", bound=False,
                                       reason="no live RPC answered"),
                               component="DeployedRounding", files=[SOURCE])
    assert not binding.bound
    assert "no live RPC answered" in binding.reason


def test_a_record_without_a_bound_truth_never_binds():
    record = _record()
    record["truth"] = {**record["truth"], "source_bound": False}
    binding = bind_math_source(record, component="DeployedRounding",
                               files=[SOURCE])
    assert not binding.bound
    assert "source_bound" in binding.reason


def test_a_record_for_another_component_never_binds():
    binding = bind_math_source(_record(), component="DeployedRoundingGuarded",
                               files=[GUARDED])
    assert not binding.bound
    assert "not 'DeployedRoundingGuarded'" in binding.reason


def test_a_record_that_does_not_list_the_file_never_binds():
    binding = bind_math_source(_record(source_files=["Other.sol"],
                                       truth={**_record()["truth"],
                                              "source_files": ["Other.sol"]}),
                               component="DeployedRounding", files=[SOURCE])
    assert not binding.bound
    assert "does not list" in binding.reason


def test_a_record_with_no_code_hash_never_binds():
    record = _record()
    record["truth"] = {**record["truth"], "code_sha256": ""}
    binding = bind_math_source(record, component="DeployedRounding",
                               files=[SOURCE])
    assert not binding.bound
    assert "runtime code hash" in binding.reason


def test_an_unbound_result_still_reports_the_witness():
    """The witness is a model witness; only the deployment claim is withheld."""
    binding = bind_math_source(_record(status="BLOCKED", bound=False),
                               component="DeployedRounding", files=[SOURCE])
    result = _run(SOURCE, "DeployedRounding", binding.to_dict())
    assert result.verdict == WITNESS, result.verdict_line()
    assert not result.bound
    assert "UNBOUND --" in result.verdict_line()


def test_the_guarded_twin_is_clean_on_the_same_property():
    extracted = extract_function(str(GUARDED), "divUp",
                                 contract="DeployedRoundingGuarded",
                                 params={"x": (1, 2, 3), "y": (1, 2, 3)},
                                 invariants=(ROUNDING,))
    assert extracted.ok, extracted.reason
    result = run_math(extracted.model)
    assert result.verdict != WITNESS, result.verdict_line()
    assert result.asserted > 0


# --------------------------------------------------------------------------- #
# Live: a real anvil deployment, bound, then a witness against it.
# --------------------------------------------------------------------------- #

def _tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    candidate = Path.home() / ".foundry" / "bin" / name
    return str(candidate) if candidate.exists() else ""


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.mark.slow
@pytest.mark.live
def test_a_witness_is_bound_to_a_real_local_deployment(tmp_path, monkeypatch):
    anvil, forge = _tool("anvil"), _tool("forge")
    if not anvil or not forge:
        pytest.skip("anvil/forge are not installed")
    # The truth step needs a compiler; the suite disables fetching one.
    monkeypatch.delenv("BLACKHEART_SOLC_INSTALL", raising=False)

    from blackheart.ingest.deployment import bind_deployment

    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    shutil.copy(SOURCE, project / "src" / "DeployedRounding.sol")
    (project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nsolc = "0.8.28"\n',
        encoding="utf-8")

    port = _free_port()
    node = subprocess.Popen([anvil, "--port", str(port), "--silent"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        rpc = f"http://127.0.0.1:{port}"
        for _ in range(40):
            try:
                subprocess.run([forge, "create", "--help"], check=True,
                               capture_output=True)
                break
            except (OSError, subprocess.CalledProcessError):
                time.sleep(0.25)
        deployed = None
        for _ in range(40):
            outcome = subprocess.run(
                [forge, "create", "src/DeployedRounding.sol:DeployedRounding",
                 "--rpc-url", rpc,
                 "--private-key",
                 "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
                 "--broadcast", "--json"],
                cwd=project, capture_output=True, text=True)
            if outcome.returncode == 0:
                deployed = json.loads(outcome.stdout)["deployedTo"]
                break
            time.sleep(0.5)
        assert deployed, outcome.stderr[-800:]

        binding = bind_deployment(
            deployed, 31337, repository="blackheart",
            commit="test", rpc_url=rpc, component="DeployedRounding",
            local_source={"DeployedRounding.sol":
                          SOURCE.read_text(encoding="utf-8")},
            source_root=str(project))
        assert binding.bound, binding.reason
        assert binding.truth.get("source_bound"), binding.truth

        validated = bind_math_source(binding.to_dict(),
                                     component="DeployedRounding",
                                     files=[SOURCE])
        assert validated.bound, validated.reason
        result = _run(SOURCE, "DeployedRounding", validated.to_dict())
        assert result.verdict == WITNESS, result.verdict_line()
        assert result.bound, result.verdict_line()
        assert result.binding["address"].lower() == deployed.lower()
        assert result.binding["chain_id"] == 31337
        assert result.binding["block_number"] is not None
        assert len(result.binding["code_sha256"]) == 64
        assert "BOUND to" in result.verdict_line()
    finally:
        node.terminate()
        node.wait(timeout=10)
