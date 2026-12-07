"""The protocol PoC renderer must emit code that can build, or refuse.

Two defects are pinned here:

* a cross-contract solvency invariant (``Bank:solvency:balanceOf-Token``) used to
  render ``bank.balanceOf() < bank.Token()`` -- two calls that do not exist --
  while still reporting ``RENDERED``;
* a contract with a constructor parameter used to render ``new X()`` with no
  arguments, which does not compile.

The renderer now emits the real assertion and fills a constructor parameter from
a deployed contract, and refuses any argument it cannot fill.
"""

from functools import lru_cache
from types import SimpleNamespace

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.models import AttackStep
from blackheart.pipeline import _protocol_steps, _read_source_files, _source_contracts
from blackheart.pocgen import render_protocol_poc

INVARIANT = "VulnerableBank:solvency:balanceOf-SolvencyToken"


@lru_cache(maxsize=1)
def _render_solvency_fixture():
    files = _read_source_files("tests/fixtures/solvency")
    surfaces = {c.name: c for c in _source_contracts(files)}
    target, _ = build_protocol(surfaces, infer_links=True, roots=("VulnerableBank",))
    certificate = certify(target, CertifyConfig(max_depth=4, max_sequences=1_000_000,
                                               price_findings=False))
    violation = next(v for v in certificate.violations
                     if v["invariant_id"] == INVARIANT)
    steps = [AttackStep(index=s["index"], actor=s["actor"], action=s["action"],
                        params=s["params"], target_contract=s["target_contract"])
             for s in violation["minimal_sequence"]]
    steps = _protocol_steps(steps, surfaces)
    return render_protocol_poc(files, surfaces, steps, INVARIANT)


def test_cross_contract_solvency_renders_the_real_assertion():
    candidate = _render_solvency_fixture()
    assert candidate.status == "RENDERED", candidate.reason
    solidity = candidate.solidity
    assert ("require(solvencyToken.balanceOf(address(vulnerableBank)) >= "
            "vulnerableBank.balanceOf(attacker)") in solidity
    # the old, non-compiling form must be gone
    assert "vulnerableBank.balanceOf()" not in solidity
    assert "vulnerableBank.SolvencyToken()" not in solidity


def test_constructor_parameter_is_filled_from_the_deployed_contract():
    solidity = _render_solvency_fixture().solidity
    assert "SolvencyToken solvencyToken = new SolvencyToken();" in solidity
    assert "VulnerableBank vulnerableBank = new VulnerableBank(solvencyToken);" in solidity
    assert solidity.index("new SolvencyToken()") < solidity.index("new VulnerableBank(")


def test_a_constructor_argument_it_cannot_fill_is_refused():
    files = {"X.sol": "contract X { constructor(address owner) {} function f() external {} }"}
    surface = SimpleNamespace(name="X", kind="contract", path="X.sol",
                              functions=(), state_vars=(), bases=())
    steps = [AttackStep(index=0, actor="attacker", action="X.f", params={},
                        target_contract="X")]
    candidate = render_protocol_poc(files, {"X": surface}, steps,
                                    "conservation:balance-totalSupply")
    assert candidate.status == "UNSUPPORTED"
    assert "constructor needs argument 'address owner'" in candidate.reason


def test_supplied_constructor_args_render_and_contract_type_wraps():
    files = {
        "Y.sol": "contract Y { constructor(address owner) {} }",
        "X.sol": "contract X { constructor(Y y) {} function f() external {} }",
    }
    y = SimpleNamespace(name="Y", kind="contract", path="Y.sol",
                        functions=(), state_vars=(), bases=())
    x = SimpleNamespace(name="X", kind="contract", path="X.sol",
                        functions=(), state_vars=(), bases=())
    steps = [AttackStep(index=0, actor="attacker", action="X.f", params={},
                        target_contract="X")]
    owner = "0x" + "11" * 20
    rendered_owner = f"address(uint160({int(owner, 16)}))"

    inferred = render_protocol_poc(files, {"Y": y, "X": x}, steps,
                                   "X:conservation:balance-totalSupply",
                                   constructor_args={"Y": [owner]})
    assert inferred.rendered, inferred.reason
    assert f"Y y = new Y({rendered_owner});" in inferred.solidity
    assert "X x = new X(y);" in inferred.solidity

    wrapped = render_protocol_poc(files, {"Y": y, "X": x}, steps,
                                  "X:conservation:balance-totalSupply",
                                  constructor_args={"Y": [owner], "X": [owner]})
    assert wrapped.rendered, wrapped.reason
    assert f"X x = new X(Y({rendered_owner}));" in wrapped.solidity
