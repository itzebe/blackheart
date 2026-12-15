"""Acceptance bar for blind-region targeting.

The model cannot read every statement. A skipped statement used to be a blind
spot and nothing more; these tests pin that it becomes a *target*: the blind
function is named, its calldata is derived from its own signature and the
construct that defeated the model, and the differential runs at the bytecode
level -- with an honest status when there is nothing to compare against.
"""

from blackheart.blindspot import (
    BlindRegion, blind_regions, run_campaign, seed_calldatas, selector)
from blackheart.blindspot.campaign import (
    DIVERGENCE, NO_BLIND_REGIONS, NO_DIVERGENCE, UNRESOLVED)
from blackheart.cli import main

SOURCE = """pragma solidity ^0.8.0;
contract A {
    mapping(uint256 => uint256) public d;
    function ok(uint256 x) external { d[x] = 1; }
    function g(uint256 v) external { assembly { sstore(0, v) } }
}
"""

# store 1 at slot 0 / store 0 at slot 0 / the same program again
TARGET = bytes.fromhex("600160005500")
CONTROL = bytes.fromhex("600060005500")


class _Fn:
    def __init__(self, name, params=()):
        self.name = name
        self.params = params


class _Surface:
    def __init__(self, *functions):
        self.functions = functions


def _tree(tmp_path):
    (tmp_path / "A.sol").write_text(SOURCE, encoding="utf-8")
    return str(tmp_path)


def test_blind_regions_names_only_the_functions_the_model_skipped(tmp_path):
    regions = blind_regions(_tree(tmp_path))
    labels = {r.label(): r for r in regions}
    assert "A.g" in labels
    assert "A.ok" not in labels
    assert "inline-assembly" in labels["A.g"].constructs
    assert labels["A.g"].statements


def test_selector_is_the_canonical_signature():
    # A known selector, so a wrong canonicalisation cannot hide behind the code.
    assert selector(_Fn("transfer", ("address to", "uint amount"))).hex() == \
        "a9059cbb"
    assert selector(_Fn("f", ("uint[] calldata xs",))).hex() == "7bc5bbbf"
    # A struct parameter is not spellable here, so no selector is invented.
    assert selector(_Fn("s", ("Order calldata o",))) is None


def test_seeds_cover_the_array_lengths_a_loop_needs():
    surface = _Surface(_Fn("f", ("uint[] calldata xs",)))
    region = BlindRegion("A", "f", ("unbounded-loop",), ("for ...",))
    seeds = seed_calldatas(region, surface, budget=40)
    lengths = {len(seed) for seed in seeds}
    assert 4 in lengths                       # selector alone
    assert 68 in lengths                      # empty array
    assert 132 in lengths                     # two-element array


def test_a_divergence_in_a_blind_region_is_reported_as_a_lead():
    region = BlindRegion("A", "g", ("inline-assembly",), ("assembly { }",))
    result = run_campaign(TARGET, CONTROL, regions=(region,),
                          calldatas=[b"", b"\x01"])
    assert result.status == DIVERGENCE
    assert result.found()
    assert result.divergences[0]["kind"] == "state"
    assert "DIVERGENCE" in result.verdict_line()


def test_identical_code_is_not_a_clean_result():
    region = BlindRegion("A", "g", ("inline-assembly",), ("assembly { }",))
    result = run_campaign(TARGET, TARGET, regions=(region,), calldatas=[b""])
    assert result.status == NO_DIVERGENCE
    assert "not a clean result" in result.verdict_line()


def test_without_a_control_there_is_no_oracle():
    region = BlindRegion("A", "g", ("inline-assembly",), ("assembly { }",))
    result = run_campaign(TARGET, b"", regions=(region,), calldatas=[b""])
    assert result.status == UNRESOLVED
    assert "twin" in result.reason


def test_no_blind_region_says_so_instead_of_clean():
    result = run_campaign(b"", b"", regions=())
    assert result.status == NO_BLIND_REGIONS
    assert "every reachable function was modelled" in result.verdict_line()


def test_cli_prints_the_plan_and_exits_two_without_bytecode(tmp_path, capsys):
    code = main(["blindspot", "--source", _tree(tmp_path)])
    out = capsys.readouterr().out
    assert code == 2
    assert "no target runtime bytecode" in out
    assert "A.g" in out
    assert "next: supply --target-code" in out


def test_cli_runs_the_campaign(tmp_path, capsys):
    tree = _tree(tmp_path)
    (tmp_path / "t.hex").write_text(TARGET.hex(), encoding="utf-8")
    (tmp_path / "c.hex").write_text(CONTROL.hex(), encoding="utf-8")
    code = main(["blindspot", "--source", tree,
                 "--target-code", str(tmp_path / "t.hex"),
                 "--control-code", str(tmp_path / "c.hex")])
    out = capsys.readouterr().out
    assert code == 0
    assert "DIVERGENCE" in out
    assert "divergence (state)" in out


def test_an_internal_helper_is_reached_through_its_caller_not_targeted(tmp_path):
    """An internal helper has no selector; the external function that calls it
    is the entry point, and the ledger already marks that one unmodelled."""
    (tmp_path / "B.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract B {\n"
        "  mapping(uint256 => uint256) public d;\n"
        "  function go(uint256 x) external { _inner(x); }\n"
        "  function _inner(uint256 x) internal { assembly { sstore(0, x) } }\n"
        "}\n", encoding="utf-8")
    labels = {r.label(): r for r in blind_regions(str(tmp_path))}
    assert "B.go" in labels
    assert "B._inner" not in labels


def test_cli_refuses_bytecode_it_cannot_read(tmp_path, capsys):
    code = main(["blindspot", "--source", _tree(tmp_path),
                 "--target-code", "0xzz"])
    captured = capsys.readouterr()
    assert code == 2
    assert "could not read bytecode" in captured.err
