"""Acceptance bar for the construct-aware model-gap profile and the two
constructs it drove this pass: the inherited owner slot and the SafeERC20
library form."""
from blackheart.ingest.model_coverage import coverage_for_contract
from blackheart.ingest.model_gap import (
    classify_statement, profile_coverage, profile_gaps)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import (
    _rewrite_bare_safe_erc20, normalise_safe_erc20_positional, synthesize)


def _registry(*files):
    out = {}
    for path, text in files:
        for surface in scan_source(text, path):
            out[surface.name] = surface
    return out


def _statement_gaps(contract, tree):
    target, report = synthesize(contract, registry=tree)
    coverage = coverage_for_contract(contract, report, target, tree=tree)
    return [g for g in coverage.gaps if g.get("kind") == "statement"], coverage


def test_classify_named_constructs():
    assert classify_statement("guard: unknown identifier(s) owner") == \
        "unknown-guard-identifier"
    assert classify_statement("safeTransferFrom(myt, a, b, c)") == \
        "safeerc20-library-call"
    assert classify_statement("_mint(to, amount)") == "unresolved-internal-call"
    assert classify_statement("for (i; i < n; i++) {}") == "unbounded-loop"
    assert classify_statement("assembly { x := 1 }") == "inline-assembly"
    assert classify_statement("delete votes[a][b]") == "delete-nested-mapping"
    assert classify_statement("") == "other"


def test_profile_ranks_by_blind_classes_then_frequency():
    gaps = [
        {"kind": "statement", "statement": "_mint(a, b)", "function": "f"},
        {"kind": "statement", "statement": "_burn(a, b)", "function": "f"},
        {"kind": "statement", "statement": "delete m[a]", "function": "f"},
        {"kind": "call", "statement": "ignored"},
    ]
    profile = profile_gaps(gaps)
    assert profile.statement_gaps == 3
    assert profile.gaps[0].construct == "unresolved-internal-call"
    assert profile.gaps[0].count == 2
    assert profile.next_construct == "unresolved-internal-call"


def test_an_unresolved_only_owner_stays_a_gap():
    """``Ownable`` is an unresolved dependency (not scanned), so the guard
    cannot resolve. The operation must fail closed, never fabricate an owner."""
    source = """
pragma solidity ^0.8.0;
contract C is Ownable {
    uint256 public x;
    function f() external onlyOwner { x = 1; }
}
"""
    tree = _registry(("C.sol", source))
    gaps, _ = _statement_gaps(tree["C"], tree)
    assert gaps, "an unresolved onlyOwner must fail closed"


def test_a_base_copy_with_no_base_does_not_fabricate_an_owner():
    """``Up`` uses ``onlyOwner`` but inherits no base that declares it, so it has
    no owner slot. Declaring one would fabricate state; it must stay a gap."""
    source = """
pragma solidity ^0.8.0;
contract Up {
    uint256 public total;
    function upgrade() external onlyOwner { total = 1; }
}
"""
    tree = _registry(("Up.sol", source))
    gaps, _ = _statement_gaps(tree["Up"], tree)
    assert gaps, "an undefined onlyOwner must stay an honest gap"


def test_the_safe_erc20_library_form_rewrites_to_the_token_method():
    source = """
pragma solidity ^0.8.0;
library TokenUtils {
    function safeTransferFrom(address token, address from, address to, uint256 amount) internal {}
}
contract Router {
    function pull(address token, uint256 amount) external {
        TokenUtils.safeTransferFrom(token, msg.sender, address(this), amount);
    }
}
"""
    tree = _registry(("x.sol", source))
    out = normalise_safe_erc20_positional(
        "TokenUtils.safeTransferFrom(token, msg.sender, address(this), amount);",
        tree["Router"], tree)
    assert "TokenUtils.safeTransferFrom" not in out
    assert "token.transferFrom(msg.sender, address(this), amount)" in out


def test_a_bare_safe_transfer_rewrites_to_the_token_method():
    source = """
pragma solidity ^0.8.0;
library TokenUtils {
    function safeTransfer(address token, address to, uint256 amount) internal {}
}
contract Router { function push(address token, uint256 amount) external {} }
"""
    tree = _registry(("x.sol", source))
    out = _rewrite_bare_safe_erc20(
        "safeTransfer(token, msg.sender, amount);",
        tree["Router"], tree, {"token": "address", "amount": "uint256"})
    assert "safeTransfer(" not in out
    assert "token.transfer(msg.sender, amount)" in out


def test_a_guard_whose_owner_is_declared_is_not_a_profile_gap():
    source = """
pragma solidity ^0.8.0;
contract Base {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
}
contract C is Base {
    uint256 public total;
    function f() external onlyOwner { total = 1; }
    function g() external { _mint(msg.sender, 1); }
}
"""
    tree = _registry(("C.sol", source))
    _, coverage = _statement_gaps(tree["C"], tree)
    profile = profile_coverage(coverage)
    assert "unknown-guard-identifier" not in [g.construct for g in profile.gaps]
    # ``_mint`` is undefined in the tree, so it is the honest next construct.
    assert profile.next_construct in ("unresolved-internal-call", "other")


# --- constructs the profile used to name, now modelled ----------------------


def test_a_file_level_enum_is_in_scope_for_the_contract():
    """``enum X {..}`` at file scope is imported by name, not declared in the
    contract; reading only the body left every comparison an unknown read."""
    src = (
        "pragma solidity ^0.8.0;\n"
        "enum Status { Pending, Done }\n"
        "contract Strategy {\n"
        "  bool public cleared;\n"
        "  function clear(uint s) external { require(Status(s) == Status.Done);"
        " cleared = true; }\n"
        "}\n")
    contract = scan_source(src, "s.sol")[0]
    assert ("Status", ("Pending", "Done")) in contract.enums
    target, _ = synthesize(contract, registry={contract.name: contract})
    model = target.op_model("clear")
    assert model is not None and model.modelled, model.unmodelled if model else None


def test_nested_mapping_delete_is_a_two_key_write():
    src = (
        "pragma solidity ^0.8.0;\n"
        "contract Votes {\n"
        "  mapping(address => mapping(address => uint256)) public votes;\n"
        "  function clear(address yt) external { delete votes[yt][msg.sender]; }\n"
        "}\n")
    contract = scan_source(src, "v.sol")[0]
    target, _ = synthesize(contract, registry={contract.name: contract})
    model = target.op_model("clear")
    assert model is not None and model.modelled, model.unmodelled if model else None
    write = model.effects[0]
    assert (write.kind, write.target, write.index2) == ("assign", "votes", ("sender",))
    assert write.value == ("num", 0)


def test_a_pre_increment_index_is_the_new_key():
    src = (
        "pragma solidity ^0.8.0;\n"
        "contract Positions {\n"
        "  uint256 public nonce;\n"
        "  mapping(uint256 => uint256) public pos;\n"
        "  function open(uint256 v) external { pos[++nonce] = v; }\n"
        "}\n")
    contract = scan_source(src, "p.sol")[0]
    target, _ = synthesize(contract, registry={contract.name: contract})
    model = target.op_model("open")
    assert model is not None and model.modelled, model.unmodelled if model else None
    kinds = [(e.kind, e.target) for e in model.effects]
    assert kinds == [("add", "nonce"), ("assign", "pos")]
    assert model.effects[1].index == ("id", "nonce")


def test_an_assignment_inside_a_call_argument_is_hoisted():
    src = (
        "pragma solidity ^0.8.0;\n"
        "contract Debt {\n"
        "  mapping(uint256 => uint256) public d;\n"
        "  function repay(uint256 id) external {\n"
        "    _checkState((d[id] = d[id] - 1) > 0);\n"
        "  }\n"
        "  function _checkState(bool ok) internal pure { require(ok); }\n"
        "}\n")
    contract = scan_source(src, "d.sol")[0]
    target, _ = synthesize(contract, registry={contract.name: contract})
    model = target.op_model("repay")
    assert model is not None and model.modelled, model.unmodelled if model else None
    assert [(e.kind, e.target, e.index) for e in model.effects] == [
        ("assign", "d", ("id", "id"))]


def test_a_declared_but_unmodelled_helper_is_named_not_blamed():
    """The callee exists; its body is assembly. The honest reason is the
    helper's own gap, not "the tree does not resolve it". The helper writes
    state, so its caller stays a gap and the blame lands on the helper."""
    src = (
        "pragma solidity ^0.8.0;\n"
        "contract Store {\n"
        "  uint256 public x;\n"
        "  function set(uint256 v) external { _write(v); }\n"
        "  function _write(uint256 v) internal {\n"
        "    assembly { sstore(0, v) }\n"
        "  }\n"
        "}\n")
    contract = scan_source(src, "m.sol")[0]
    target, report = synthesize(contract, registry={contract.name: contract})
    coverage = coverage_for_contract(contract, report, target, tree={contract.name: contract})
    helper_gaps = [g for g in coverage.gaps
                   if g.get("kind") == "function" and g.get("name") == "_write"]
    assert helper_gaps, [g for g in coverage.gaps][:5]
    edges = [g for g in coverage.gaps if g.get("kind") == "internal"]
    assert any("_write" in str(g) for g in edges), edges
    assert classify_statement(
        "z = mulQ128(a, b)  [calls mulQ128, declared but not modelled: assembly]"
    ) == "unmodelled-helper-call"


def test_an_effect_free_helper_is_a_value_not_a_refused_caller():
    """A ``pure`` helper written in assembly cannot change state, so its return
    value is the only thing the model cannot know: a bounded opaque input. The
    caller stays modelled -- the alternative refused 24 operations for one
    ``decodeUint`` -- while a state-changing helper still refuses its caller
    (the test above)."""
    src = (
        "pragma solidity ^0.8.0;\n"
        "contract Mathy {\n"
        "  uint256 public last;\n"
        "  function scale(uint256 a, uint256 b) external {\n"
        "    last = mulQ128(a, b);\n"
        "  }\n"
        "  function mulQ128(uint256 a, uint256 b) internal pure returns (uint256 z) {\n"
        "    assembly { z := mul(a, b) }\n"
        "  }\n"
        "}\n")
    contract = scan_source(src, "m.sol")[0]
    target, report = synthesize(contract, registry={contract.name: contract})
    assert "scale" in report.modelled_ops
    coverage = coverage_for_contract(contract, report, target, tree={contract.name: contract})
    assert not [g for g in coverage.gaps if g.get("function") == "scale"], coverage.gaps


def _fn(status, reason):
    from types import SimpleNamespace
    return SimpleNamespace(status=status, reason=reason)


def test_a_benign_interface_declaration_is_not_an_unmodelled_operation():
    """An interface declaration has no body; it is not a model gap."""
    from blackheart.ingest.model_gap import profile_gaps

    p = profile_gaps([], functions=[
        _fn("MODELLED", ""),
        _fn("UNMODELLED", "interface declaration has no body; no implementation"),
    ])
    assert p.unmodelled_functions == 0
    assert p.verdict_line() == "no unmodelled statement in the reachable surface"


def test_a_real_unmodelled_operation_is_named_not_hidden():
    """No rejected statement, but a reachable operation the model cannot cover:
    the profiler names it rather than reading as a clean surface."""
    from blackheart.ingest.model_gap import profile_gaps

    p = profile_gaps([], functions=[
        _fn("MODELLED", ""),
        _fn("UNMODELLED",
            "calls internal function 'doTransferOut', which is not an operation"),
    ])
    assert p.unmodelled_functions == 1
    line = p.verdict_line()
    assert "1 operation(s) are unmodelled" in line
    assert "doTransferOut" in line
    assert "clean statement surface is not a complete model" in line


# --------------------------------------------------------------------------- #
# A profile is a claim about code the model *read*
# --------------------------------------------------------------------------- #

def _library_first_tree(tmp_path):
    """The shape that hid Uniswap V3's pool: libraries and interfaces sort first."""
    (tmp_path / "AInterface.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "interface IA { function f() external; }\n", encoding="utf-8")
    (tmp_path / "BLibrary.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "library L { function add(uint256 a, uint256 b) internal pure "
        "returns (uint256) { return a + b; } }\n", encoding="utf-8")
    (tmp_path / "ZPool.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract ZPool { uint256 public x; "
        "function set(uint256 v) external { x = v; } }\n", encoding="utf-8")
    return tmp_path


def test_a_tree_of_libraries_and_interfaces_is_nothing_modelled_not_clean(tmp_path):
    """0 modelled of N read must never read as "no unmodelled statement".

    This is the Uniswap V3 shape: the contracts that sort first are libraries
    and interfaces, so a bounded profile models nothing -- and used to report
    the reachable surface clean. Nothing was read, so nothing can be clean.
    """
    from blackheart.ingest.model_gap import profile_tree_detail

    tree = _library_first_tree(tmp_path)
    detail = profile_tree_detail(str(tree), limit=2)
    profile = detail.profile()
    assert profile.functions_total > 0
    assert profile.functions_modelled == 0
    line = profile.verdict_line()
    assert line.startswith("NOTHING MODELLED")
    assert "not a clean result" in line
    assert detail.truncated and "ZPool" in detail.skipped_contracts


def test_the_whole_tree_is_profiled_by_default_and_the_pool_is_modelled(tmp_path):
    from blackheart.ingest.model_gap import profile_tree_detail

    detail = profile_tree_detail(str(_library_first_tree(tmp_path)), limit=0)
    assert not detail.truncated
    assert detail.total_contracts == len(detail.profiled)
    assert "ZPool" in detail.profiled
    assert detail.profile().functions_modelled >= 1


def test_the_cli_fails_closed_on_a_truncated_or_empty_profile(tmp_path, capsys):
    from blackheart.cli import main

    tree = _library_first_tree(tmp_path)
    assert main(["model-gaps", str(tree), "--limit", "2"]) == 2
    assert "TRUNCATED" in capsys.readouterr().err
    # The default reads the whole tree, so the pool is modelled and the exit is 0.
    assert main(["model-gaps", str(tree)]) == 0
    out = capsys.readouterr().out
    assert "NOTHING MODELLED" not in out


def test_a_tree_this_profiler_cannot_read_is_nothing_profiled_not_clean(tmp_path, capsys):
    """A Rust/Anchor tree carries no .sol/.vy contract.

    The profiler used to print "no unmodelled statement in the reachable
    surface" and exit 0 over a tree it had not opened -- a clean verdict about
    nothing. It must fail closed and name the language it does not read.
    """
    from blackheart.cli import main
    from blackheart.ingest.model_gap import profile_gaps

    (tmp_path / "lib.rs").write_text(
        "#[program]\npub mod p { pub fn f() {} }\n", encoding="utf-8")
    assert profile_gaps((), functions=()).verdict_line().startswith(
        "NOTHING PROFILED")
    assert main(["model-gaps", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert "NOTHING PROFILED" in captured.out
    assert "Solidity and Vyper" in captured.err
    assert main(["model-gaps", str(tmp_path), "--json"]) == 2


def test_every_shape_a_real_vyper_pool_emits_has_a_name():
    """The statements a live Curve tree produced, verbatim. ``other`` is a
    bucket nobody can act on, so it must be empty: a shape that recurs gets a
    rule here, never a guess."""
    shapes = {
        "if (0 < bound=8)": "loop-bound-keyword",
        "if (7 < bound=8)": "loop-bound-keyword",
        "for (uint256 i = 0; i < n; i++) {}": "unbounded-loop",
        "uint256[] fees = 0": "value-array-local",
        "uint256[2] amounts_meta = [_amounts[0], 0]": "value-array-local",
        "uint256[] new_balances = old_balances": "value-array-local",
        "pool_data[pool].decimals = [decimals, 18, 0, 0]": "value-array-write",
        "require(2 not in _asset_types)": "membership-guard",
        "require(msg.sender in admins)": "membership-guard",
        "require(_new_admin not in admins)": "membership-guard",
        "raw_call(_target, _calldata, value=msg.value)": "raw-call",
        "assign digest: unknown identifier(s) b": "bytes-literal",
        "assign sig: unknown identifier(s) bytes32": "type-expression",
        "require ?: unknown identifier(s) uint256": "type-expression",
        "assign pending_new_admin: unknown identifier(s) ZERO_ADDRESS":
            "unknown-identifier",
        "calls _balances, which the model could not read": "unmodelled-helper-call",
        "upkeep_oracles(xp, amp, D1)": "unresolved-internal-call",
        "z = mulQ128(a, b)  [calls mulQ128, declared but not modelled: assembly]":
            "unmodelled-helper-call",
        "delete votes[a][b]": "delete-nested-mapping",
        "assembly { x := 1 }": "inline-assembly",
        "deployment value `rates` is not modelled": "opaque-deployment-value",
    }
    for statement, construct in shapes.items():
        assert classify_statement(statement) == construct, statement


def test_a_keyword_with_parentheses_is_not_a_call():
    """``if (`` and ``require(`` take parentheses but call nothing; reading them
    as a call made 64 loop conditions look like unresolved callees."""
    assert classify_statement("if (x > 0)") == "other"
    assert classify_statement("require(x > 0)") == "other"
    assert classify_statement("revert(\"no\")") == "other"


def test_every_blind_class_is_a_modelled_objective_category():
    """The profile ranks a construct by the bug classes it blinds, so a class it
    names must be one the taxonomy actually models -- otherwise the ranking
    points at work nobody can do."""
    from blackheart.ingest.model_gap import CONSTRUCT_BLINDS
    from blackheart.objectives import _OBJECTIVE_CATALOG

    for construct, blinds in CONSTRUCT_BLINDS.items():
        for blind in blinds:
            assert blind == "*" or blind in _OBJECTIVE_CATALOG, (construct, blind)


def test_the_two_recurring_other_shapes_are_named():
    # A struct-field return from an external (unmodelled DEX) call and a tuple
    # destructure the model cannot resolve were ``other`` -- a bucket that blinds
    # every class. Each now has a name and a remedy (``tests/test_escalation.py``
    # binds the classifier's own return literals to ``SHAPE_REMEDIES``).
    assert classify_statement(
        "swap.amountOut = ISwapRouterV3(uniswapRouter).exactInput("
        " ISwapRouterV3.ExactInputParams({path: p, amountIn: a,"
        " amountOutMinimum: m, recipient: address(this), deadline: 1}))"
    ) == "struct-field-from-call"
    assert classify_statement(
        "(params.payload, path) = __opaque_abi_decode_bytes_bytes"
    ) == "tuple-destructure"


def test_the_new_rules_do_not_swallow_plain_getter_assignments():
    # ``x = token.balanceOf(a)`` is a modelled external getter, not a struct field
    # from a call: the new rules must stay narrow and leave it ``other``.
    assert classify_statement("x = token.balanceOf(a)") == "other"
