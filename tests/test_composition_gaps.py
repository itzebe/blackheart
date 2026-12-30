"""A composition gap names what it could not resolve, and why.

Three defects on one live tree (Ethos on Base) all read as "receiver cannot be
resolved to one known contract", which sent the operator hunting a typing bug
that did not exist:

* a receiver that is an *inlined helper's parameter* has no state type, so an
  interface-typed parameter stayed unknown even though the contract's own
  signature names the type;
* a callee the composition cap left out, and a callee the closure never
  entered, both produced that same sentence instead of naming the contract and
  the remedy.

The fixes are structural (a parameter type is read from the declarations) and
honest (a gap says what it is), and both are pinned here.
"""

from __future__ import annotations

from blackheart.ingest.protocol import _parameter_type, build_protocol
from blackheart.ingest.solidity import scan_source, tree_registry

_PROFILES = """pragma solidity ^0.8.19;
interface IProfiles { function incrementProfileCount(uint256 id) external; }
contract Profiles is IProfiles {
    uint256 public count;
    function incrementProfileCount(uint256 id) external { count += id; }
}
"""

_REVIEW = """pragma solidity ^0.8.19;
interface IProfiles { function incrementProfileCount(uint256 id) external; }
contract Review {
    address public profiles;
    function add(uint256 id) external { _add(IProfiles(profiles), id); }
    function _add(IProfiles p, uint256 id) internal { _inner(p, id); }
    function _inner(IProfiles p, uint256 id) internal { p.incrementProfileCount(id); }
}
"""


def _surfaces(*sources):
    surfaces = {}
    for index, text in enumerate(sources):
        for surface in scan_source(text, f"S{index}.sol"):
            surfaces[surface.name] = surface
    return tree_registry(list(surfaces.values()))


def test_a_helper_parameter_names_its_type():
    """``_inner(IProfiles p, ...)`` types ``p`` even with no state variable."""
    surfaces = _surfaces(_REVIEW)
    review = surfaces["Review"]
    assert _parameter_type(review, "p") == "IProfiles"
    assert _parameter_type(review, "id") == "uint256"


def test_two_types_for_one_name_are_ambiguous_never_a_guess():
    source = """pragma solidity ^0.8.19;
interface IA { function f() external; }
interface IB { function f() external; }
contract C {
    function one(IA x) external { x.f(); }
    function two(IB x) external { x.f(); }
}
"""
    assert _parameter_type(_surfaces(source)["C"], "x") == ""


def test_the_composition_resolves_a_helper_parameter_to_its_implementation():
    """The receiver is not a state variable, so only the declaration types it."""
    surfaces = _surfaces(_PROFILES, _REVIEW)
    target, _report = build_protocol(surfaces, roots=("Review", "Profiles"),
                                     infer_links=True)
    assert target._receiver_candidates("Review", "p") == ("Profiles",)
    # An unknown name stays unresolved -- the rule types a declared parameter,
    # it does not invent a callee.
    assert target._receiver_candidates("Review", "nothing") == ()


def test_a_callee_outside_the_composition_is_named_with_its_remedy():
    """A gap must not say "cannot be resolved" when the callee is right there."""
    root = """pragma solidity ^0.8.19;
interface IHook { function poke() external; }
contract Root {
    address public hook;
    function run() external { IHook(hook).poke(); }
}
"""
    # Two implementations make the cast genuinely ambiguous, so the call stays
    # unresolved -- and the reason names both implementations and the remedy.
    one = """pragma solidity ^0.8.19;
contract HookOne { uint256 public n; function poke() external { n += 1; } }
"""
    two = """pragma solidity ^0.8.19;
contract HookTwo { uint256 public n; function poke() external { n += 2; } }
"""
    surfaces = _surfaces(root, one, two)
    _target, report = build_protocol(surfaces, roots=("Root",), infer_links=True)
    reasons = [str(item.get("reason", ""))
               for item in report.callgraph.get("unresolved", ())
               if item.get("callee_op") == "poke"]
    assert reasons, report.callgraph
    assert any("the composition did not include" in reason for reason in reasons), reasons
    assert any("HookOne" in reason or "HookTwo" in reason for reason in reasons), reasons
    assert any("--contract" in reason for reason in reasons), reasons


_SUPER_BASE = """pragma solidity ^0.8.19;
contract Pausable {
    bool internal _paused;
    function paused() public view returns (bool) { return _paused; }
    function _pause() internal virtual { _paused = true; }
}
"""

_SUPER_DERIVED = """pragma solidity ^0.8.19;
contract Vault is Pausable {
    uint256 public total;
    function pause() public { super._pause(); }
    function deposit(uint256 a) public { require(!_paused); total += a; }
}
"""


def test_a_super_call_is_modelled_not_an_external_gap():
    """``super._pause()`` runs the base body against this contract's storage.

    The receiver names no composed contract, so the ledger read every
    OZ-derived ``pause()`` as an external gap -- twelve of them on one live
    tree. The synthesiser builds the base body as a super model, so the edge is
    covered.
    """
    surfaces = _surfaces(_SUPER_BASE, _SUPER_DERIVED)
    target, _report = build_protocol(surfaces, roots=("Vault",), infer_links=True)
    helpers = getattr(target.targets["Vault"], "_super_helpers", {})
    assert "_pause" in helpers, helpers
    coverage = target.model_coverage
    gaps = [g for g in coverage["gaps"] if g.get("callee") == "super"]
    assert not gaps, gaps
    edges = [e for e in coverage.get("call_edges", [])
             if e.get("caller") == "Vault" and e.get("callee_op") == "_pause"]
    assert edges and all(e["status"] == "MODELLED" for e in edges), edges


_LINKED_DECL = """pragma solidity ^0.8.19;
interface IToken { function permit(address o, uint256 v) external; }
contract Token is IToken {
    mapping(address => uint256) public balanceOf;
    function permit(address o, uint256 v) external { balanceOf[o] += v; }
}
contract Caller {
    IToken public token;
    mapping(address => uint256) public held;
    function deposit(uint256 v) external { token.permit(msg.sender, v); held[msg.sender] += v; }
}
"""


def test_a_linked_edge_resolves_to_its_one_composed_implementation():
    """A ``LINKED`` edge names the *declared type*; the composition runs the body.

    The ledger kept the single-contract status, so three ``permit`` calls on the
    live Ethos tree were counted as gaps with a reason that said the composition
    models them -- a false gap, which is as wrong as a silent one.
    """
    surfaces = _surfaces(_LINKED_DECL)
    target, _report = build_protocol(surfaces, roots=("Caller", "Token"),
                                     infer_links=True)
    coverage = target.model_coverage
    permit = [g for g in coverage["gaps"] if g.get("callee_op") == "permit"]
    assert not permit, permit
    edges = [e for e in coverage.get("call_edges", [])
             if e.get("caller_op") == "deposit" and e.get("callee_op") == "permit"]
    assert edges and all(e["status"] == "MODELLED" for e in edges), edges
    # The resolution is the ledger's own rule, independent of whether the
    # callgraph also inferred a link for the edge.
    from blackheart.ingest.model_coverage import _composed_implementation

    assert _composed_implementation(target.targets, "IToken", "permit") == "Token"


def test_a_linked_edge_with_two_implementations_stays_a_gap():
    """Ambiguity is never read as covered: two bodies, no resolution."""
    two = """pragma solidity ^0.8.19;
interface IToken { function permit(address o, uint256 v) external; }
contract TokenA is IToken {
    mapping(address => uint256) public balanceOf;
    function permit(address o, uint256 v) external { balanceOf[o] += v; }
}
contract TokenB is IToken {
    mapping(address => uint256) public balanceOf;
    function permit(address o, uint256 v) external { balanceOf[o] += v; }
}
contract Caller {
    IToken public token;
    function deposit(uint256 v) external { token.permit(msg.sender, v); }
}
"""
    surfaces = _surfaces(two)
    target, _report = build_protocol(
        surfaces, roots=("Caller", "TokenA", "TokenB"), infer_links=True)
    gaps = [g for g in target.model_coverage["gaps"] if g.get("callee_op") == "permit"]
    assert gaps, target.model_coverage["gaps"]
    from blackheart.ingest.model_coverage import _composed_implementation

    assert _composed_implementation(target.targets, "IToken", "permit") is None


def test_a_library_helper_names_its_own_remedy_never_contract_name():
    """A library is inlined, not composed: ``--contract NAME`` cannot admit one.

    Measured on Pickle Finance's PickleJar: its ``x.sub(y)`` calls read as
    unresolved receivers, and the gap pointed at three ``BoringMath`` copies the
    tree carries for *other* contracts with the remedy "name it as a root". A
    library cannot be a root, so the advice sent the operator after a bug that
    does not exist.
    """
    root = """pragma solidity ^0.8.19;
contract Root {
    uint256 public total;
    function run(uint256 a) external { total = a.sub(1); }
}
"""
    lib = """pragma solidity ^0.8.19;
library LibMath {
    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b <= a, "underflow");
        return a - b;
    }
}
"""
    surfaces = _surfaces(root, lib)
    _target, report = build_protocol(surfaces, roots=("Root",), infer_links=True)
    reasons = [str(item.get("reason", ""))
               for item in report.callgraph.get("unresolved", ())
               if item.get("callee_op") == "sub"]
    assert reasons, report.callgraph
    assert any("library helper" in reason for reason in reasons), reasons
    assert any("LibMath" in reason for reason in reasons), reasons
    assert not any("--contract NAME" in reason for reason in reasons), reasons
