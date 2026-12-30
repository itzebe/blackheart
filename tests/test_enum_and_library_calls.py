"""Constants and library calls a real protocol is written with.

Four constructs used to make an operation unmodelled, which on a real bridge
refused the payable, unprivileged entry point itself:

* an enum member (``IMapper.WithdrawType.None``) read as an unknown identifier;
* ``type(X).interfaceId`` silently folded to zero;
* ``new bytes(0)`` as an argument;
* ``require(Lib.f({a: x}))`` where the library is not in the tree.

Each has a guarded twin here, because the point of modelling them is that the
model still cannot invent a state change it did not see.
"""

from __future__ import annotations

from blackheart.ingest import scan_source, synthesize


def _surfaces(source: str):
    return {surface.name: surface for surface in scan_source(source, "T.sol")}


def _report(source: str, name: str):
    registry = _surfaces(source)
    target, report = synthesize(registry[name], registry=registry)
    return target, report


ENUM_SOURCE = """
pragma solidity ^0.8.20;

interface IMapper {
    enum WithdrawType { None, Unlock, Mint }
}

contract Gate {
    enum Mode { Idle, Open }

    mapping(address => uint256) public balances;
    uint256 public total;
    Mode public mode;
    uint256 public withdrawType;

    function open() external {
        require(mode == Mode.Idle, "already open");
        mode = Mode.Open;
        total += 1;
    }

    function payout(uint256 amount) external {
        require(withdrawType == IMapper.WithdrawType.None, "not none");
        balances[msg.sender] += amount;
        total += amount;
    }
}
"""


def test_an_enum_member_is_its_declaration_index():
    target, report = _report(ENUM_SOURCE, "Gate")
    assert report.modelled_ops == ("open", "payout")
    open_model = target.op_model("open")
    payout = target.op_model("payout")
    assert open_model is not None and payout is not None
    # A bare member of the contract's own enum, and a qualified member of an
    # interface enum, both fold to the ordinal the compiler would use.
    assert open_model.guard_text == ("require(mode == 0)",)
    assert payout.guard_text == ("require(withdrawType == 0)",)


def test_an_interface_id_is_never_a_silent_zero():
    """The model cannot compute it, so it is a declared input or a refusal."""
    source = """
pragma solidity ^0.8.20;

interface IMapper { function map() external; }

contract Probe {
    uint256 public total;
    mapping(uint256 => uint256) public byId;

    function store() external {
        uint256 id = uint256(type(IMapper).interfaceId);
        byId[id] = 1;
    }
}
"""
    target, report = _report(source, "Probe")
    model = target.op_model("store")
    if "store" in report.unmodelled_ops:
        assert any("interfaceId" in statement
                   for statement in report.unmodelled_statements)
        return
    # Modelled: the value is a declared input, not the zero it used to be.
    assert model is not None and model.modelled
    assert model.opaque_domains or model.locals


def test_a_freshly_built_value_is_a_declared_input():
    source = """
pragma solidity ^0.8.20;

contract Upgrader {
    mapping(address => uint256) public balances;
    uint256 public total;

    function _apply(address target, bytes memory data, bool force) internal {
        total += 1;
    }

    function upgrade(address target) external {
        _apply(target, new bytes(0), false);
    }
}
"""
    target, report = _report(source, "Upgrader")
    assert report.modelled_ops == ("upgrade",)
    model = target.op_model("upgrade")
    assert model is not None
    assert model.modelled
    # ``new bytes(0)`` is a value the model does not track; it is declared.
    keys = [name for name, _domain in model.opaque_domains]
    assert any(name.startswith("__new_bytes") for name in keys), keys


LIBRARY_GUARD_SOURCE = """
pragma solidity ^0.8.20;

contract Registry {
    mapping(address => uint256) public balances;
    uint256 public total;

    function register(address account) external {
        require(ERC165Checker.supportsInterface({
            account: account,
            interfaceId: type(IMapper).interfaceId
        }), "not a mapper");
        balances[account] += 1;
        total += 1;
    }

    function touch(address account) external {
        ERC165Checker.supportsInterface({ account: account, interfaceId: 1 });
        total += 1;
    }
}
"""


def test_an_unresolvable_library_guard_is_a_declared_input():
    target, report = _report(LIBRARY_GUARD_SOURCE, "Registry")
    assert "register" in report.modelled_ops
    model = target.op_model("register")
    assert model is not None and model.modelled
    opaque = [name for name, _domain in model.opaque_domains
              if name.startswith("__opaque_ERC165Checker")]
    assert opaque, model.opaque_domains
    # The declared input is explored, not assumed to hold: the guard stays in
    # the model as a condition on it.
    assert any("__opaque_ERC165Checker" in text for text in model.guard_text)


def test_a_bare_library_call_stays_unmodelled():
    """A statement-position library call can write the caller's storage."""
    _target, report = _report(LIBRARY_GUARD_SOURCE, "Registry")
    assert "touch" in report.unmodelled_ops
    assert any("supportsInterface" in statement
               for statement in report.unmodelled_statements)


def test_a_struct_literal_is_never_read_as_a_library_call():
    """A struct literal stays a struct literal: refused, never invented."""
    source = """
pragma solidity ^0.8.20;

contract Config {
    struct Settings { uint256 limit; address owner; }
    Settings public settings;
    uint256 public total;

    function set() external {
        settings = Settings({ limit: 5, owner: msg.sender });
        total += 1;
    }
}
"""
    target, report = _report(source, "Config")
    # A whole-struct write from a constructor call is a declared gap; what
    # matters is that it is not silently turned into an external call.
    assert "set" in report.unmodelled_ops
    model = target.op_model("set")
    assert model is None or not model.calls
    assert any("Settings(" in statement
               for statement in report.unmodelled_statements)


CLOSURE_SOURCE = """
pragma solidity ^0.8.20;

interface IMapper { enum Kind { None, Lock } }
interface IBurnable { function burn(uint256 amount) external; }

contract Vault {
    IBurnable public token;
    uint256 public total;

    function burnAll(uint256 amount, uint8 kind) external {
        require(kind == IMapper.Kind.Lock, "locked");
        IBurnable(address(token)).burn({ amount: amount });
        total += 1;
    }
}
"""


def test_a_constant_and_a_signature_outside_the_closure_still_resolve():
    """The composition closure picks which *code* to model, not which
    declarations are readable: an enum ordinal and a callee's parameter order
    are declarations, and a closure that dropped them made the payable entry
    point unmodelled again."""
    registry = _surfaces(CLOSURE_SOURCE)
    vault = registry["Vault"]
    closed, closed_report = synthesize(vault, registry={"Vault": vault})
    assert "burnAll" in closed_report.unmodelled_ops
    assert closed.op_model("burnAll") is None or not closed.op_model("burnAll").modelled

    target, report = synthesize(vault, registry={"Vault": vault},
                                constants=registry)
    assert report.modelled_ops == ("burnAll",)
    model = target.op_model("burnAll")
    assert model is not None and model.modelled
    assert model.guard_text == ("require(kind == 1)",)
    assert [(call.receiver, call.op) for call in model.calls] == [("token", "burn")]


#: An enum declared in another file of the tree is imported **by name**, so the
#: importing file writes it bare. ``harnesses/twyne-cv`` guards its whole vault
#: this way (``import {CollateralVaultFactory, PauseState} from "src/..."``) and
#: the bare member was an unknown identifier, which took ``liquidate`` with it.
FACTORY_WITH_ENUM = """
pragma solidity ^0.8.20;

enum PauseState { Active, Frozen, Paused }

contract CollateralVaultFactory {
    PauseState public pauseState;
}
"""

VAULT_WITH_SEVERITY_GUARD = """
pragma solidity ^0.8.20;

import {PauseState} from "src/TwyneFactory/CollateralVaultFactory.sol";

contract Vault {
    mapping(address => uint256) public balances;
    PauseState public pauseState;

    modifier whenNotPaused(PauseState threshold) {
        require(pauseState < threshold, "paused");
        _;
    }

    function deposit(uint256 amount) external whenNotPaused(PauseState.Frozen) {
        balances[msg.sender] = balances[msg.sender] + amount;
    }
}
"""


def _tree(*files: tuple[str, str]) -> dict:
    surfaces = []
    for path, source in files:
        surfaces.extend(scan_source(source, path))
    return {surface.name: surface for surface in surfaces}


def test_an_enum_used_as_a_modifier_argument_is_folded():
    """The argument is the call site's text, so it must fold *after* binding."""
    source = """
pragma solidity ^0.8.20;

enum PauseState { Active, Frozen, Paused }

contract Threshold {
    mapping(address => uint256) public balances;
    PauseState public pauseState;

    modifier whenNotPaused(PauseState threshold) {
        require(pauseState < threshold, "paused");
        _;
    }

    function deposit(uint256 amount) external whenNotPaused(PauseState.Frozen) {
        balances[msg.sender] = balances[msg.sender] + amount;
    }
}
"""
    target, report = _report(source, "Threshold")
    assert report.modelled_ops == ("deposit",)
    model = target.op_model("deposit")
    assert model is not None
    # ``threshold`` bound to ``PauseState.Frozen``, then folded to its ordinal.
    assert model.guard_text == ("require(pauseState < 1)",)


def test_an_enum_imported_from_another_file_is_folded():
    registry = _tree(
        ("TwyneFactory/CollateralVaultFactory.sol", FACTORY_WITH_ENUM),
        ("Twyne/Vault.sol", VAULT_WITH_SEVERITY_GUARD),
    )
    target, report = synthesize(registry["Vault"], registry=registry,
                                constants=registry)
    assert report.modelled_ops == ("deposit",)
    model = target.op_model("deposit")
    assert model is not None
    assert model.guard_text == ("require(pauseState < 1)",)


def test_two_imported_enums_with_the_same_member_are_not_guessed():
    """Two files declare ``PauseState.Frozen`` at different ordinals: a gap."""
    other = """
pragma solidity ^0.8.20;

enum PauseState { Frozen, Active }

contract OtherFactory {
    PauseState public pauseState;
}
"""
    vault = """
pragma solidity ^0.8.20;

import "src/TwyneFactory/CollateralVaultFactory.sol";
import "src/Other/Other.sol";

contract Ambiguous {
    mapping(address => uint256) public balances;
    PauseState public pauseState;

    modifier whenNotPaused(PauseState threshold) {
        require(pauseState < threshold, "paused");
        _;
    }

    function deposit(uint256 amount) external whenNotPaused(PauseState.Frozen) {
        balances[msg.sender] = balances[msg.sender] + amount;
    }
}
"""
    registry = _tree(
        ("TwyneFactory/CollateralVaultFactory.sol", FACTORY_WITH_ENUM),
        ("Other/Other.sol", other),
        ("Twyne/Ambiguous.sol", vault),
    )
    _, report = synthesize(registry["Ambiguous"], registry=registry,
                           constants=registry)
    assert report.modelled_ops == ()
    assert any("PauseState" in statement
               for statement in report.unmodelled_statements)
