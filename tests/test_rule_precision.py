"""Rule precision: four false positives found on real code, pinned.

Each case was a lead that would have been reported as a finding if the rule had
been trusted. The shapes are real: Raydium's CLMM (`unix_timestamp as u64`),
Pickle's `instabrine` (`require(msg.sender == owner)`), Uniswap-V3 path packing
(fixed-width fields), and Pickle's `veFXSVault` (a self-signed transferFrom).

The self-spend exclusion lives in the executor (`synthesize.apply_ordered`): a
debit whose holder resolves to the actor is not a transferFrom that needs an
allowance. The vulnerable direction -- a transferFrom from another holder that
writes no allowance -- must still break the invariant.
"""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.rust import ingest_rust
from blackheart.ingest.rust_flags import evaluate_rust
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.scan import scan_tree


def _write(tmp_path, name: str, text: str):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# --- 1. encodePacked needs a dynamic value ---------------------------------

PACKING = """
pragma solidity ^0.8.0;
contract E {
    function fixedFields(address token0, uint24 fee, address token1) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(token0, fee, token1));
    }
    function fixedTwo(address a, uint96 amount) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, amount));
    }
    function dynamicFields(string memory name, address who) external pure returns (bytes32) {
        return keccak256(abi.encodePacked("tag", name, who));
    }
}
"""

UNKNOWN_TYPES = """
pragma solidity ^0.8.0;
contract U {
    function f() external pure returns (bytes32) {
        return keccak256(abi.encodePacked(c, d));
    }
}
"""


def test_encodepacked_is_decided_by_the_declared_types(tmp_path):
    _write(tmp_path, "E.sol", PACKING)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # Three and two fixed-width fields cannot be re-split.
    assert "fixedFields" not in functions
    assert "fixedTwo" not in functions
    # A string can be re-split, so the pack is the collision shape.
    assert "dynamicFields" in functions


def test_an_undeclared_argument_stays_a_lead(tmp_path):
    _write(tmp_path, "U.sol", UNKNOWN_TYPES)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # An unknown type is not a safe one.
    assert "f" in functions


SHADOWING = """
pragma solidity ^0.8.0;
contract S {
    bytes32 label;
    function shadowed(string memory label, address who) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(label, who));
    }
    function usesState(address who) external view returns (bytes32) {
        return keccak256(abi.encodePacked(label, who));
    }
}
"""


def test_a_local_declaration_wins_over_the_state_variable(tmp_path):
    _write(tmp_path, "S.sol", SHADOWING)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # The parameter is a string, so this pack can collide.
    assert "shadowed" in functions
    # The state variable is bytes32, so this one cannot.
    assert "usesState" not in functions


AMBIGUOUS = """
pragma solidity ^0.8.0;
contract A {
    struct Row { string label; }
    bytes32 label;
    function f(address who) external view returns (bytes32) {
        return keccak256(abi.encodePacked(label, who));
    }
}
"""


def test_two_types_for_one_name_stay_a_lead(tmp_path):
    _write(tmp_path, "A.sol", AMBIGUOUS)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # A struct field and a state variable disagree; an ambiguous type is not safe.
    assert "f" in functions


RETURNS = """
pragma solidity ^0.8.0;
contract R {
    function getLabel() internal pure returns (string memory) { return "x"; }
    function getHash(address a) internal pure returns (bytes32) { return bytes32(uint256(uint160(a))); }
    function dynamicReturn(address who) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(getLabel(), who));
    }
    function fixedReturn(address who) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(getHash(who), who));
    }
}
"""


def test_a_call_is_typed_by_the_function_s_declared_return(tmp_path):
    _write(tmp_path, "R.sol", RETURNS)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # getLabel() returns a string; getHash() returns bytes32.
    assert "dynamicReturn" in functions
    assert "fixedReturn" not in functions


SINGLE = """
pragma solidity ^0.8.0;
contract One {
    function f(string memory name) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(name));
    }
}
"""


def test_a_single_packed_value_is_not_a_collision(tmp_path):
    _write(tmp_path, "One.sol", SINGLE)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # One value cannot be re-split into two different inputs.
    assert "f" not in functions


LIBRARY_TREE = {
    "lib/SafeCast.sol": """
pragma solidity ^0.8.0;
library SafeCast {
    function toUint256(int256 x) internal pure returns (uint256) { return uint256(x); }
}
""",
    "lib/Names.sol": """
pragma solidity ^0.8.0;
library Names {
    function label() internal pure returns (string memory) { return "x"; }
}
""",
    "src/T.sol": """
pragma solidity ^0.8.0;
import {SafeCast} from "../lib/SafeCast.sol";
import {Names} from "../lib/Names.sol";
contract T {
    function fixedLib(int256 a, address who) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(SafeCast.toUint256(a), who));
    }
    function dynamicLib(address who) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(Names.label(), who));
    }
}
""",
}


def _write_tree(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_a_library_in_a_dependency_is_typed_by_its_return(tmp_path):
    _write_tree(tmp_path, LIBRARY_TREE)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # SafeCast.toUint256 returns uint256; Names.label returns a string.
    assert "fixedLib" not in functions
    assert "dynamicLib" in functions


INHERITANCE_TREE = {
    "lib/Base.sol": """
pragma solidity ^0.8.0;
contract Base {
    bytes32 label;
}
""",
    "lib/DynamicBase.sol": """
pragma solidity ^0.8.0;
contract DynamicBase {
    string label;
}
""",
    "src/V.sol": """
pragma solidity ^0.8.0;
import {Base} from "../lib/Base.sol";
import {DynamicBase} from "../lib/DynamicBase.sol";
contract V is Base {
    function fixedInherited(address who) external view returns (bytes32) {
        return keccak256(abi.encodePacked(label, who));
    }
}
contract W is DynamicBase {
    function dynamicInherited(address who) external view returns (bytes32) {
        return keccak256(abi.encodePacked(label, who));
    }
}
""",
}


def test_an_inherited_state_variable_keeps_its_type(tmp_path):
    _write_tree(tmp_path, INHERITANCE_TREE)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-encodepacked-collision"}
    # Base.label is bytes32; DynamicBase.label is a string.
    assert "fixedInherited" not in functions
    assert "dynamicInherited" in functions


# --- 2. require(msg.sender == owner) is a guard -----------------------------

GUARDS = """
pragma solidity ^0.8.0;
contract G {
    address public owner;
    uint256 public x;
    function guarded(address t) public {
        require(msg.sender == owner, "!owner");
        (bool ok, ) = t.call("");
        x = 1;
    }
    function unguarded(address t) public {
        (bool ok, ) = t.call("");
        x = 1;
    }
}
"""


def test_a_msg_sender_equality_suppresses_the_call_out_lead(tmp_path):
    _write(tmp_path, "G.sol", GUARDS)
    functions = {f.function for f in scan_tree(str(tmp_path)).flags
                 if f.rule == "sol-call-out-no-guard"}
    assert "guarded" not in functions
    assert "unguarded" in functions


# --- 3. a Rust cast of a timestamp is not a value path ----------------------

RUST = """
#[frame_support::pallet]
pub mod pallet {
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        pub fn transfer(origin: OriginFor<T>, amount: u128) -> DispatchResult {
            let origin = ensure_signed(origin)?;
            let small = amount as u64;
            Self::do_transfer(origin, small)?;
            Ok(())
        }

        #[pallet::call_index(1)]
        pub fn stamp(origin: OriginFor<T>) -> DispatchResult {
            let origin = ensure_signed(origin)?;
            let now = pallet_timestamp::Pallet::<T>::get() as u64;
            Self::do_stamp(origin, now)?;
            Ok(())
        }
    }
}
"""


def test_a_value_cast_fires_and_a_timestamp_cast_does_not(tmp_path):
    _write(tmp_path, "lib.rs", RUST)
    flags = evaluate_rust(ingest_rust(tmp_path))
    hit = {f.function for f in flags if f.rule == "unchecked-cast"}
    assert "transfer" in hit
    assert "stamp" not in hit


# --- 4. a self-signed transferFrom needs no allowance ----------------------

ALLOWANCE = """
pragma solidity ^0.8.0;
contract NoAllowanceToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; totalSupply += amount; }
    function transferFrom(address src, address dst, uint256 amount) external returns (bool) {
        balanceOf[src] -= amount;
        balanceOf[dst] += amount;
        return true;
    }
}
contract SelfSpendToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; totalSupply += amount; }
    function transferFrom(address src, address dst, uint256 amount) external returns (bool) {
        if (msg.sender != src) {
            allowance[src][msg.sender] -= amount;
        }
        balanceOf[src] -= amount;
        balanceOf[dst] += amount;
        return true;
    }
}
"""


def _target(name: str):
    contract = next(c for c in scan_source(ALLOWANCE, "Allowance.sol") if c.name == name)
    target, _report = synthesize(contract)
    return target


def test_a_transfer_from_another_holder_with_no_allowance_write_still_breaks():
    cert = certify(_target("NoAllowanceToken"), CertifyConfig(max_depth=2))
    assert any(v["invariant_id"].startswith("allowance-consumption")
               for v in cert.violations)


def test_a_self_signed_transfer_from_is_not_a_violation():
    cert = certify(_target("SelfSpendToken"), CertifyConfig(max_depth=2))
    assert not any(v["invariant_id"].startswith("allowance-consumption")
                   for v in cert.violations)
