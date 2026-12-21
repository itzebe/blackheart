"""The ABI-canonical signature, and why the source spelling is not it.

A selector is hashed from the ABI spelling of a signature: an enum is
``uint8``, a struct is its member tuple, ``uint`` is ``uint256``. The source
spelling (``addReview(Score,...)``) hashes to a selector no contract has, so
every path that builds calldata from a recovered surface must use the canonical
form. Measured against the deployed Ethos ABIs on Base: with the source spelling
four in-repo contracts appeared to expose functions the deployed dispatcher did
not have; with the canonical spelling every recovered selector is a subset of
the chain-verified ABI.
"""

from blackheart.deployed import keccak256
from blackheart.ingest.solidity import canonicalise_signatures, scan_source
from blackheart.models import AttackStep
import pytest

from blackheart.repro.from_witness import calls_from_steps
from blackheart.repro.spec import SpecError

SOURCE = """
pragma solidity 0.8.26;

enum Score { Up, Down }
struct Details { string a; string b; }
struct Nested { Details d; uint8 n; }

contract Review {
    function addReview(Score s, address subject, Details calldata details) external {}
    function plain(uint256 amount, address[] calldata who) external {}
    function nested(Nested memory n) external {}
    function unknown(Other o) external {}
    function legacy(uint amount, byte flag) external {}
}
"""


def _surface(source: str = SOURCE, path: str = "<memory>"):
    return [s for s in scan_source(source, path) if s.name == "Review"][0]


def _by_name(surface):
    return {f.name: f for f in surface.functions}


def test_an_enum_is_uint8_and_a_struct_is_its_member_tuple():
    fns = _by_name(_surface())
    assert fns["addReview"].signature == "addReview(Score,address,Details)"
    assert fns["addReview"].canonical_signature == (
        "addReview(uint8,address,(string,string))")


def test_an_elementary_signature_is_unchanged():
    assert _by_name(_surface())["plain"].canonical_signature == (
        "plain(uint256,address[])")


def test_a_nested_struct_is_resolved_recursively():
    assert _by_name(_surface())["nested"].canonical_signature == (
        "nested(((string,string),uint8))")


def test_legacy_aliases_are_spelled_the_abi_way():
    assert _by_name(_surface())["legacy"].canonical_signature == (
        "legacy(uint256,bytes1)")


def test_an_unknown_type_is_left_unresolved_rather_than_guessed():
    # ``Other`` may be a struct declared in a file this scan did not open; a
    # guessed selector is a wrong selector.
    assert _by_name(_surface())["unknown"].canonical_signature == ""


def test_a_struct_declared_in_another_file_resolves_across_the_tree():
    declarations = scan_source(
        "pragma solidity 0.8.26;\nstruct Shared { uint256 a; address b; }\n", "a.sol")
    user = scan_source(
        "pragma solidity 0.8.26;\ncontract C { function f(Shared calldata s) external {} }\n",
        "b.sol")
    per_file = {f.name: f for s in user for f in s.functions}["f"]
    assert per_file.canonical_signature == ""
    resolved = canonicalise_signatures(list(declarations) + list(user))
    merged = {f.name: f for s in resolved for f in s.functions}
    assert merged["f"].canonical_signature == "f((uint256,address))"


def test_the_canonical_selector_is_the_one_the_deployed_abi_carries():
    # The deployed EthosReview on Base (0x6D3A...F325) exposes
    # addReview(uint8,address,address,string,string,(string,string)) at 0x7b95e94e.
    signature = ("addReview(uint8,address,address,string,string,(string,string))")
    assert "0x" + keccak256(signature.encode()).hex()[:8] == "0x7b95e94e"
    source = (
        "pragma solidity 0.8.26;\n"
        "enum Score { Up, Down }\n"
        "struct Details { string a; string b; }\n"
        "contract Review { function addReview(Score s, address author, address subject,"
        " string calldata a, string calldata b, Details calldata d) external {} }\n")
    fn = _by_name([s for s in scan_source(source) if s.name == "Review"][0])["addReview"]
    assert "0x" + keccak256(fn.canonical_signature.encode()).hex()[:8] == "0x7b95e94e"


def test_a_witness_call_is_encoded_from_the_canonical_signature():
    surface = _surface()
    step = AttackStep(index=0, actor="attacker", action="Review.plain",
                      params={"amount": 1, "who": ["0xB0B"]})
    call = calls_from_steps(surface, [step])[0]
    assert call.signature == "plain(uint256,address[])"


def test_a_struct_argument_is_refused_rather_than_encoded_from_the_wrong_selector():
    # ``Call`` cannot encode a tuple, so the witness must stop here: before this
    # the source spelling was passed through and hashed to a selector no
    # contract has.
    surface = _surface()
    step = AttackStep(index=0, actor="attacker", action="Review.addReview",
                      params={"s": 0, "subject": "0xB0B", "details": ["a", "b"]})
    with pytest.raises(SpecError, match="struct parameter"):
        calls_from_steps(surface, [step])


def test_an_unresolved_parameter_type_is_refused_rather_than_guessed():
    surface = _surface()
    step = AttackStep(index=0, actor="attacker", action="Review.unknown",
                      params={"o": "0xB0B"})
    with pytest.raises(SpecError, match="cannot spell the ABI signature"):
        calls_from_steps(surface, [step])
