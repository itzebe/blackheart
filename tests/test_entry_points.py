"""Entry-point recovery for old and new Solidity.

``receive``/``fallback`` are keywords, not ``function`` declarations, and a
pre-0.6 fallback has no name at all.  An unprivileged attacker can call every
one of them, so a lexer that misses them under-reports the attack surface even
when the rest of the contract is modelled correctly.
"""

from __future__ import annotations

from blackheart.ingest import scan_source, synthesize


NEW_WALLET = """
pragma solidity ^0.8.20;

contract NewWallet {
    mapping(address => uint256) public balances;

    receive() external payable {
        balances[msg.sender] += msg.value;
    }

    fallback() external payable {
        balances[msg.sender] += 1;
    }
}
"""


OLD_WALLET = """
pragma solidity ^0.4.24;

contract OldWallet {
    mapping(address => uint256) public balances;

    function () public payable {
        balances[msg.sender] += msg.value;
    }
}
"""


def _surface(src: str):
    contracts = scan_source(src, "Wallet.sol")
    assert len(contracts) == 1
    return contracts[0]


def test_modern_receive_and_fallback_are_entry_points():
    contract = _surface(NEW_WALLET)
    by_name = {f.name: f for f in contract.functions}

    assert set(by_name) == {"receive", "fallback"}
    for name in ("receive", "fallback"):
        fn = by_name[name]
        assert fn.signature == f"{name}()"
        assert fn.visibility == "external"
        assert fn.mutability == "payable"
        assert fn.externally_callable
        assert fn.line > 0


def test_modern_receive_and_fallback_are_modelled():
    contract = _surface(NEW_WALLET)
    target, report = synthesize(contract)

    assert [op.name for op in target.ops()] == ["receive", "fallback"]
    assert report.modelled_ops == ("receive", "fallback")
    assert report.unmodelled_ops == ()
    assert report.unmodelled_statements == ()


def test_legacy_unnamed_fallback_is_an_entry_point():
    contract = _surface(OLD_WALLET)
    (fallback,) = contract.functions

    assert fallback.name == "fallback"
    assert fallback.signature == "fallback()"
    assert fallback.visibility == "public"
    assert fallback.mutability == "payable"
    assert fallback.externally_callable
    assert fallback.line == 7


def test_legacy_unnamed_fallback_is_modelled():
    contract = _surface(OLD_WALLET)
    target, report = synthesize(contract)

    assert [op.name for op in target.ops()] == ["fallback"]
    assert report.modelled_ops == ("fallback",)
    assert report.unmodelled_ops == ()
    assert report.unmodelled_statements == ()
    assert report.wrap is True


def test_a_function_type_declaration_is_not_a_fallback():
    src = """
pragma solidity ^0.8.20;

contract Callback {
    function () external callback;
}
"""
    contract = _surface(src)
    assert contract.functions == ()


def test_a_function_type_parameter_is_not_a_fallback():
    src = """
pragma solidity ^0.8.20;

contract Callback {
    function setCallback(function () external cb) external {
        cb;
    }
}
"""
    contract = _surface(src)
    assert [f.name for f in contract.functions] == ["setCallback"]


def test_receive_is_an_entry_point_but_not_an_authorization_claim(tmp_path):
    from blackheart.interrogate import interrogate

    source = tmp_path / "Receive.sol"
    source.write_text("""
pragma solidity ^0.8.20;

contract Receive {
    uint256 public total;

    receive() external payable {
        total += msg.value;
    }

    function deposit() external payable {
        total += msg.value;
    }
}
""", encoding="utf-8")
    verdicts, language, errors = interrogate(str(source), language="solidity")
    assert language == "solidity"
    assert errors == ()
    subjects = {v.claim.subject for v in verdicts}
    assert "Receive.receive" not in subjects
    assert "Receive.deposit" in subjects
