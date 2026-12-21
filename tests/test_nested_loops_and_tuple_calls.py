"""Acceptance bar for three statement shapes real DeFi code is written in.

Each shape used to make its whole function a coverage gap, which is a miss, not
a clean result:

* a **nested loop** over two caller-sized arrays (Compound's ``claimComp``: an
  outer loop over markets, an inner loop over holders). The unroller expanded
  each dynamic bound to ``MAX_UNROLL`` guarded iterations, so a nested pair cost
  ``MAX_UNROLL ** 2`` statements and blew the per-function loop budget. An array
  in the model never holds more than ``MAX_ARRAY`` elements, so the extra
  iterations were dead text.
* a **tuple destructured from a cast interface call** --
  ``(bool listed, uint cf) = Lens(address(x).comptroller()).markets(x)``. The
  regex allowed one *flat* paren group after the receiver, so a nested cast was
  read as the method name and the statement became "trailing tokens".
* a **postfix increment inside a condition** --
  ``require(nonce == nonces[s]++, "invalid nonce")``, the nonce of every
  ``delegateBySig`` and every EIP-2612 ``permit``. A postfix increment is not a
  pure expression, so the statement was refused and the replay surface with it.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import MAX_ARRAY, synthesize

NESTED_LOOP = """
pragma solidity 0.8.20;
contract Distribution {
    mapping(address => uint256) public accrued;
    mapping(address => bool) public listed;
    address[] public markets;

    function listMarket(address market) external {
        listed[market] = true;
    }

    function _distribute(address market, address holder) internal {
        if (listed[market]) {
            accrued[holder] += 1;
        }
    }

    function claim(address[] memory holders, address[] memory cTokens) external {
        for (uint256 i = 0; i < cTokens.length; i++) {
            for (uint256 j = 0; j < holders.length; j++) {
                _distribute(cTokens[i], holders[j]);
            }
        }
    }
}
"""

TUPLE_CAST_CALL = """
pragma solidity 0.8.20;
interface ILens {
    function markets(address cToken) external view returns (bool, uint256);
}
contract Registry {
    mapping(address => bool) public listed;
    mapping(address => uint256) public collateralFactor;
    mapping(address => address) public comptroller;

    function enter(address cToken) external {
        (bool isListed, uint256 factor) = ILens(comptroller[cToken]).markets(cToken);
        listed[cToken] = isListed;
        collateralFactor[cToken] = factor;
    }
}
"""

NONCE_GUARD = """
pragma solidity 0.8.20;
contract Delegation {
    mapping(address => uint256) public nonces;
    mapping(address => address) public delegatee;

    function delegateBySig(address signatory, address to, uint256 nonce) external {
        require(nonce == nonces[signatory]++, "invalid nonce");
        delegatee[signatory] = to;
    }
}
"""

REPLAYABLE_NONCE = NONCE_GUARD.replace(
    'require(nonce == nonces[signatory]++, "invalid nonce");',
    'require(nonce == nonces[signatory], "invalid nonce");',
)


def _synthesize(source: str, name: str):
    surface = [c for c in scan_source(source, f"{name}.sol") if c.name == name][0]
    return synthesize(surface, registry={name: surface})


def test_a_nested_loop_over_two_caller_sized_arrays_is_modelled():
    target, report = _synthesize(NESTED_LOOP, "Distribution")
    assert "claim" in report.modelled_ops
    assert not report.unmodelled_statements
    # The body must actually run: one market, one holder, one credit.
    state = target.reset()
    assert target.step(state, "listMarket", "attacker", {"market": "0xm"})
    completed = target.step(state, "claim", "attacker",
                            {"holders": ["attacker"], "cTokens": ["0xm"]})
    assert completed
    assert state["accrued"] == {"attacker": 1}


def test_a_nested_loop_unrolls_only_as_far_as_the_model_can_seed():
    # An array never holds more than MAX_ARRAY elements, so a longer unroll of a
    # ``.length`` bound is dead text -- and it is what made the nested case blow
    # the loop budget. Two guarded iterations per loop is exact here.
    from blackheart.ingest.synthesize import _unroll

    body = "for (uint i = 0; i < xs.length; i++) { f(xs[i]); }"
    out, changed = _unroll(body)
    assert changed
    assert out.count("if (") == MAX_ARRAY


def test_a_tuple_destructured_from_a_cast_interface_call_is_modelled():
    target, report = _synthesize(TUPLE_CAST_CALL, "Registry")
    assert "enter" in report.modelled_ops
    assert not report.unmodelled_statements
    model = target._op_models["enter"]
    # The call is recorded, so a composition can link it instead of the values
    # staying opaque forever.
    assert any(call.op == "markets" for call in model.calls)
    assert model.calls[0].assign_targets == ("isListed", "factor")


def test_a_postfix_increment_in_a_require_advances_the_nonce():
    target, report = _synthesize(NONCE_GUARD, "Delegation")
    assert "delegateBySig" in report.modelled_ops
    assert not report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "delegateBySig", "attacker",
                       {"signatory": "attacker", "to": "attacker", "nonce": 0})
    assert state["nonces"] == {"attacker": 1}


def test_the_nonce_guard_refuses_the_replayed_signature():
    # The model's job on a replay surface: the same nonce twice must not both
    # complete. A contract that never advances its nonce lets both through.
    target, _ = _synthesize(NONCE_GUARD, "Delegation")
    state = target.reset()
    assert target.step(state, "delegateBySig", "attacker",
                       {"signatory": "attacker", "to": "attacker", "nonce": 0})
    assert not target.step(state, "delegateBySig", "attacker",
                           {"signatory": "attacker", "to": "attacker", "nonce": 0})

    replayable, _ = _synthesize(REPLAYABLE_NONCE, "Delegation")
    state = replayable.reset()
    assert replayable.step(state, "delegateBySig", "attacker",
                           {"signatory": "attacker", "to": "attacker", "nonce": 0})
    assert replayable.step(state, "delegateBySig", "attacker",
                           {"signatory": "attacker", "to": "attacker", "nonce": 0})


CONDITIONAL_HELPER = """
pragma solidity 0.8.20;
contract Guarded {
    mapping(address => uint256) public accrued;

    function _credit() internal {
        accrued[msg.sender] += 1;
    }

    function claim(uint256 owed) external {
        if (owed > 5) {
            _credit();
        }
    }
}
"""


def test_a_guarded_internal_call_does_not_run_when_the_guard_is_false():
    # An internal call's body is modelled, so its branch is exact. The executor
    # applied its condition only to a *revert-only* callee and explored every
    # other conditional call both ways -- correct for an external call whose
    # outcome is unknown, but for an internal one it credited a helper the guard
    # had refused, which invents state changes and so false positives.
    target, report = _synthesize(CONDITIONAL_HELPER, "Guarded")
    assert "claim" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "claim", "attacker", {"owed": 0})
    assert state["accrued"] == {}
    state = target.reset()
    assert target.step(state, "claim", "attacker", {"owed": 9})
    assert state["accrued"] == {"attacker": 1}


CHAINED_SAFEMATH = """
pragma solidity 0.5.16;

library SafeMath {
    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        if (a == 0) { return 0; }
        uint256 c = a * b;
        require(c / a == b, "overflow");
        return c;
    }
    function div(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b > 0, "divide by zero");
        return a / b;
    }
}

contract RateModel {
    using SafeMath for uint256;
    uint256 public constant blocksPerYear = 2102400;
    uint256 public baseRatePerBlock;
    uint256 public multiplierPerBlock;

    function update(uint256 baseRatePerYear, uint256 multiplierPerYear, uint256 kink) external {
        baseRatePerBlock = baseRatePerYear.div(blocksPerYear);
        multiplierPerBlock = (multiplierPerYear.mul(1e18)).div(blocksPerYear.mul(kink));
    }
}
"""


def test_a_chained_safemath_receiver_is_rewritten_balanced():
    # ``(a.mul(b)).div(c.mul(d))`` -- the interest-rate maths of every Compound
    # fork. The flat ``[^()]+`` receiver pattern could not see a nested call, and
    # the rewrite it did attempt lost a closing parenthesis, so the statement
    # silently vanished from the model. The receiver is now matched by balance.
    from blackheart.ingest.solidity import tree_registry

    surfaces = scan_source(CHAINED_SAFEMATH, "RateModel.sol")
    registry = tree_registry(surfaces)
    target, report = synthesize(registry["RateModel"], registry=registry)
    assert "update" in report.modelled_ops
    assert not report.unmodelled_statements

    state = target.reset()
    assert target.step(state, "update", "attacker",
                       {"baseRatePerYear": 2102400, "multiplierPerYear": 10 ** 18,
                        "kink": 10 ** 18})
    assert state["baseRatePerBlock"] == 1
    # (1e18 * 1e18) / (2102400 * 1e18) == 1e18 / 2102400, integer division.
    assert state["multiplierPerBlock"] == (10 ** 18) // 2102400


POSTFIX_PATHS = """
pragma solidity 0.8.20;

contract Nonces {
    mapping(address => uint256) public nonces;
    mapping(uint256 => uint256) public slots;
    uint256 public cursor;

    function nextSlot() internal returns (uint256) {
        cursor += 1;
        return cursor;
    }

    function plain(bytes32 digest) external {
        require(uint256(digest) == nonces[msg.sender]++, "nonce");
    }

    function callBearing(uint256 expected) external {
        require(expected == slots[nextSlot()]++, "slot");
    }
}
"""


def test_a_postfix_increment_on_a_call_bearing_path_stays_a_gap():
    # ``nonces[msg.sender]++`` is the nonce of every ``delegateBySig``/``permit``
    # and is hoisted; ``slots[nextSlot()]++`` is *not*, because Solidity evaluates
    # the index once and a hoist would evaluate it twice -- a second evaluation
    # can read state the statement itself changed, so the statement stays an
    # honest gap instead of a wrong value. (An independent reviewer raised this.)
    from blackheart.ingest.solidity import tree_registry

    registry = tree_registry(scan_source(POSTFIX_PATHS, "Nonces.sol"))
    target, report = synthesize(registry["Nonces"], registry=registry)
    assert "plain" in report.modelled_ops
    assert "callBearing" not in report.modelled_ops
    assert any("nextSlot()" in statement
               for statement in report.unmodelled_statements)


def test_a_failing_guard_discards_the_hoisted_increment():
    # A reviewer objected that hoisting the increment out of
    # ``require(expected == nonces[s]++, "nonce")`` records the write on the
    # *false* branch too, inventing a nonce. It does not: a failed guard aborts
    # the operation and every effect with it, so the increment lands only when the
    # guard passes -- which is exactly Solidity's revert semantics.
    from blackheart.ingest.solidity import tree_registry

    registry = tree_registry(scan_source(POSTFIX_PATHS, "Nonces.sol"))
    target, _report = synthesize(registry["Nonces"], registry=registry)

    passed = target.reset()
    assert target.step(passed, "plain", "attacker", {"digest": 0})
    assert passed.get("nonces") == {"attacker": 1}

    failed = target.reset()
    assert not target.step(failed, "plain", "attacker", {"digest": 5})
    assert failed.get("nonces") in ({}, None)


# --- a braced ``continue`` guard ----------------------------------------------
# ``for (...) { if (bad) { continue; } ... }`` is how a batch loop skips an
# element (AlchemistV3 ``batchLiquidate``), and the rewriter only understood the
# brace-less ``if (bad) continue;``. The whole function was a coverage gap.

BRACED_CONTINUE = """
pragma solidity 0.8.20;
contract Batch {
    mapping(address => uint256) public balances;
    uint256 public total;

    function run(uint256[] calldata ids) external {
        for (uint256 i = 0; i < ids.length; i++) {
            uint256 id = ids[i];
            if (id == 0) {
                continue;
            }
            balances[msg.sender] += id;
            total += id;
        }
    }
}
"""


def test_a_braced_continue_guard_is_modelled():
    target, report = _synthesize(BRACED_CONTINUE, "Batch")
    assert "run" in report.modelled_ops
    assert not report.unmodelled_statements


def test_a_braced_continue_guard_keeps_its_meaning():
    target, _ = _synthesize(BRACED_CONTINUE, "Batch")
    # A skipped element writes nothing ...
    skipped = target.reset()
    assert target.step(skipped, "run", "attacker", {"ids": [0]})
    assert skipped["balances"] == {}
    assert skipped["total"] == 0
    # ... and a real element still moves value.
    moved = target.reset()
    assert target.step(moved, "run", "attacker", {"ids": [5]})
    assert moved["balances"] == {"attacker": 5}
    assert moved["total"] == 5


NESTED_CONTINUE = """
pragma solidity 0.8.20;
contract Nested {
    uint256 public total;

    function run(uint256[] calldata ids) external {
        for (uint256 i = 0; i < ids.length; i++) {
            for (uint256 j = 0; j < ids.length; j++) {
                if (ids[j] == 0) {
                    continue;
                }
                total += ids[j];
            }
        }
    }
}
"""


def test_an_inner_continue_is_rewritten_against_its_own_loop():
    # Unrolling innermost-first means the ``continue`` is handled by the loop it
    # belongs to, and the outer pass then copies a chunk that no longer carries
    # one. Unrolling outer-first could not tell the inner ``continue`` from the
    # outer iteration's, so it left the whole operation unmodelled -- a miss
    # where the model was one ordering away from the right answer.
    target, report = _synthesize(NESTED_CONTINUE, "Nested")
    assert report.unmodelled_ops == ()
    run = next(model for model in target.op_models() if model.name == "run")
    assert run.modelled
    effects = [e for e in run.effects if e.kind == "add"]
    # Two outer iterations x two inner iterations, each guarded by its own
    # bounds and by ``!(ids[j] == 0)`` from the inner ``continue``.
    assert len(effects) == 4
    assert all("'not'" in str(e.condition) for e in effects)
