"""Two parsing precisions a real protocol needed, each a silent gap before.

Both are calls the parser invented: a ``SafeCast.toUintN`` library call read as an
unresolved receiver, and a ``revert Interface.CustomError(...)`` read as a call.
Neither is state the model should treat as unread -- one is a narrowing cast, the
other an abort -- so both were 34 gaps on one live lending protocol that no bug
explained.
"""

import pytest

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.toolchain.enforce import self_test_authority


def _modelled(src: str, op: str):
    with self_test_authority("test"):
        surface = scan_source(src, "T.sol")[0]
        target, report = synthesize(surface)
    model = target.op_model(op)
    return model, report


def test_safecast_narrowing_cast_is_modelled_not_an_unresolved_receiver():
    # SafeCast is an OZ dependency a project does not vendor; its checked
    # narrowing cast is modelled as the plain cast (a truncation), so the op is
    # read instead of refused on an "unresolved receiver SafeCast".
    src = """contract S { uint128 stored;
      function set(uint256 x) external { stored = uint128(SafeCast.toUint128(x)); } }"""
    model, report = _modelled(src, "set")
    assert model is not None and model.modelled, (report.unmodelled_ops, report.notes)


def test_signed_safecast_is_also_a_cast():
    src = """contract S { int128 stored;
      function set(int256 x) external { stored = SafeCast.toInt128(x); } }"""
    model, report = _modelled(src, "set")
    assert model is not None and model.modelled, (report.unmodelled_ops, report.notes)


def test_a_qualified_custom_error_revert_is_an_abort_not_a_call():
    # `revert IBase.Err()` aborts; it does not call IBase. The unqualified form
    # `revert Err()` was already an abort -- the dotted spelling was not.
    src = """contract R { uint x;
      function f(uint y) external { if (y == 0) revert IBase.Err(); x = y; } }"""
    model, report = _modelled(src, "f")
    assert model is not None and model.modelled, (report.unmodelled_ops, report.notes)
    # And it is not recorded as a call to IBase.
    assert all(getattr(c, "op", "") not in ("Err",) for c in (model.calls or ()))
