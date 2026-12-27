"""A file-level constant is a value, and its file is not named after it.

Two defects met on the live Ethos tree. Every access guard there reads
``contractAddressManager.getContractAddressForName(ETHOS_VOUCH_V2)`` and compares
the answer to ``msg.sender``; the tags live in ``src/utils/Constants.sol`` as
``string constant`` declarations.

* The lexer captured a constant's *value* from the noise-stripped text, so
  ``string constant TAG = "TAG"`` was recorded as ``" "`` -- the quotes survived,
  the contents did not. A model would have used the wrong value wherever the
  constant is not merely an identifier.
* ``tree_registry`` keys one surface per **name**, and a file that declares only
  constants is named after its stem. A Foundry tree with vendored libraries has
  six ``Constants.sol`` files, so the target's own constants lost to a library's
  by implementation score and never reached the identifier scope: every guard
  that used one read as an unknown identifier and took its operation down.

Measured on ``EthosVouchV2 --protocol`` (ethos/Base): reachable items outside the
model **145 -> 50** and unmodelled statements **28 -> 4**.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.ingest.solidity import scan_source, tree_registry

FIXTURE = Path(__file__).parent / "fixtures" / "file_constants"


def _tree():
    files = sorted(p for p in FIXTURE.rglob("*.sol"))
    return tree_registry([surface for path in files
                          for surface in scan_source(path.read_text(), str(path))])


def test_a_string_constant_keeps_its_value():
    surface = next(s for s in scan_source(
        (FIXTURE / "src/utils/Constants.sol").read_text(), "Constants.sol")
        if s.kind == "file")
    values = dict(surface.file_constants)
    assert values["TAG_VAULT"] == '"TAG_VAULT"'
    assert values["WAD"] == "1e18"


def test_two_files_named_constants_do_not_hide_the_target_s_constants():
    registry = _tree()
    carriers = [s for s in registry.values()
                if any(name == "TAG_VAULT" for name, _ in s.file_constants)]
    assert len(carriers) == 1, [s.path for s in registry.values()]
    # The library of the same stem is still a contract under its own name.
    assert registry["Constants"].kind == "library"


def test_a_registry_guard_with_a_string_constant_is_modelled():
    from blackheart.ingest.source_model import derive_model_target

    target = derive_model_target(str(FIXTURE / "src"), contract="Vault").target
    coverage = target.model_coverage
    assert coverage["complete"] is True, coverage["gaps"]
    assert set(op.name for op in target.ops()) == {
        "Vault.deposit", "Vault.withdraw", "Vault.scaled"}

    # The modifier is inlined, not dropped: the registry guard stays a revert and
    # the body's debits follow it.
    withdraw = target.op_model("Vault.withdraw")
    assert withdraw.modelled is True, withdraw.unmodelled
    kinds = [effect.kind for effect in withdraw.effects]
    assert "revert" in kinds and kinds.count("sub") == 2, kinds
