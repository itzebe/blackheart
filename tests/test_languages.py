"""The one language boundary: every layer agrees with ``blackheart.languages``.

The registry is worth nothing if a layer keeps its own list. These tests are the
acceptance bar: a language the scanner opens must be in the registry (and the
reverse), a tier must name the module that earns it, a refusal must name the
command that does the work, and the ledger may never record a lead-only language
as MODELLED.
"""

from __future__ import annotations

import argparse
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart import arsenal, languages
from blackheart.cli import build_parser
from blackheart.engage import targets as engage_targets
from blackheart.ingest import coverage as ingest_coverage
from blackheart.ingest import source_model
from blackheart.scan.packs import GENERIC, RULES, SUPPORTED_LANGUAGES


def _subcommands() -> set[str]:
    parser = build_parser()
    sub = next(a for a in parser._actions
               if isinstance(a, argparse._SubParsersAction))
    return set(sub.choices)


# --------------------------------------------------------------------------- #
# The registry itself
# --------------------------------------------------------------------------- #

def test_the_registry_is_internally_consistent():
    languages.validate()  # raises on a duplicate alias, an unnamed tier, etc.
    assert len(languages.names()) == len(set(languages.names()))


def test_the_tiers_partition_the_registry():
    counts = languages.counts()
    assert counts["total"] == len(languages.all_languages())
    assert counts["code"] + counts["infra"] == counts["total"]
    assert sum(counts[tier] for tier in languages.TIERS) == counts["total"]
    assert counts["EXECUTABLE"] > 0 and counts["LEADS_ONLY"] > 0


def test_every_executable_language_names_a_module_that_imports():
    for language in languages.with_tier(languages.TIER_EXECUTABLE):
        assert language.models, language.name
        assert language.model_module, language.name
        importlib.import_module(language.model_module)


def test_every_repro_language_names_a_module_that_imports():
    for language in languages.with_tier(languages.TIER_REPRO_ONLY):
        assert language.repro_module, language.name
        importlib.import_module(language.repro_module)


def test_every_limitation_is_named():
    for language in languages.all_languages():
        assert len(language.limitation) > 20, language.name


def test_validate_refuses_a_drifted_pack_set():
    with pytest.raises(RuntimeError):
        languages.validate(packs=set(SUPPORTED_LANGUAGES) - {"Solidity"})
    with pytest.raises(RuntimeError):
        languages.validate(packs=set(SUPPORTED_LANGUAGES) | {"Haskell"})


def test_unknown_names_are_empty_not_a_guess():
    assert languages.canonical("haskell") == ""
    assert languages.get("haskell") is None
    assert languages.tier("haskell") == ""


# --------------------------------------------------------------------------- #
# The layers read the registry
# --------------------------------------------------------------------------- #

def test_the_scan_packs_are_exactly_the_registry():
    assert set(SUPPORTED_LANGUAGES) == set(languages.names())
    assert set(RULES) - {GENERIC} == set(languages.names())


def test_the_arsenal_resolves_every_detection_id():
    for detection, canonical in arsenal.CANON.items():
        assert canonical == languages.canonical(detection), detection
        assert languages.get(detection) is not None
    from blackheart.engines.external import EXTERNAL_TOOLS
    for tools in arsenal.LANGUAGE_TOOLS.values():
        assert set(tools) <= set(EXTERNAL_TOOLS)


def test_the_arsenal_no_longer_claims_a_closed_gap():
    """The registry once said "no FunC scanner yet" after the pack shipped."""
    hints = " ".join(hint for hints in arsenal.ENGINE_HINTS.values()
                     for hint in hints)
    assert "no FunC scanner yet" not in hints
    assert "no Tact scanner yet" not in hints
    assert languages.tier("func") == languages.TIER_EXECUTABLE
    assert languages.tier("tact") == languages.TIER_EXECUTABLE


def test_ingest_reads_its_scanners_from_the_registry():
    assert ingest_coverage.SCANNER_FOR_LANGUAGE == dict(languages.SCANNERS)
    for module in languages.SCANNER_MODULES.values():
        importlib.import_module(module)


def test_every_model_family_is_derived_or_names_its_command():
    derived = set(source_model.DERIVERS)
    families = {family for language in languages.all_languages()
                for family in language.models}
    assert derived <= families, derived - families
    for family in families - derived:
        owner = next(language for language in languages.all_languages()
                     if family in language.models)
        assert owner.command.startswith("blackheart "), (owner.name, family)


def test_every_named_command_is_a_real_subcommand():
    commands = _subcommands()
    for language in languages.all_languages():
        if not language.command:
            continue
        name = language.command.split()[1]
        assert name in commands, (language.name, name)


def test_the_capability_statement_counts_from_the_registry():
    from blackheart.capability import as_dict

    text = json.dumps(as_dict())
    assert f"{languages.counts()['total']} languages" in text


def test_the_cli_renders_the_boundary(tmp_path: Path):
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "languages", "--json"],
        capture_output=True, text=True, cwd=str(Path(__file__).resolve().parents[1]))
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["counts"] == languages.counts()
    assert [entry["name"] for entry in payload["languages"]] == list(languages.names())


# --------------------------------------------------------------------------- #
# The derive gate refuses honestly
# --------------------------------------------------------------------------- #

def test_a_leads_only_language_is_refused_by_name(tmp_path: Path):
    (tmp_path / "app.kt").write_text("class A { fun f() {} }\n")
    with pytest.raises(source_model.ModelNotDerivable) as caught:
        source_model.derive_model_target(str(tmp_path))
    message = str(caught.value)
    assert "LEADS_ONLY" in message
    assert "A rule pack only" in message


def test_a_go_tree_without_the_ledger_shape_is_refused_with_its_own_reason(
        tmp_path: Path):
    """Go derives from the tree now, so the refusal is the deriver's, not a shrug.

    A Go tree with no balances-shaped struct yields no model, and the reason names
    what was looked for -- never a clean result over code no model opened.
    """
    (tmp_path / "main.go").write_text("package main\nfunc main(){}\n")
    with pytest.raises(source_model.ModelNotDerivable) as caught:
        source_model.derive_model_target(str(tmp_path))
    assert "no go class with a balances map" in str(caught.value)


def test_vyper_now_derives_a_certifiable_target(tmp_path: Path):
    """Vyper was tier EXECUTABLE but `derive_model_target` refused it."""
    (tmp_path / "bank.vy").write_text(
        "balances: public(HashMap[address, uint256])\n"
        "owner: public(address)\n\n"
        "@external\ndef __init__():\n    self.owner = msg.sender\n\n"
        "@external\ndef deposit():\n    self.balances[msg.sender] += msg.value\n\n"
        "@external\ndef withdraw(amount: uint256):\n"
        "    self.balances[msg.sender] -= amount\n    send(msg.sender, amount)\n")
    model = source_model.derive_model_target(str(tmp_path))
    assert model.kind == "vyper"
    assert model.target is not None
    assert model.target.commit  # the tree digest identifies the model


# --------------------------------------------------------------------------- #
# The target ledger states the tier, and never upgrades it
# --------------------------------------------------------------------------- #

def _model(tmp_path: Path, files: dict[str, str]) -> engage_targets.TargetRun:
    root = tmp_path / "tree"
    root.mkdir()
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    ledger = engage_targets.TargetLedger(tmp_path / "targets")
    spec = ledger.add("t", "tree", str(root))
    return engage_targets.model_target(spec, workdir=tmp_path / "work")


def test_a_leads_only_language_is_recorded_as_leads_only(tmp_path: Path):
    run = _model(tmp_path, {"A.kt": "class A { fun f() {} }\n"})
    step = run.step("surface")
    assert step.status == engage_targets.LEADS_ONLY
    assert step.evidence["language"] == "Kotlin"
    assert run.verdict != engage_targets.MODELLED


def test_a_language_whose_only_layer_is_a_replay_is_repro_only():
    """Cairo and Move were the last two ``REPRO_ONLY`` chains; both now carry
    the ledger model, so the tier rule is pinned at the registry level rather
    than through a tree. The engage-targets branch stays for a future language."""

    entry = languages.Language("ReplayOnly", repro="lang")
    assert entry.tier == languages.TIER_REPRO_ONLY
    assert languages.with_tier(languages.TIER_REPRO_ONLY) == ()
    assert hasattr(engage_targets, "REPRO_ONLY")


def test_infrastructure_alone_is_recorded_as_infra(tmp_path: Path):
    run = _model(tmp_path, {"Dockerfile": "FROM alpine\n"})
    step = run.step("surface")
    assert step.status == engage_targets.INFRA_ONLY


def test_a_solidity_target_names_its_tier_and_model(tmp_path: Path):
    run = _model(tmp_path, {"Bank.sol": (
        "pragma solidity ^0.8.0;\ncontract Bank {\n"
        "  mapping(address => uint256) public balances;\n"
        "  function deposit() external payable { balances[msg.sender] += msg.value; }\n"
        "}\n")})
    step = run.step("surface")
    assert step.status == engage_targets.MODELLED
    assert step.evidence["language"] == "Solidity"
    assert "tier EXECUTABLE" in step.detail


def test_a_model_without_a_scanner_is_still_workable():
    """The routing predicate is the registry, not a message match."""
    from blackheart import languages

    assert "JavaScript/TypeScript" not in languages.SCANNERS
    assert languages.has_model("JavaScript/TypeScript")
    assert languages.models_for("JavaScript/TypeScript") == ("js-ts",)
    assert languages.MODEL_MODULES["JavaScript/TypeScript"].endswith("js_ts_synth")


def test_a_rule_pack_is_not_a_model_and_the_gate_says_which_it_is(tmp_path: Path):
    """A rule pack is not a model: the gate must not promise one.

    It must also not claim no tooling exists. C/C++ ships an in-engine rule
    pack, so the reason names ``blackheart scan`` and never "no scanner".
    """
    from blackheart import languages
    from blackheart.ingest.coverage import (
        has_rule_pack,
        assess_coverage,
        modelled_languages,
    )

    assert not languages.has_model("C/C++")
    assert has_rule_pack("C/C++")
    assert has_rule_pack("cpp")  # an alias resolves to the same pack
    assert not has_rule_pack("Haskell")  # outside the registry: nothing opens it
    tree = tmp_path / "c"
    tree.mkdir()
    (tree / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    assert modelled_languages(str(tree)) == ()
    coverage = assess_coverage(str(tree), "solidity")
    assert coverage.blocked
    reason = next(r for r in coverage.reasons if r.startswith("C/C++"))
    assert "rule pack" in reason and "blackheart scan" in reason, reason
    assert "no scanner" not in reason, reason
    assert "blackheart scan" in coverage.block_message()


def test_every_leads_only_language_has_a_rule_pack():
    """The registry and the packs are one set, so no tier entry is tool-less."""
    from blackheart.ingest.coverage import has_rule_pack

    for language in languages.with_tier(languages.TIER_LEADS_ONLY):
        assert has_rule_pack(language.name), language.name


def test_an_allowed_language_is_matched_by_any_spelling(tmp_path: Path):
    """``--allow-unscanned javascript`` must work, not only the display name.

    The operator names the language the obvious way; a matcher that accepted
    only the display name silently ignored the exception and blocked the run.
    """
    from blackheart.ingest.coverage import assess_coverage

    tree = tmp_path / "js"
    tree.mkdir()
    (tree / "token.js").write_text("export class Token {}\n", encoding="utf-8")
    for spelling in ("javascript", "JavaScript/TypeScript", "js", "ts"):
        coverage = assess_coverage(str(tree), "solidity",
                                   allow_unscanned=(spelling,))
        assert not coverage.blocked, spelling
        assert coverage.status == "PARTIAL", spelling


def test_the_coverage_message_names_the_model_a_tree_can_be_worked_with(tmp_path: Path):
    from blackheart.ingest.coverage import assess_coverage, modelled_languages

    tree = tmp_path / "js"
    tree.mkdir()
    (tree / "token.js").write_text("export class Token {}\n", encoding="utf-8")
    assert modelled_languages(str(tree)) == ("JavaScript/TypeScript",)
    coverage = assess_coverage(str(tree), "solidity")
    assert coverage.blocked, "no surface scanner ran, so coverage is still not FULL"
    reason = " ".join(coverage.reasons)
    assert "the engine models it" in reason
    assert "js_ts_synth" in reason
    assert "pursue" in reason


# --------------------------------------------------------------------------- #
# The derivable set is one declaration, enforced in both directions
# --------------------------------------------------------------------------- #
def test_the_derivable_families_are_exactly_the_source_seam_derivers():
    """`DERIVABLE_FAMILIES` and `source_model.DERIVERS` cannot drift apart.

    `has_model()` routes a tree to `derive_model_target`, so a family the registry
    calls derivable but the seam cannot build would make a run promise a model it
    then refuses. Both directions are checked, so neither side can add a family
    alone.
    """
    from blackheart.ingest.source_model import DERIVERS

    assert set(languages.DERIVABLE_FAMILIES) == set(DERIVERS)


def test_every_executable_language_derives_from_its_own_tree():
    """Go was the last language whose model lived behind another command.

    ``cosmos from-go`` maps a tree's handlers onto a *reference* accounting model,
    so ``hunt --source`` refused a Go tree. The ledger dialect now derives a model
    from the struct's own accounting, so every EXECUTABLE language reaches
    ``derive_model_target`` and none is routed elsewhere.
    """
    from blackheart.ingest.source_model import DERIVERS

    assert languages.models_for("Go") == ("cosmos", "ledger")
    assert languages.has_model("Go")
    assert languages.model_via("Go").startswith("blackheart hunt --source")
    for name in languages.MODELS:
        entry = languages.get(name)
        if entry.tier != languages.TIER_EXECUTABLE:
            continue
        assert any(family in DERIVERS for family in entry.models), name
    # TON: the seam derives the accounting model (ledger); ton hunt is the
    # authorization surface, still named on the entry.
    assert languages.models_for("TON FunC/Tact") == ("ton-derive", "ledger")
    assert languages.has_model("TON FunC/Tact")
    assert "ton hunt" in languages.model_via("TON FunC/Tact")


def test_every_language_that_claims_derivability_names_a_real_module():
    import importlib

    for name in languages.MODELS:
        if not languages.derivable(name):
            continue
        module = languages.MODEL_MODULES.get(name, "")
        assert module, f"{name} claims derivability with no model module"
        importlib.import_module(module)


def test_the_table_names_the_command_for_a_model_the_seam_cannot_build():
    """The rendered table never promises a derivation the seam refuses."""
    rendered = languages.render_markdown()
    for name in ("Go", "TON FunC/Tact"):
        if languages.derivable(name):
            continue
        command = languages.model_via(name)
        assert command, f"{name} has a model but no command named"
        row = next(line for line in rendered.splitlines() if line.startswith(f"| {name} |"))
        assert command in row, row
