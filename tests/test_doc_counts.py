"""The counts the guides restate are pinned to the registries that own them.

A number in a document is a claim, and `blackheart ground` can only check the
*paths* a document cites -- not whether "31 languages" is still true. The
registers below are the source of truth, so a document that restates a count is
pinned here: adding a language, a scan rule or an attack class fails this test
until the prose is regenerated, and the failure message says which line.
"""

from __future__ import annotations

import re
from pathlib import Path

from blackheart import languages, taxonomy
from blackheart.objectives import _OBJECTIVE_CATALOG
from blackheart.scan import packs

ROOT = Path(__file__).resolve().parent.parent


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _numbers(pattern: str, text: str, where: str) -> tuple[int, ...]:
    match = re.search(pattern, text, re.S)
    assert match, f"{where}: the sentence this test pins is gone; update the pattern with the doc"
    return tuple(int(group) for group in match.groups())


def _bullet_names(text: str, label: str) -> list[str]:
    """The names in ``- **<label>:** a, b, c`` with annotations and wrapping removed."""
    match = re.search(rf"- \*\*{label}:\*\* (.*?)(?=\n- \*\*|\n\n|\Z)", text, re.S)
    assert match, f"the '{label}' bullet is missing from docs/LANGUAGES.md"
    body = re.sub(r"\([^)]*\)", "", match.group(1))
    body = re.sub(r"\s+", " ", body.replace("**", ""))
    if body.strip().lower().startswith("none"):
        return []
    names = [name.strip(" .*") for name in body.split(",")]
    return [name for name in names if name and name.lower() != "none"]


def test_the_language_counts_in_the_docs_match_the_registry() -> None:
    counts = languages.counts()

    doc = _numbers(
        r"Current counts \(verified [\d-]+\): \*\*(\d+) languages\*\* \((\d+) code \+ (\d+)\s+infrastructure\)"
        r" — \*\*(\d+) executable\*\*, \*\*(\d+) repro-only\*\*, \*\*(\d+) leads only\*\*, \*\*(\d+)\s+infrastructure\*\*",
        _text("docs/LANGUAGES.md"),
        "docs/LANGUAGES.md",
    )
    assert doc == (
        counts["total"], counts["code"], counts["infra"],
        counts["EXECUTABLE"], counts["REPRO_ONLY"], counts["LEADS_ONLY"], counts["INFRA"],
    ), f"docs/LANGUAGES.md counts {doc} disagree with the registry {counts}"

    guide = _numbers(
        r"\*\*(\d+) languages\*\* \((\d+) code \+ (\d+) infra\) — (\d+) executable,"
        r" (\d+) repro-only, (\d+) leads\s+only, (\d+) infra",
        _text("AGENTS.md"),
        "AGENTS.md",
    )
    assert guide == (
        counts["total"], counts["code"], counts["infra"],
        counts["EXECUTABLE"], counts["REPRO_ONLY"], counts["LEADS_ONLY"], counts["INFRA"],
    ), f"AGENTS.md counts {guide} disagree with the registry {counts}"


def test_the_tier_lists_in_the_language_doc_match_the_registry() -> None:
    doc = _text("docs/LANGUAGES.md")
    for label, tier in (
        ("Executable", "EXECUTABLE"),
        ("Repro-only", "REPRO_ONLY"),
        ("Leads only", "LEADS_ONLY"),
        ("Infrastructure", "INFRA"),
    ):
        named = _bullet_names(doc, label)
        live = [entry.name for entry in languages.with_tier(tier)]
        assert [name.lower() for name in named] == [name.lower() for name in live], (
            f"docs/LANGUAGES.md lists {named} as {label}; the registry has {live}"
        )


def test_the_scan_counts_in_the_docs_match_the_packs() -> None:
    total_rules = len(packs.all_rules())
    solidity_rules = len(packs.RULES["Solidity"])
    pack_languages = len([name for name in packs.RULES if name != "Generic"])

    scan = _text("docs/SCAN.md")
    (named_languages,) = _numbers(
        r"## Packs \((\d+) languages \+ Generic\)", scan, "docs/SCAN.md"
    )
    assert named_languages == pack_languages, (
        f"docs/SCAN.md names {named_languages} pack languages; scan.packs has {pack_languages}"
    )
    (named_solidity,) = _numbers(
        r"Solidity pack carries (\d+) rules", scan, "docs/SCAN.md"
    )
    assert named_solidity == solidity_rules, (
        f"docs/SCAN.md says the Solidity pack carries {named_solidity}; "
        f"scan.packs.RULES['Solidity'] has {solidity_rules}"
    )
    (named_total,) = _numbers(r"whole pack is (\d+) rules", scan, "docs/SCAN.md")
    assert named_total == total_rules, (
        f"docs/SCAN.md says the pack is {named_total} rules; scan.packs has {total_rules}"
    )

    guide = _text("AGENTS.md")
    (guide_total,) = _numbers(r"(\d+) rules in total", guide, "AGENTS.md")
    (guide_solidity,) = _numbers(r"carries (\d+) and names", guide, "AGENTS.md")
    assert (guide_total, guide_solidity) == (total_rules, solidity_rules), (
        f"AGENTS.md states {guide_total} rules / {guide_solidity} Solidity; "
        f"scan.packs has {total_rules} / {solidity_rules}"
    )
    (guide_languages,) = _numbers(r"— (\d+) languages\) plus a generic", guide, "AGENTS.md")
    assert guide_languages == pack_languages, (
        f"AGENTS.md names {guide_languages} pack languages; scan.packs has {pack_languages}"
    )


def test_the_taxonomy_counts_in_the_docs_match_the_ledger() -> None:
    counts = taxonomy.counts()

    doc = _numbers(
        r"Current state \([\d-]+\): \*\*(\d+) classes — (\d+) modelled, (\d+) lead only,"
        r" (\d+) named\s+gaps, (\d+) out of scope",
        _text("docs/TAXONOMY.md"),
        "docs/TAXONOMY.md",
    )
    assert doc == (
        counts["total"], counts["MODELLED"], counts["LEAD"],
        counts["NAMED_GAP"], counts["OUT_OF_SCOPE"],
    ), f"docs/TAXONOMY.md counts {doc} disagree with the ledger {counts}"

    guide = _numbers(
        r"(\d+) attack classes across nine sections \(\*\*(\d+)\s+modelled, (\d+) lead,"
        r" (\d+) named gaps, (\d+) out of scope\*\*\)",
        _text("AGENTS.md"),
        "AGENTS.md",
    )
    assert guide == (
        counts["total"], counts["MODELLED"], counts["LEAD"],
        counts["NAMED_GAP"], counts["OUT_OF_SCOPE"],
    ), f"AGENTS.md counts {guide} disagree with the ledger {counts}"


def test_the_objective_count_in_the_readme_matches_the_catalogue() -> None:
    total = len(_OBJECTIVE_CATALOG)
    (named,) = _numbers(
        r"Attacker objective engine \((\d+) objective categor", _text("README.md"), "README.md"
    )
    assert named == total, (
        f"README.md says the objective engine has {named} categories; "
        f"objectives._OBJECTIVE_CATALOG has {total}"
    )


def test_the_descriptor_report_counts_the_languages_from_the_registry() -> None:
    total = languages.counts()["total"]
    (named,) = _numbers(
        r"`languages\.py` claims (\d+) languages",
        _text("docs/universal/UNIVERSAL_TECHNOLOGY_DISCOVERY.md"),
        "docs/universal/UNIVERSAL_TECHNOLOGY_DISCOVERY.md",
    )
    assert named == total, (
        f"the descriptor report says languages.py claims {named}; the registry has {total}"
    )


def test_the_capability_statement_counts_the_categories_from_the_catalogue() -> None:
    total = len(_OBJECTIVE_CATALOG)
    (named,) = _numbers(
        r"model (\d+) of \d+ objective categories", _text("AGENTS.md"), "AGENTS.md"
    )
    assert named == total, (
        f"AGENTS.md says the engine models {named} of the objective categories; "
        f"objectives._OBJECTIVE_CATALOG has {total}"
    )
