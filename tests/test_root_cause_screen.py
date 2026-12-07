"""The root-cause pre-screen: structure decides, not shared words.

The token matcher is deliberately generous. The root-cause screen is the precise
layer on top: ``KNOWN`` needs the same class plus the same component or invariant,
a shared component alone is ``POSSIBLY_KNOWN``, and an empty corpus or signature
is ``UNVERIFIED`` -- never ``NOVEL``.
"""

import json
from types import SimpleNamespace

from blackheart.bounty.known_gate import apply_known_issues
from blackheart.cli import main
from blackheart.program_intel.known import (
    KnownIssue,
    KnownIssueCorpus,
    Verdict,
    invariant_family,
    root_cause_signature,
)


def _corpus(*texts):
    return KnownIssueCorpus(program="p", issues=[KnownIssue(text=t) for t in texts])


def test_empty_corpus_is_unverified_never_novel():
    match = _corpus().match_root_cause(
        root_cause_signature("", category="reentrancy", component="Vault"))
    assert match.verdict is Verdict.UNVERIFIED


def test_empty_signature_is_unverified():
    corpus = _corpus("Reentrancy in Vault.withdraw drains funds")
    assert corpus.match_root_cause(root_cause_signature("")).verdict is Verdict.UNVERIFIED


def test_same_class_and_component_is_known():
    corpus = _corpus("Reentrancy in VulnerableBank.withdraw lets an attacker drain funds")
    match = corpus.match_root_cause(
        root_cause_signature("", category="reentrancy", component="VulnerableBank"))
    assert match.verdict is Verdict.KNOWN
    assert "same class and component" in match.reason


def test_same_class_different_component_is_only_possibly_known():
    corpus = _corpus("Reentrancy in VulnerableBank.withdraw drains funds")
    match = corpus.match_root_cause(
        root_cause_signature("", category="reentrancy", component="OtherBank"))
    assert match.verdict is Verdict.POSSIBLY_KNOWN


def test_a_shared_component_alone_is_not_known():
    corpus = _corpus("Reentrancy in withdraw drains funds")
    match = corpus.match_root_cause(
        root_cause_signature("", category="oracle-manipulation", component="withdraw"))
    assert match.verdict is Verdict.POSSIBLY_KNOWN
    assert match.verdict is not Verdict.KNOWN


def test_same_component_and_invariant_is_known_without_a_category():
    corpus = _corpus("VulnerableBank solvency: assets do not cover liabilities")
    match = corpus.match_root_cause(
        root_cause_signature("", component="VulnerableBank", invariant="solvency"))
    assert match.verdict is Verdict.KNOWN


def test_invariant_family_and_signature_normalisation():
    assert invariant_family("Vault:solvency:balanceOf-Token") == "solvency"
    assert invariant_family("authorization:owner") == "authorization"
    assert invariant_family("nothing relevant here") == ""
    signature = root_cause_signature("", category="Re-entrancy",
                                     component="ingest:VulnerableBank.sol")
    assert signature.category == "reentrancy"
    assert signature.component == "vulnerablebank"


def test_known_gate_prefers_the_structured_screen():
    record = SimpleNamespace(
        candidate_id="C-1", component="VulnerableBank", target="",
        vulnerability_class="reentrancy", root_cause="reentrancy in withdraw",
        demonstrated_impact="", required_impact="", known_or_fixed=False,
        duplicate_check="",
    )
    match = apply_known_issues(
        record, _corpus("Reentrancy in VulnerableBank.withdraw drains funds"))
    assert match.verdict is Verdict.KNOWN
    assert record.known_or_fixed is True


def test_known_gate_does_not_exclude_on_a_shared_component():
    record = SimpleNamespace(
        candidate_id="C-2", component="VulnerableBank", target="",
        vulnerability_class="oracle-manipulation",
        root_cause="spot price read directly from reserves",
        demonstrated_impact="", required_impact="", known_or_fixed=False,
        duplicate_check="",
    )
    match = apply_known_issues(
        record, _corpus("Reentrancy in VulnerableBank.withdraw drains funds"))
    assert match.verdict is Verdict.POSSIBLY_KNOWN
    assert record.known_or_fixed is False
    assert "possible known issue" in record.duplicate_check


def test_known_gate_falls_back_to_tokens_without_structured_fields():
    record = SimpleNamespace(
        candidate_id="username enumeration on the login page", component="", target="",
        vulnerability_class="", root_cause="", demonstrated_impact="",
        required_impact="", known_or_fixed=False, duplicate_check="",
    )
    match = apply_known_issues(
        record, _corpus("username enumeration on the login page"))
    assert match.verdict is Verdict.KNOWN
    assert record.known_or_fixed is True


def test_a_same_class_phrase_match_upgrades_possibly_known():
    record = SimpleNamespace(
        candidate_id="C-3", component="app.acme.test", target="acme",
        vulnerability_class="rate-limit",
        root_cause="no rate limit on the login endpoint",
        demonstrated_impact="", required_impact="", known_or_fixed=False,
        duplicate_check="",
    )
    match = apply_known_issues(record, _corpus("rate limit on the login endpoint"))
    assert match.verdict is Verdict.KNOWN
    assert record.known_or_fixed is True


def test_a_phrase_match_in_a_different_class_does_not_upgrade():
    record = SimpleNamespace(
        candidate_id="C-4", component="app.acme.test", target="acme",
        vulnerability_class="sqli",
        root_cause="rate limit on the login endpoint",
        demonstrated_impact="", required_impact="", known_or_fixed=False,
        duplicate_check="",
    )
    match = apply_known_issues(record, _corpus("rate limit on the login endpoint"))
    assert match.verdict is not Verdict.KNOWN
    assert record.known_or_fixed is False


def test_cli_root_cause_check_exit_codes(tmp_path, capsys):
    path = tmp_path / "corpus.json"
    _corpus("Reentrancy in VulnerableBank.withdraw drains funds").save(path)

    hit = main(["known-issues", "--corpus", str(path), "check", "--text", "reentrancy",
                "--root-cause", "--category", "reentrancy",
                "--component", "VulnerableBank", "--json"])
    assert hit == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "KNOWN"

    miss = main(["known-issues", "--corpus", str(path), "check", "--text", "reentrancy",
                 "--root-cause", "--category", "reentrancy",
                 "--component", "OtherBank", "--json"])
    assert miss == 1  # POSSIBLY_KNOWN is still worth a human read

    novel = main(["known-issues", "--corpus", str(path), "check", "--text", "rounding",
                  "--root-cause", "--category", "rounding-precision",
                  "--component", "OtherBank", "--json"])
    assert novel == 0
