"""End-to-end proof of the auto-activated adversarial research campaign.

This is the mission's acceptance bar. It demonstrates, on real fixtures and with
real execution (not mocks):

  * modelling a codebase, then *automatic* activation (the campaign derives the
    levers from the target itself -- no class selection);
  * ORIGINAL hypotheses from the target's own structure, with no historical
    signature;
  * real controlled experiments (a bounded search that reproduces a witness);
  * a deliberately vulnerable fixture is detected and reproduced;
  * a hypothesis the guarded twin *also* breaks is rejected, not reported;
  * the five-class novelty verdict;
  * persistence, and a follow-up run that skips an exhausted (disproven) idea;
  * graceful operation with no optional tools or model providers, and a BLIND
    target reported as blind rather than clean.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.models import InvestigationStatus, ResearchRecord
from blackheart.research import ResearchMemory
from blackheart.research.campaign import (
    NoveltyClass,
    classify_novelty,
    run_campaign,
    screen_known,
    should_skip,
)

FIXTURE = "tests/fixtures/share_issuance/VulnerableVault.sol"
CONTROL = "tests/fixtures/share_issuance/GuardedVault.sol"


# --------------------------------------------------------------------------- #
# The five-class novelty verdict (deterministic, no model)
# --------------------------------------------------------------------------- #
def test_classify_novelty_maps_the_five_classes():
    kw = dict(reproduced=True, corpus_available=True,
              known_match=False, related_match=False)
    assert classify_novelty(verified=True, **kw) is NoveltyClass.NOVEL_VERIFIED
    assert classify_novelty(verified=False, **kw) is NoveltyClass.NOVEL_HYPOTHESIS
    assert classify_novelty(reproduced=True, corpus_available=True,
                            known_match=True, related_match=False,
                            verified=True) is NoveltyClass.KNOWN
    assert classify_novelty(reproduced=True, corpus_available=True,
                            known_match=False, related_match=True,
                            verified=True) is NoveltyClass.VARIANT
    # No corpus -> novelty can never be claimed, whatever the verification.
    assert classify_novelty(reproduced=True, corpus_available=False,
                            known_match=False, related_match=False,
                            verified=True) is NoveltyClass.UNRESOLVED
    # Not a finding -> no novelty class at all.
    assert classify_novelty(reproduced=False, corpus_available=True,
                            known_match=False, related_match=False,
                            verified=False) is None


def test_screen_known_never_matches_a_one_token_entry():
    """A single shared word excludes nothing -- the repo's own honesty rule."""
    assert screen_known("attacker drains the vault", ["vault"]) == (False, False, "")
    known, related, eid = screen_known(
        "attacker can take value it is not entitled to with no capital of its own",
        [{"id": "KI-1", "text":
          "attacker can take value it is not entitled to with no capital of its own"}])
    assert known and eid == "KI-1"


def test_should_skip_only_skips_a_disproven_hypothesis(tmp_path: Path):
    mem = ResearchMemory(tmp_path / "mem")
    mem.save(ResearchRecord(
        record_id="rc-1", target="T", vulnerability_class="money",
        hypothesis="the claim held", status=InvestigationStatus.DISPROVEN.value))
    assert should_skip(mem, "T", "money", "HELD")
    # A FALSIFIED verdict is new evidence: it is not skipped even if disproven before.
    assert not should_skip(mem, "T", "money", "FALSIFIED")
    assert not should_skip(mem, "T", "authority", "HELD")


# --------------------------------------------------------------------------- #
# The full campaign: model -> activate -> hypothesise -> experiment -> verify
# --------------------------------------------------------------------------- #
def test_campaign_models_activates_and_reproduces(tmp_path: Path):
    """Points 1-5, 7, 9, 10, 11: one call models then researches, no class choice."""
    result = run_campaign(
        FIXTURE, contract="VulnerableVault", depth=4, budget=60_000,
        control=CONTROL, known_corpus=["oracle manipulation", "rounding precision"],
        research_root=str(tmp_path / "mem"))

    # (2) modelling, (3) automatic activation: hypotheses derived from the target.
    assert result.modelled
    assert result.status == "FALSIFIED"
    assert len(result.hypotheses) >= 2
    # (4) original hypotheses across several levers -- no historical signature.
    levers = {h.lever for h in result.hypotheses}
    assert {"money", "state"} <= levers, levers
    # (5, 7) a real reproduced witness with a sequence and a priced impact.
    assert result.findings, "no finding was reproduced"
    money = next(h for h in result.findings if h.lever == "money")
    assert money.sequence, "the finding carries no reproduction sequence"
    assert money.impact and money.value_moved > 0
    # (adversarial control) the guarded twin does NOT break the same lever.
    assert money.control == "CONFIRMED_BY_CONTROL"
    assert money.novelty == NoveltyClass.NOVEL_VERIFIED.value
    # (9) cross-component / cross-function: an information lever reasons across
    # a scalar read where value is decided and written elsewhere.
    assert any(h.lever == "information" for h in result.hypotheses)
    # (10) persistence: every outcome is written to the research memory.
    assert result.persisted >= 1
    memory = ResearchMemory(tmp_path / "mem")
    assert memory.all(), "nothing was persisted"
    confirmed = memory.by_status(InvestigationStatus.CONFIRMED)
    assert any(r.vulnerability_class == "money" for r in confirmed)


def test_campaign_rejects_a_control_that_also_breaks(tmp_path: Path):
    """Point 8: a finding the control also reproduces is rejected, not reported."""
    result = run_campaign(
        FIXTURE, contract="VulnerableVault", depth=4, budget=60_000,
        control=FIXTURE,          # the vulnerable contract as its own "control"
        known_corpus=["oracle manipulation"], persist=False)
    rejected = [h for h in result.hypotheses
                if h.verdict == "FALSIFIED" and h.control == "CONTROL_ALSO_VULNERABLE"]
    assert rejected, "the self-control should have rejected the finding"
    assert not result.findings               # nothing is reported as a finding
    assert not result.novelty                # and no novelty is claimed


def test_campaign_is_blind_on_a_prose_tree_not_clean(tmp_path: Path):
    """Point 11: no executable model -> BLIND, never a clean result."""
    (tmp_path / "prose.sol").write_text(
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.19;\n"
        "// a description of a protocol with no executable body\n")
    result = run_campaign(str(tmp_path), persist=False)
    assert not result.modelled
    assert result.status == "BLIND"
    assert not result.findings
    assert "blind" in (result.note or "").lower() or result.blind_spots


def test_campaign_needs_no_provider_or_external_tool(tmp_path: Path, monkeypatch):
    """The modelling + falsification path is tool- and provider-free."""
    for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    result = run_campaign(FIXTURE, contract="VulnerableVault", depth=4,
                          budget=60_000, persist=False)
    assert result.modelled                    # no provider was needed to model
    assert result.findings                    # and none to falsify


# --------------------------------------------------------------------------- #
# Universality: the campaign reaches the whole engine set and stays honest
# --------------------------------------------------------------------------- #
def test_the_campaign_composes_manipulation_ideation_on_a_solidity_tree():
    """The manipulation catalog is a lead layer inside the campaign, not beside it."""
    r = run_campaign(FIXTURE, contract="VulnerableVault", depth=3, budget=20000,
                     persist=False)
    m = r.manipulation
    assert m, "the manipulation phase must always report a status"
    assert m["status"] in {"LEADS", "NO_LEADS", "MODEL_ONLY", "ERROR"}, m
    if m["status"] in {"LEADS", "NO_LEADS"}:
        # surface_leads is the sum across the matched surfaces; the total also
        # carries the universal model-level ideation.
        assert m["surface_leads"] == sum(len(t["leads"]) for t in m["targets"])
        assert m["chains"] == sum(len(t["chains"]) for t in m["targets"])
        assert m["leads"] == m["surface_leads"] + len(m["model_leads"])


def test_the_campaign_is_universal_a_typescript_tree_models_and_hypothesises():
    """The same campaign runs on a non-Solidity model; surface-only phases say so."""
    import tempfile

    d = Path(tempfile.mkdtemp())
    (d / "Token.ts").write_text(
        "export class Token {\n"
        "  constructor() { this.balances = {}; this.total = 0; }\n"
        "  transfer(from, to, amount) { this.balances[to] += amount; }\n"
        "}\n")
    r = run_campaign(str(d), depth=3, budget=20000, persist=False)
    assert r.modelled and r.language == "typescript"
    # Original hypotheses are derived from the target itself, across levers.
    assert r.hypotheses
    assert len({h.lever for h in r.hypotheses}) >= 2
    # The surface catalog needs names, but the universal model-level ideation
    # still ran on the target's own invariants -- MODEL_ONLY, never "clean".
    assert r.manipulation["status"] == "MODEL_ONLY"
    assert r.manipulation["model_leads"]
    assert all(lead["source"] == "model" for lead in r.manipulation["model_leads"])


def test_screen_known_requires_class_agreement():
    """A same-wording entry in a different class is not the same issue."""
    entry = {"id": "K1", "title": "rounding down in a share conversion",
             "class": "money"}
    claim = "rounding down in a share conversion"
    known, _related, matched = screen_known(claim, [entry], lever="money")
    assert known and matched == "K1"
    # Same wording, different vulnerability class -> not KNOWN.
    known2, _r2, _m2 = screen_known(claim, [entry], lever="authority")
    assert not known2
    # An entry that declares no class still matches on wording (unchanged).
    known3, _r3, _m3 = screen_known(claim, [{"id": "K2", "title": claim}],
                                    lever="authority")
    assert known3
