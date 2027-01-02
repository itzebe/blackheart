"""Attack what a project says about itself.

A protocol that survived an audit is a survivor of other people's assumptions, so
what is left is often a claim that is false rather than a shape nobody scanned
for. These tests pin the three properties that make the layer worth anything: a
claim is mined only when it states something falsifiable, the instrument is
chosen from what the tree actually has, and a false claim is broken with evidence
while its guarded twin is not.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.claims import CLAIM_KINDS, Claim, adapt, audit, extract_claims, render

FIXTURES = Path("tests/fixtures/claimed_safe")


# --------------------------------------------------------------------------- #
# Mining: a claim is a statement that something cannot happen
# --------------------------------------------------------------------------- #

def test_a_natspec_claim_is_mined_with_its_evidence():
    claims = extract_claims(FIXTURES / "ClaimedVault.sol")
    assert claims, "the fixture states its safety in NatSpec"
    claim = next(c for c in claims if "only the owner" in c.text)
    assert claim.kind == "AUTHORIZATION"
    assert claim.file.endswith("ClaimedVault.sol")
    assert claim.line == 4
    assert "only the owner" in claim.quote


def test_a_description_is_not_a_claim():
    """A sentence with no modal asserts nothing, so it cannot be falsified."""
    claims = extract_claims(FIXTURES / "ClaimedVault.sol")
    assert all(any(modal in c.text.casefold() for modal in
                   ("only", "safe", "cannot", "never", "checked", "always",
                    "must", "assume", "will not"))
               for c in claims), [c.text for c in claims]


def test_the_kind_is_the_shape_of_the_statement():
    from blackheart.claims.extract import _kind_of

    assert _kind_of("only the owner can move funds")[0] == "AUTHORIZATION"
    assert _kind_of("the total supply can never exceed the backing")[0] == "SUPPLY"
    assert _kind_of("the price cannot be moved in one transaction")[0] == "ORACLE"
    assert _kind_of("the conversion always rounds in our favour")[0] == "ROUNDING"
    assert _kind_of("re-entering cannot change the outcome")[0] == "NO_REENTRANCY"
    assert _kind_of("the bananas are yellow")[0] == "UNCLASSIFIED"


def test_every_kind_is_named():
    from blackheart.claims.extract import _kind_of

    assert _kind_of("only the owner can move funds")[0] in CLAIM_KINDS


# --------------------------------------------------------------------------- #
# Adaptation: the instrument comes from the tree, not from a fixed pipeline
# --------------------------------------------------------------------------- #

def test_the_instrument_is_chosen_from_what_the_tree_has():
    claims = extract_claims(FIXTURES / "ClaimedVault.sol")
    models, stack, _notes = __import__(
        "blackheart.claims.falsify", fromlist=["_models"])._models(FIXTURES / "ClaimedVault.sol")
    instruments = adapt(next(c for c in claims if c.kind == "AUTHORIZATION"),
                        models=models, stack=stack)
    names = [i.name for i in instruments]
    assert "custody" in names
    assert any(name.startswith("scan:") for name in names)


def test_a_claim_no_instrument_expresses_is_untestable_not_clean():
    claim = Claim(text="the bananas are yellow and safe", file="x.sol", line=1,
                  kind="UNCLASSIFIED")
    instruments = adapt(claim, models={}, stack=())
    assert instruments, "a claim always yields an instrument decision"
    assert all(not i.available for i in instruments)
    assert all(i.reason for i in instruments if not i.available)


# --------------------------------------------------------------------------- #
# Falsification: the false claim breaks, the true one holds
# --------------------------------------------------------------------------- #

def test_the_false_claim_is_broken_with_evidence_naming_the_payout():
    result = audit(FIXTURES / "ClaimedVault.sol")
    broken = result.broken
    assert broken, render(result)
    assert any("sweep" in item for verdict in broken for item in verdict.evidence)
    assert all(verdict.instrument for verdict in broken)


def test_the_guarded_twin_holds_the_same_claims():
    """The control is the whole claim: identical comments, one guard different."""
    result = audit(FIXTURES / "HonestVault.sol")
    assert not result.broken, render(result)
    assert result.verdicts
    assert all(v.verdict in {"HOLDS_IN_BOUND", "UNTESTABLE", "SUSPECT"}
               for v in result.verdicts)


def test_a_bounded_negative_never_reads_as_a_clean_protocol():
    result = audit(FIXTURES / "HonestVault.sol")
    clean, reason = result.clean
    assert clean is False
    assert "bounded negative" in reason


def test_a_tree_that_states_nothing_says_so():
    result = audit("tests/fixtures/solvency/VulnerableBank.sol")
    text = render(result)
    assert "no claim found" in text or result.verdicts
    if not result.claims:
        assert "not a clean tree" in text


def test_the_report_names_the_bound_for_every_negative():
    result = audit(FIXTURES / "HonestVault.sol")
    text = render(result)
    assert "HOLDS_IN_BOUND" in text
    assert "bound:" in text


def test_a_static_rule_finding_nothing_is_not_a_bounded_negative():
    """Only an executable instrument can hold a claim. A quiet rule pack cannot."""
    from blackheart.claims.falsify import EXECUTABLE

    assert EXECUTABLE == ("custody",)
    # A claim the model cannot reach and only a rule pack looks at is NO_LEAD,
    # never HOLDS_IN_BOUND: the rules being silent says nothing about the claim.
    claim = Claim(text="the oracle price cannot be moved", file="x.sol", line=1,
                  kind="ORACLE", subject=("price", "oracle"))
    instruments = adapt(claim, models={}, stack=())
    assert instruments and all(not i.name in EXECUTABLE for i in instruments)


def test_a_rounding_claim_is_broken_by_the_direction_it_states():
    """The claim says "rounds down"; the code rounds up. That is the witness."""
    report = audit(FIXTURES / "RoundingVault.sol")
    broken = [v for v in report.verdicts if v.verdict == "BROKEN"]
    assert broken, render(report)
    assert "math" in broken[0].instrument
    assert "convertToShares" in " ".join(broken[0].evidence)


def test_a_rounding_claim_that_holds_is_not_accused():
    report = audit(FIXTURES / "HonestRoundingVault.sol")
    assert [v.verdict for v in report.verdicts] == ["HOLDS_IN_BOUND"]


def test_the_library_call_is_the_division_it_performs():
    """``Math.mulDivRoundingUp`` is a ceiling, and the claim says it floors."""
    report = audit(FIXTURES / "MulDivVault.sol")
    broken = [v for v in report.verdicts if v.verdict == "BROKEN"]
    assert broken, render(report)
    assert "convertToShares" in " ".join(broken[0].evidence)
    # ... and the honest spelling of the same claim is not accused.
    honest = audit(FIXTURES / "HonestMulDivVault.sol")
    assert [v.verdict for v in honest.verdicts] == ["HOLDS_IN_BOUND"]


def test_a_library_helper_is_not_the_contract_that_published_the_claim():
    """Judging ``Math.mulDivRoundingUp`` against the vault's claim is a false hit.

    The library's ceiling is not the protocol's conversion, so the audit must
    never report the helper as the broken claim -- measured as a false positive
    on the honest twin before the candidate set was restricted.
    """
    for name in ("MulDivVault.sol", "HonestMulDivVault.sol"):
        report = audit(FIXTURES / name)
        for verdict in report.verdicts:
            assert "Math.mulDivRoundingUp(a=" not in " ".join(verdict.evidence)


def test_a_manipulation_claim_is_broken_by_the_priced_venue_model():
    """"The share price cannot be moved in one transaction" is a sequence claim.

    The priced venue model composes the canonical attack and prices it; a control
    that survives it is what turns the price into a contradiction of the claim.
    """
    report = audit(FIXTURES / "DonationVault.sol",
                   control=FIXTURES / "HonestDonationVault.sol")
    broken = [v for v in report.verdicts if v.verdict == "BROKEN"]
    assert broken, render(report)
    assert "manipulation" in broken[0].instrument
    evidence = " ".join(broken[0].evidence)
    assert "first-depositor-donation" in evidence
    assert "10000000000000000000" in evidence


def test_the_same_claim_defended_is_not_accused():
    report = audit(FIXTURES / "HonestDonationVault.sol",
                   control=FIXTURES / "HonestDonationVault.sol")
    assert [v.verdict for v in report.verdicts] == ["HOLDS_IN_BOUND"]


def test_a_priced_lead_without_a_control_is_a_suspect_never_a_broken_claim():
    """A price with nothing to discriminate it is a lead, and the verdict says so."""
    report = audit(FIXTURES / "DonationVault.sol")
    verdict = report.verdicts[0]
    assert verdict.verdict == "SUSPECT", render(report)
    assert "no control" in verdict.reason


def test_a_tree_with_no_venue_names_the_venue_model_s_reason():
    """An unmodelled venue is not a held claim; the bound says why, in its words."""
    report = audit(FIXTURES / "PriceConsumer.sol")
    oracle = [v for v in report.verdicts if v.claim.kind == "ORACLE"]
    assert oracle, render(report)
    assert oracle[0].verdict == "NO_LEAD"
    assert "no venue class matched" in oracle[0].bound


def test_an_ordering_claim_is_broken_by_a_commutativity_divergence():
    """"The order of deposits does not matter" is falsified without an invariant.

    Two equal deposits by two actors, run in both orders: the first-mover bonus
    gives one actor 100 more shares and the other 100 fewer, which is the claim
    contradicted by a measured pair of runs.
    """
    report = audit(FIXTURES / "OrderClaimVault.sol")
    verdict = report.verdicts[0]
    assert verdict.verdict == "BROKEN", render(report)
    assert "metamorphic" in verdict.instrument
    evidence = " ".join(verdict.evidence)
    assert "commutativity" in evidence
    assert "loses 100" in evidence


def test_an_ordering_claim_that_holds_is_not_accused():
    report = audit(FIXTURES / "HonestOrderVault.sol")
    assert [v.verdict for v in report.verdicts] == ["HOLDS_IN_BOUND"], render(report)


def test_the_canonical_phrasing_of_an_independence_claim_is_mined():
    """A claim worded "does not depend on" is a claim; the miner must see it."""
    claims = extract_claims(FIXTURES / "OrderClaimVault.sol")
    assert [c.kind for c in claims] == ["ORDERING"]
    assert "does not matter" in claims[0].text


def test_a_capital_claim_is_tested_by_funding_the_actor():
    """An attacker with no capital is the assumption the flash primitive removes.

    The token model carries a per-actor balance, so the bundle search really runs
    (79k bundles here) and its answer is a bounded miss with the bound printed --
    never a proof that the claim holds.
    """
    report = audit(FIXTURES.parent / "solvency/Solvency.sol",
                   docs=[FIXTURES / "SECURITY.md"], contract="SolvencyToken")
    verdict = report.verdicts[0]
    assert verdict.verdict == "HOLDS_IN_BOUND", render(report)
    bound = verdict.bound
    assert "flash:" in bound and "bundle(s)" in bound
    assert "bounded miss" in bound


def test_a_capital_claim_the_model_cannot_fund_names_why():
    """A model with no per-actor asset family is UNMODELLED, not immune."""
    report = audit(FIXTURES.parent / "solvency/Solvency.sol",
                   docs=[FIXTURES / "SECURITY.md"], contract="VulnerableBank")
    verdict = report.verdicts[0]
    assert verdict.verdict == "NO_LEAD", render(report)
    assert "no per-actor asset family" in verdict.bound


def test_a_document_claim_on_a_multi_contract_tree_names_the_contract_it_needs():
    """The audit refuses to guess which contract a document's claim is about."""
    report = audit(FIXTURES.parent / "solvency/Solvency.sol",
                   docs=[FIXTURES / "SECURITY.md"])
    verdict = report.verdicts[0]
    assert verdict.verdict == "NO_LEAD", render(report)
    assert "name the contract the claim is about" in verdict.bound


def test_the_family_test_reads_the_identifier_the_spec_actually_carries():
    """`InvariantSpec.inv_id`, not `.id`.

    Reading `.id` raised inside the tolerance `except` for every model, so the
    certifier instrument was never selected for any claim and the report said
    "only static rules could look at this claim" over claims it could have tested.
    """
    from blackheart.claims.adapt import _has_family
    from blackheart.claims.falsify import _composition

    target, _note = _composition(FIXTURES.parent / "solvency",
                                 roots=("VulnerableBank",))
    assert _has_family(target, ("solvency",)) == ["solvency"]


def test_a_truncated_certifier_run_is_never_a_clean_claim():
    """A search that stopped at its budget is neither a witness nor a negative."""
    report = audit(FIXTURES.parent / "solvency", docs=[FIXTURES / "BACKING.md"],
                   protocol=True, contract="VulnerableBank", depth=3, budget=40000)
    verdict = report.verdicts[0]
    assert verdict.verdict == "NO_LEAD", render(report)
    assert "TRUNCATED" in verdict.bound
    assert "never a negative" in verdict.bound


def test_a_cross_contract_claim_is_broken_on_the_composition():
    """"The bank holds enough of its token to cover every balance" is a relation
    between two contracts: no single-contract model can express it, and the
    composition breaks it with the three-step witness.
    """
    report = audit(FIXTURES.parent / "solvency", docs=[FIXTURES / "BACKING.md"],
                   protocol=True, contract="VulnerableBank", depth=3, budget=400000)
    verdict = report.verdicts[0]
    assert verdict.verdict == "BROKEN", render(report)
    evidence = " ".join(verdict.evidence)
    assert "VulnerableBank:solvency:balanceOf-SolvencyToken" in evidence
    assert "SolvencyToken.approve(spender=VulnerableBank, amount=1)" in evidence
    assert "VulnerableBank.withdraw(amount=1)" in evidence


def test_a_surface_with_no_operation_is_not_a_truncated_search():
    """An interface beside an implementation cannot break an invariant.

    The certifier calls an empty alphabet non-exhaustive, and on a real tree every
    interface sits beside every implementation -- reading that as a truncation made
    every claim on such a tree unsettled. It is a model with nothing to search.
    """
    from blackheart.claims.falsify import _certify_family
    from blackheart.claims.falsify import _composition

    class Empty:
        name = "Iface"

        def ops(self):
            return []

        def invariants(self):
            return []

    bank, _note = _composition(FIXTURES.parent / "solvency",
                                roots=("VulnerableBank",))
    witnesses, exhaustive, note = _certify_family(
        {"Iface": (Empty(), None), "Bank": (bank, None)}, ("solvency",),
        depth=2, budget=40000)
    assert exhaustive is True, note
    assert "TRUNCATED" not in note
    assert witnesses == []


def test_a_claim_is_synthesised_against_the_tree_and_not_the_file_alone():
    """An inherited guard is part of the model, or nothing derives.

    `_models` used to call `synthesize(surface)` with no registry, so a contract
    whose guard lives in its base derived **no invariant at all** -- measured on a
    real tree: 36 contracts, 22-29 operations each, zero properties, which left no
    certifier instrument able to act on any claim there. With the tree as the
    registry the same contract derives `authorization:fee`.
    """
    from blackheart.claims.falsify import _models

    models, _stack, notes = _models(FIXTURES.parent / "inherited_guard")
    assert "GuardedConfig" in models, notes
    target, _report = models["GuardedConfig"]
    ids = {spec.inv_id for spec in target.invariants()}
    assert "authorization:fee" in ids, ids


def test_a_lead_in_another_file_does_not_make_every_claim_a_suspect():
    """A rule hit points at a claim only when it is in the claim's own file.

    One unguarded `mint` in a tree of 36 contracts made every authorization claim
    SUSPECT -- 86 of them citing a file none of the claims were about. The lead is
    still reported, once, as a tree-level lead.
    """
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "cross_file_lead")
    assert len(result.verdicts) == 1
    only = result.verdicts[0]
    assert only.claim.file.endswith("Other.sol")
    assert only.verdict != "SUSPECT", only.reason
    tree_notes = [n for n in result.notes if "tree-level leads" in n]
    assert tree_notes and "Mint.sol" in tree_notes[0]


def test_a_bound_the_code_does_not_enforce_is_broken_with_a_witness():
    """`minimum` must be non-zero" is falsified by a setter that writes zero.

    The author's claim is the oracle: no twin is needed. The model is asked
    whether any operation writes the value at the boundary the claim names, and
    the witness names the operation and the argument.
    """
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "bounds_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    loose = by_file["LooseConfig.sol"]
    assert loose.claim.kind == "BOUNDS", loose.claim
    assert loose.verdict == "BROKEN", loose.reason
    assert any("setMinimum" in item and "= 0" in item for item in loose.evidence)


def test_a_bound_the_code_enforces_holds_and_names_its_sweep():
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "bounds_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    guarded = by_file["MinimumConfig.sol"]
    assert guarded.verdict == "HOLDS_IN_BOUND", guarded.reason
    assert "swept over" in guarded.bound


def test_a_bound_naming_no_value_the_model_holds_is_not_executed():
    """A claim about a value nobody can locate is not a hold."""
    from blackheart.claims.extract import Claim
    from blackheart.claims.falsify import _bounds_witnesses, _models

    models, _stack, _notes = _models(FIXTURES.parent / "bounds_claim")
    prose = Claim(text="the supply must be non-zero", file="LooseConfig.sol",
                  line=1, kind="BOUNDS", subject=())
    witnesses, executed, note = _bounds_witnesses(prose, models)
    assert witnesses == [] and executed is False
    assert "not executed" in note

    missing = Claim(text="`ghostValue` must be non-zero", file="LooseConfig.sol",
                    line=1, kind="BOUNDS", subject=("ghostValue",))
    witnesses, executed, note = _bounds_witnesses(missing, models)
    assert witnesses == [] and executed is False
    assert "does not hold" in note


def test_a_bound_with_no_named_value_binds_to_the_declaration_it_annotates():
    """`Must be non-zero (zero would brick the contract).` names no value.

    The value is the one the doc block annotates, so the claim is testable
    instead of untestable on the very sentence that states the bound.
    """
    from blackheart.claims.extract import extract_claims

    claims = [c for c in extract_claims(FIXTURES.parent / "bounds_claim")
              if c.kind == "BOUNDS"]
    assert claims
    assert all(c.subject for c in claims), [c.text for c in claims if not c.subject]


def test_a_value_that_only_rises_is_broken_when_something_lowers_it():
    """The author's claim is the oracle: no twin is needed for a direction."""
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "monotone_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    shrinking = by_file["ShrinkingSupply.sol"]
    assert shrinking.claim.kind == "MONOTONE", shrinking.claim
    assert shrinking.verdict == "BROKEN", shrinking.reason
    assert any("burn" in item and "lowers" in item for item in shrinking.evidence)


def test_a_value_that_only_rises_holds_and_the_sweep_moves_it():
    """A sweep that only tried zero would read `-= 0` as "no change"."""
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "monotone_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    growing = by_file["GrowingSupply.sol"]
    assert growing.verdict == "HOLDS_IN_BOUND", growing.reason
    assert "no completed step lowered it" in growing.bound


def test_a_direction_claim_is_scoped_to_the_operation_it_names():
    """`never decremented on sell` is about `sell`, not about every operation.

    A substring test read `mint` out of `totalMinted` and scoped the claim to
    `mint`, so the `burn` that lowers the value was never applied: a false hold on
    the exact claim the instrument exists for. With whole-word scoping the claim
    names `sell`, and its own `burn` does not break it.
    """
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "monotone_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    scoped = by_file["ScopedSupply.sol"]
    assert scoped.verdict == "HOLDS_IN_BOUND", scoped.reason
    assert "scoped to the operation(s) the claim names: sell" in scoped.bound


def test_a_value_inside_a_mapping_with_no_entries_names_the_assumption():
    """A struct member the model has no entry for is a limit, not a hold.

    Testing it would mean inventing a market, which is an assumption an operator
    has to grant -- so the reason says exactly that instead of reporting a gap as
    "the model does not hold `totalVolume`".
    """
    from blackheart.claims.extract import Claim
    from blackheart.claims.falsify import _monotone_witnesses, _models

    models, _stack, _notes = _models(FIXTURES.parent / "monotone_claim")
    claim = Claim(text="Never decremented on sells.", file="MarketVolume.sol",
                  line=1, kind="MONOTONE", subject=("totalVolume",))
    witnesses, executed, note = _monotone_witnesses(claim, models)
    assert witnesses == [] and executed is False
    assert "no entries for `markets`" in note and "inventing" in note


def test_a_signature_guarded_payout_is_not_called_unguarded():
    """A payout authorised by a signature is guarded, just not by a caller check.

    The instrument does not read `ecrecover`, so its absence of a caller check is
    not evidence of a violation -- and the decline is a note, never a finding.
    """
    from blackheart.claims.falsify import _models, _unguarded_value_movers

    models, _stack, _notes = _models(FIXTURES.parent / "signed_claim")
    findings, declined = _unguarded_value_movers(models)
    assert findings == [], findings
    assert any("ecrecover" in item for item in declined), declined


def test_a_contract_whose_authority_model_was_not_read_is_not_reported_as_holding():
    """An instrument that declined did not run: no hold, no break, no silence."""
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "signed_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    signed = by_file["SignedPayout.sol"]
    assert signed.verdict == "NO_LEAD", signed
    assert signed.verdict != "HOLDS_IN_BOUND"
    assert "ecrecover" in signed.reason and "not judged" in signed.reason


def test_the_mining_gap_is_counted_and_printed():
    """A sentence the vocabulary cannot classify is a backlog, and it is counted."""
    from blackheart.claims.falsify import audit, render

    result = audit(FIXTURES.parent / "signed_claim")
    summary = result.summary()
    assert summary["unclassified"] >= 1, summary
    assert summary["unclassified_examples"]
    assert "mining gap" in render(result)


def test_a_value_that_must_stay_empty_is_broken_when_an_operation_sets_it():
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "empty_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    loose = by_file["LooseEmpty.sol"]
    assert loose.claim.kind == "EMPTY", loose.claim
    assert loose.verdict == "BROKEN", loose.reason
    assert any("submit" in item and "set to" in item for item in loose.evidence)


def test_a_value_that_must_stay_empty_holds_when_the_operation_refuses_it():
    from blackheart.claims.falsify import audit

    result = audit(FIXTURES.parent / "empty_claim")
    by_file = {v.claim.file.rsplit("/", 1)[-1]: v for v in result.verdicts}
    guarded = by_file["EnforcedEmpty.sol"]
    assert guarded.verdict == "HOLDS_IN_BOUND", guarded.reason
    assert "stayed empty" in guarded.bound


def test_a_permission_sentence_is_an_authorization_claim():
    """`you may not vouch for archived profiles` names no value, but it is a claim
    about who may act, and the authorization instruments are the ones that break it.
    """
    from blackheart.claims.extract import _kind_of

    for sentence in ("you may not vouch for archived profiles",
                     "the entrypoint cannot be called by a stranger"):
        assert _kind_of(sentence)[0] == "AUTHORIZATION", sentence
