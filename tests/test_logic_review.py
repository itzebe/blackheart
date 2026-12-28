"""Oracle-free logic review: lead-only, validated, and honest about absence."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from blackheart.review.logic import (
    LogicHypothesis,
    collect_files,
    render,
    review_logic,
    validate_proposals,
)


def _tree(tmp_path: Path, name: str = "Vault.sol",
          body: str = ("contract V {\n    mapping(address => uint256) balances;\n"
                       "    function withdraw(uint256 amount) external {\n"
                       "        payable(msg.sender).transfer(amount);\n    }\n}\n")
          ) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def _result(payload, ok=True, provider="p", model="m", error=""):
    return SimpleNamespace(ok=ok, provider=provider, model=model, error=error,
                           structured=payload, text="")


VALID = {
    "file": "Vault.sol", "symbol": "withdraw", "claim": "withdraw pays twice",
    "invariant": "a withdrawal debits once", "category": "accounting-manipulation",
    "disproof": "two calls move the balance once", "attacker_gain": "2x",
}


def test_no_provider_is_unavailable_and_never_clean(tmp_path):
    _tree(tmp_path)
    report = review_logic(tmp_path)
    assert report.status == "UNAVAILABLE"
    assert report.hypotheses == []
    assert "not a clean result" in render(report)


def test_a_valid_proposal_is_a_lead_with_a_stable_fingerprint(tmp_path):
    _tree(tmp_path)
    report = review_logic(tmp_path, complete=lambda p: _result({"hypotheses": [VALID]}))
    assert report.status == "PROPOSED"
    lead = report.hypotheses[0].as_dict()
    assert lead["status"] == "LEAD"
    assert lead["fingerprint"] == LogicHypothesis(**VALID).fingerprint()


def test_a_hallucinated_file_is_rejected_not_kept(tmp_path):
    _tree(tmp_path)
    bad = dict(VALID, file="Ghost.sol")
    report = review_logic(tmp_path, complete=lambda p: _result({"hypotheses": [bad]}))
    assert report.status == "NO_HYPOTHESES"
    assert report.hypotheses == []
    assert "not sent" in report.rejected[0]["reason"]


def test_a_missing_disproof_or_unknown_category_is_rejected(tmp_path):
    _tree(tmp_path)
    no_disproof = {k: v for k, v in VALID.items() if k != "disproof"}
    bad_category = dict(VALID, category="not-a-category")
    report = review_logic(
        tmp_path, complete=lambda p: _result(
            {"hypotheses": [no_disproof, bad_category]}))
    assert report.hypotheses == []
    reasons = " ".join(r["reason"] for r in report.rejected)
    assert "missing" in reasons and "unknown category" in reasons


def test_a_duplicate_is_rejected(tmp_path):
    _tree(tmp_path)
    accepted, rejected = validate_proposals(
        {"hypotheses": [VALID, VALID]}, {"Vault.sol"})
    assert len(accepted) == 1
    assert rejected and "duplicate" in rejected[0]["reason"]


def test_a_failed_provider_is_unavailable_with_its_error(tmp_path):
    _tree(tmp_path)
    report = review_logic(
        tmp_path, complete=lambda p: _result({}, ok=False, error="quota exceeded"))
    assert report.status == "UNAVAILABLE"
    assert "quota exceeded" in report.reason


def test_an_unparseable_reply_is_named_not_treated_as_empty(tmp_path):
    _tree(tmp_path)
    report = review_logic(
        tmp_path, complete=lambda p: SimpleNamespace(
            ok=True, provider="p", model="m", error="", structured=None,
            text="I think the code is fine."))
    assert report.status == "UNPARSED"


def test_an_empty_hypothesis_list_is_no_hypotheses_never_sound(tmp_path):
    _tree(tmp_path)
    report = review_logic(tmp_path, complete=lambda p: _result({"hypotheses": []}))
    assert report.status == "NO_HYPOTHESES"
    assert "not evidence the code is sound" in render(report)


def test_the_prompt_states_every_field_the_validator_requires(tmp_path):
    from blackheart.review.logic import REQUIRED_FIELDS

    seen = {}

    def capture(prompt):
        seen["prompt"] = prompt
        return _result({"hypotheses": []})

    _tree(tmp_path)
    review_logic(tmp_path, complete=capture)
    # The validator drops a proposal that lacks any required field, so the prompt
    # has to name them exactly: a live model answered "a file, a symbol, an
    # invariant, a category and a disproof" with a `title` and lost every lead.
    for field in REQUIRED_FIELDS:
        assert f'"{field}"' in seen["prompt"], field
    assert '"hypotheses"' in seen["prompt"]


def test_a_model_refusal_is_named_not_reported_as_a_parse_bug(tmp_path):
    _tree(tmp_path)
    report = review_logic(
        tmp_path, complete=lambda p: SimpleNamespace(
            ok=True, provider="p", model="m", error="", structured=None,
            text="Sorry, I cannot fulfill your request to analyze code."))
    assert report.status == "UNPARSED"
    assert report.reason.startswith("the model refused the request")
    prose = review_logic(
        tmp_path, complete=lambda p: SimpleNamespace(
            ok=True, provider="p", model="m", error="", structured=None,
            text="I think the code is fine."))
    assert prose.reason == "the model reply was not a JSON object"


def test_the_prompt_frames_source_as_untrusted_and_names_categories(tmp_path):
    seen = {}

    def capture(prompt):
        seen["prompt"] = prompt
        return _result({"hypotheses": []})

    _tree(tmp_path)
    review_logic(tmp_path, complete=capture)
    assert "untrusted" in seen["prompt"].lower()
    assert "accounting-manipulation" in seen["prompt"]


def test_the_file_cap_names_what_it_skipped(tmp_path):
    for index in range(4):
        _tree(tmp_path, f"F{index}.sol")
    files, skipped = collect_files(tmp_path, max_files=2)
    assert len(files) == 2
    assert len(skipped) == 2
    assert "file cap" in skipped[0]


def test_the_json_form_is_serialisable_and_says_lead_not_finding(tmp_path):
    _tree(tmp_path)
    payload = review_logic(
        tmp_path, complete=lambda p: _result({"hypotheses": [VALID]})).to_dict()
    json.dumps(payload)
    assert "never a finding" in payload["note"]
    assert payload["hypotheses"][0]["status"] == "LEAD"


def test_source_is_kept_on_host_unless_it_is_declared_public(tmp_path):
    _tree(tmp_path)
    calls = {"n": 0}

    class Router:
        ceiling = "PUBLIC"

        def complete(self, *args, **kwargs):
            calls["n"] += 1
            return _result({"hypotheses": []})

    report = review_logic(tmp_path, router=Router())
    assert report.status == "UNAVAILABLE"
    assert "privacy gate" in report.reason
    assert calls["n"] == 0


def test_declaring_the_source_public_lets_the_router_run(tmp_path):
    _tree(tmp_path)
    calls = {"n": 0}

    class Router:
        ceiling = "PUBLIC"

        def complete(self, *args, **kwargs):
            calls["n"] += 1
            return _result({"hypotheses": [VALID]})

    report = review_logic(tmp_path, router=Router(), data_class="PUBLIC")
    assert calls["n"] == 1
    assert report.status == "PROPOSED"
    assert report.data_class == "PUBLIC"


# --------------------------------------------------------------------------- #
# Grounding: a symbol, a line and a quote must exist in the file the model saw
# --------------------------------------------------------------------------- #

def test_a_symbol_the_file_does_not_contain_is_rejected_as_ungrounded(tmp_path):
    _tree(tmp_path)
    invented = dict(VALID, symbol="drainEverything")
    report = review_logic(tmp_path, complete=lambda p: _result({"hypotheses": [invented]}))
    assert report.status == "NO_HYPOTHESES"
    assert "ungrounded" in report.rejected[0]["reason"]
    assert "drainEverything" in report.rejected[0]["reason"]
    assert report.grounding["ungrounded"] == 1


def test_a_line_past_the_end_or_without_the_symbol_is_rejected(tmp_path):
    _tree(tmp_path)
    past = dict(VALID, line=999)
    wrong = dict(VALID, symbol="balances", line=6)
    report = review_logic(
        tmp_path, complete=lambda p: _result({"hypotheses": [past, wrong]}))
    assert report.hypotheses == []
    details = " ".join(r["reason"] for r in report.rejected)
    assert "past the end" in details and "not near line" in details


def test_a_fabricated_code_quote_is_rejected(tmp_path):
    _tree(tmp_path)
    fabricated = dict(VALID, quote="balances[msg.sender] = 0;")
    report = review_logic(
        tmp_path, complete=lambda p: _result({"hypotheses": [fabricated]}))
    assert report.hypotheses == []
    assert "verbatim" in report.rejected[0]["reason"]


def test_an_exact_line_and_quote_are_carried_on_the_lead(tmp_path):
    _tree(tmp_path)
    grounded = dict(VALID, line=3, quote="payable(msg.sender).transfer(amount);")
    report = review_logic(tmp_path, complete=lambda p: _result({"hypotheses": [grounded]}))
    assert report.status == "PROPOSED"
    lead = report.hypotheses[0].as_dict()
    assert (lead["line"], lead["quote"]) == (3, "payable(msg.sender).transfer(amount);")
    assert report.grounding == {"proposed": 1, "accepted": 1, "rejected": 0,
                                "ungrounded": 0}
    assert "grounding: 1 accepted" in render(report)


def test_the_line_field_is_optional(tmp_path):
    _tree(tmp_path)
    report = review_logic(tmp_path, complete=lambda p: _result({"hypotheses": [VALID]}))
    assert report.status == "PROPOSED"
    assert report.hypotheses[0].line is None
