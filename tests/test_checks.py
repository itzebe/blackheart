"""Every executable check fires on its vulnerable input and stays quiet on its twin.

A check is the instrument for a class an invariant model cannot express. Like a
model, it is only worth its acceptance bar if the guarded input is *clean* and
the blocked input is never read as clean.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys

import pytest

from blackheart import checks
from blackheart.checks.rwys import check_evm, check_solana, decode_legacy_message
from blackheart.svm import wire

PROGRAM = "11111111111111111111111111111111"
OTHER_PROGRAM = "SysvarRent111111111111111111111111111111111"
APPROVE = "095ea7b3"
SPENDER = "aa" * 20


def _approve_calldata(amount: int) -> str:
    return "0x" + APPROVE + "0" * 24 + SPENDER + format(amount, "064x")


def _legacy_transaction(program: str = PROGRAM, data: bytes = b"\x02") -> str:
    instruction = wire.Instruction(program_id=program, accounts=(), data=data)
    transaction, _ = wire.serialize_transaction(
        [instruction], payer=PROGRAM, recent_blockhash=PROGRAM)
    return base64.b64encode(transaction).decode()


# --------------------------------------------------------------------------- #
# read-what-you-sign
# --------------------------------------------------------------------------- #

def test_rwys_evm_reports_an_argument_the_intent_did_not_state() -> None:
    result = check_evm(_approve_calldata(100), {"selector": "0x" + APPROVE,
                                                "args": ["0x" + SPENDER, 100]})
    assert result.clean
    assert result.status == checks.NO_LEADS


def test_rwys_evm_reports_a_mismatched_selector_and_argument() -> None:
    result = check_evm(_approve_calldata(2 ** 256 - 1),
                       {"selector": "0xdeadbeef", "args": ["0x" + SPENDER, 100]})
    rules = {lead.rule for lead in result.leads}
    assert result.status == checks.LEAD
    assert {"rwys:selector-mismatch", "rwys:argument-mismatch"} <= rules


def test_rwys_evm_reports_an_unlimited_approval_under_the_policy() -> None:
    result = check_evm(_approve_calldata(2 ** 256 - 1),
                       {"selector": "0x" + APPROVE, "args": ["0x" + SPENDER,
                                                            2 ** 256 - 1],
                        "policy": "no-unlimited-approval"})
    assert [lead.rule for lead in result.leads] == ["rwys:unlimited-approval"]
    # The same calldata under no policy is a match: the intent said so.
    plain = check_evm(_approve_calldata(2 ** 256 - 1),
                      {"selector": "0x" + APPROVE,
                       "args": ["0x" + SPENDER, 2 ** 256 - 1]})
    assert plain.clean


def test_rwys_evm_refuses_calldata_that_is_not_hex() -> None:
    result = check_evm("not-hex", {})
    assert result.status == checks.BLOCKED
    assert not result.clean


def test_the_solana_decoder_round_trips_the_wire_builder() -> None:
    transaction = _legacy_transaction()
    message = decode_legacy_message(base64.b64decode(transaction))
    assert message["required_signatures"] == 1
    assert message["instructions"][0]["program"] == PROGRAM
    assert message["instructions"][0]["data"] == "02"
    assert message["trailing_bytes"] == 0


def test_rwys_solana_reports_a_program_the_action_never_named() -> None:
    transaction = _legacy_transaction()
    declared = check_solana(transaction, {
        "programs": [PROGRAM],
        "instructions": [{"program": PROGRAM, "data_prefix": "02"}]})
    assert declared.clean
    hijacked = check_solana(transaction, {"programs": [OTHER_PROGRAM]})
    assert hijacked.status == checks.LEAD
    assert hijacked.leads[0].rule == "rwys:undeclared-program"


def test_rwys_solana_reports_an_instruction_that_does_not_match() -> None:
    transaction = _legacy_transaction(data=b"\x09")
    result = check_solana(transaction, {
        "instructions": [{"program": PROGRAM, "data_prefix": "02"}]})
    assert result.status == checks.LEAD
    assert result.leads[0].rule == "rwys:undeclared-instruction"


def test_rwys_solana_refuses_a_payload_it_cannot_decode() -> None:
    result = check_solana(base64.b64encode(b"\x01\x02").decode(), {})
    assert result.status == checks.BLOCKED


# --------------------------------------------------------------------------- #
# chain truth
# --------------------------------------------------------------------------- #

def test_chain_truth_agreement_is_clean_and_disagreement_is_a_lead() -> None:
    from blackheart.checks.chain_truth import check_chain_truth

    agree = check_chain_truth(["https://a", "https://b"],
                              read=lambda url: 100)
    assert agree.clean
    disagree = check_chain_truth(["https://a", "https://b"],
                                 read=lambda url: 100 if url.endswith("a") else 101)
    assert disagree.status == checks.LEAD
    assert disagree.leads[0].rule == "chain-truth:disagreement"


def test_chain_truth_with_one_endpoint_is_incomplete_never_clean() -> None:
    from blackheart.checks.chain_truth import check_chain_truth

    result = check_chain_truth(["https://a"], read=lambda url: 1)
    assert result.status == checks.INCOMPLETE
    assert not result.clean


def test_chain_truth_with_one_answer_is_blocked() -> None:
    from blackheart.checks.chain_truth import check_chain_truth

    def reader(url: str):
        if url.endswith("b"):
            raise ValueError("no route")
        return 1

    result = check_chain_truth(["https://a", "https://b"], read=reader)
    assert result.status == checks.BLOCKED
    assert not result.clean


# --------------------------------------------------------------------------- #
# metadata, DNS
# --------------------------------------------------------------------------- #

def test_metadata_matches_its_hash_and_reports_tampering() -> None:
    from blackheart.checks.metadata import verify_metadata

    content = b'{"name":"Token"}'
    digest = hashlib.sha256(content).hexdigest()
    assert verify_metadata(digest, content).clean
    tampered = verify_metadata(digest, b'{"name":"Attacker"}')
    assert tampered.status == checks.LEAD
    assert tampered.leads[0].rule == "metadata:tampered"


def test_metadata_without_a_committed_hash_is_blocked() -> None:
    from blackheart.checks.metadata import verify_metadata

    result = verify_metadata("", b"{}")
    assert result.status == checks.BLOCKED
    assert not result.clean


def test_dns_reports_dnssec_and_caa_gaps_and_is_clean_when_both_hold() -> None:
    from blackheart.checks.dns_integrity import inspect_dns

    def resolver(record):
        def query(name: str, rtype: str) -> dict:
            if rtype == "A":
                return {"Status": 0, "AD": record, "Answer": [{"type": 1, "data": "1.2.3.4"}]}
            return {"Status": 0, "Answer": [{"type": 257, "data": '0 issue "ca.example"'}]}
        return query

    assert inspect_dns("dapp.example", resolve=resolver(True)).clean
    gaps = inspect_dns("dapp.example", resolve=resolver(False))
    assert {lead.rule for lead in gaps.leads} == {"dns:no-dnssec"}


def test_dns_without_caa_is_a_lead() -> None:
    from blackheart.checks.dns_integrity import inspect_dns

    def query(name: str, rtype: str) -> dict:
        if rtype == "A":
            return {"Status": 0, "AD": True, "Answer": [{"type": 1, "data": "1.2.3.4"}]}
        return {"Status": 0, "Answer": []}

    result = inspect_dns("dapp.example", resolve=query)
    assert [lead.rule for lead in result.leads] == ["dns:no-caa"]


# --------------------------------------------------------------------------- #
# Solana transaction plan
# --------------------------------------------------------------------------- #

def test_a_frozen_alt_that_supplies_no_signer_is_clean() -> None:
    from blackheart.checks.solana_tx import check_plan

    plan = {"alt": {"used": True, "frozen": True, "supplies_signer": False},
            "serialized_size": 800, "accounts": 12}
    assert check_plan(plan).clean


def test_an_unfrozen_alt_and_a_signer_from_it_are_leads() -> None:
    from blackheart.checks.solana_tx import check_plan

    plan = {"alt": {"used": True, "frozen": False, "supplies_signer": True},
            "serialized_size": 800}
    rules = {lead.rule for lead in check_plan(plan).leads}
    assert rules == {"solana-tx:alt-not-frozen", "solana-tx:alt-supplies-signer"}


def test_an_oversized_batch_is_a_lead_and_a_fitting_one_is_not() -> None:
    from blackheart.checks.solana_tx import check_plan

    assert check_plan({"serialized_size": 1233}).leads[0].rule == "solana-tx:oversized"
    assert check_plan({"serialized_size": 1232}).clean


def test_a_plan_over_the_account_limit_is_a_lead() -> None:
    from blackheart.checks.solana_tx import check_plan

    result = check_plan({"accounts": 65})
    assert result.leads[0].rule == "solana-tx:account-limit"


# --------------------------------------------------------------------------- #
# prompt boundary, ZK ceremony
# --------------------------------------------------------------------------- #

def test_an_unframed_tool_output_is_a_lead_and_a_framed_one_is_not() -> None:
    from blackheart.checks.prompt_boundary import inspect_prompt

    vulnerable = "Summarise this page:\n{{page}}\n"
    assert inspect_prompt(vulnerable).status == checks.LEAD
    guarded = "Summarise this page:\nframe_untrusted('page', {{page}})\n"
    assert inspect_prompt(guarded).clean


def test_a_non_untrusted_placeholder_is_not_a_lead() -> None:
    from blackheart.checks.prompt_boundary import inspect_prompt

    assert inspect_prompt("Hello {{user_name}}").clean


def test_a_verifying_key_without_a_transcript_is_a_lead(tmp_path) -> None:
    from blackheart.checks.zk_ceremony import inspect_ceremony

    (tmp_path / "verification_key.json").write_text("{}")
    result = inspect_ceremony(tmp_path)
    assert result.status == checks.LEAD
    assert result.leads[0].rule == "zk:no-transcript"


def test_a_pinned_transcript_that_matches_the_key_is_clean(tmp_path) -> None:
    from blackheart.checks.zk_ceremony import inspect_ceremony

    key = tmp_path / "verification_key.json"
    key.write_text("{}")
    digest = hashlib.sha256(key.read_bytes()).hexdigest()
    (tmp_path / "ceremony-transcript.md").write_text(f"verifying key sha256: {digest}\n")
    assert inspect_ceremony(tmp_path).clean


def test_a_transcript_that_names_another_key_is_a_lead(tmp_path) -> None:
    from blackheart.checks.zk_ceremony import inspect_ceremony

    (tmp_path / "verification_key.json").write_text("{}")
    (tmp_path / "ceremony-transcript.md").write_text(f"key sha256: {'0' * 64}\n")
    result = inspect_ceremony(tmp_path)
    assert result.leads[0].rule == "zk:hash-mismatch"


def test_a_tree_with_no_key_is_not_a_claim_about_anything(tmp_path) -> None:
    from blackheart.checks.zk_ceremony import inspect_ceremony

    assert inspect_ceremony(tmp_path).clean


# --------------------------------------------------------------------------- #
# registry and CLI
# --------------------------------------------------------------------------- #

def test_every_check_declares_a_limitation() -> None:
    for check_id in checks.check_ids():
        spec = checks.get(check_id)
        assert spec.limitation and len(spec.limitation) > 20, check_id
        assert spec.title


def test_an_unknown_check_is_refused() -> None:
    with pytest.raises(KeyError):
        checks.get("no-such-check")


def test_the_cli_reports_a_lead_with_exit_one(tmp_path) -> None:
    intent = tmp_path / "intent.json"
    intent.write_text(json.dumps({"selector": "0xdeadbeef"}))
    completed = subprocess.run(
        [sys.executable, "-m", "blackheart", "check", "rwys-evm",
         "--calldata", _approve_calldata(1), "--intent", str(intent)],
        capture_output=True, text=True)
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert "rwys:selector-mismatch" in completed.stdout


def test_the_cli_reports_clean_with_exit_zero(tmp_path) -> None:
    intent = tmp_path / "intent.json"
    intent.write_text(json.dumps({"selector": "0x" + APPROVE,
                                  "args": ["0x" + SPENDER, 1]}))
    completed = subprocess.run(
        [sys.executable, "-m", "blackheart", "check", "rwys-evm",
         "--calldata", _approve_calldata(1), "--intent", str(intent)],
        capture_output=True, text=True)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "NO_LEADS" in completed.stdout


def test_the_cli_lists_every_check() -> None:
    completed = subprocess.run([sys.executable, "-m", "blackheart", "check", "list"],
                               capture_output=True, text=True)
    assert completed.returncode == 0
    for check_id in checks.check_ids():
        assert check_id in completed.stdout
