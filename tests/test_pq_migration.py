"""The PQ migration reviewer: shapes found, controls respected, never a finding."""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.pqc import MIGRATION_RULES, scan_migration
from blackheart.pqc.migration import MigrationReport, render


def _tree(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def _rules(report: MigrationReport) -> set[str]:
    return {lead.rule for lead in report.leads}


def test_a_hybrid_or_verifier_is_a_lead_and_the_guarded_and_form_is_not(tmp_path):
    _tree(tmp_path, "Vulnerable.sol",
          "function ok(bytes sig) returns (bool) {\n"
          "    return verify_ecdsa(sig) || verify_mldsa(sig);\n"
          "}\n")
    _tree(tmp_path, "Guarded.sol",
          "function ok(bytes sig) returns (bool) {\n"
          "    return verify_ecdsa(sig) && verify_mldsa(sig);\n"
          "}\n")

    report = scan_migration(tmp_path)
    hits = [lead for lead in report.leads if lead.rule == "pq-hybrid-or-verify"]
    assert len(hits) == 1
    assert hits[0].path.endswith("Vulnerable.sol")
    assert hits[0].model == "pq-hybrid-downgrade"


def test_rotation_without_an_epoch_is_a_lead_and_with_one_is_suppressed(tmp_path):
    _tree(tmp_path, "Bad.sol",
          "// migrate the signing key to ML-DSA\n"
          "function rotateKey(bytes calldata k) external {\n"
          "    signingKey = k;\n}\n")
    _tree(tmp_path, "Good.sol",
          "// migrate the signing key to ML-DSA\n"
          "uint256 public epoch;\n"
          "function rotateKey(bytes calldata k) external {\n"
          "    epoch += 1;\n    signingKey = k;\n}\n")

    report = scan_migration(tmp_path)
    hits = [lead for lead in report.leads if lead.rule == "pq-rotation-without-epoch"]
    assert [Path(h.path).name for h in hits] == ["Bad.sol"]
    assert hits[0].model == "pq-key-rotation-replay"


def test_a_legacy_claim_with_no_proof_is_a_lead_and_a_verified_one_is_not(tmp_path):
    _tree(tmp_path, "Bad.sol",
          "function claimPqKey(address legacy, bytes calldata pqPubKey) external {\n"
          "    keys[legacy] = pqPubKey;\n}\n")
    _tree(tmp_path, "Good.sol",
          "function claimPqKey(address legacy, bytes calldata pqPubKey) external {\n"
          "    require(verifyLegacy(legacy, pqPubKey));\n}\n")

    report = scan_migration(tmp_path)
    hits = [lead for lead in report.leads if lead.rule == "pq-legacy-claim-without-proof"]
    assert [Path(h.path).name for h in hits] == ["Bad.sol"]
    assert hits[0].category == "auth-bypass"


def test_a_verifier_without_a_domain_is_a_lead_and_with_one_is_suppressed(tmp_path):
    _tree(tmp_path, "Bad.sol",
          "function check(bytes memory s) { verifyMlDsa(pk, msg, s); }\n")
    _tree(tmp_path, "Good.sol",
          "function check(bytes memory s) { verifyMlDsa(pk, msg, s, DOMAIN); }\n")

    report = scan_migration(tmp_path)
    hits = [lead for lead in report.leads if lead.rule == "pq-verify-without-domain"]
    assert [Path(h.path).name for h in hits] == ["Bad.sol"]
    assert hits[0].model == "pq-verifier-domain"


def test_a_file_with_no_pq_term_is_counted_and_never_read_as_clean(tmp_path):
    _tree(tmp_path, "Plain.sol", "contract C { function f() external {} }\n")
    report = scan_migration(tmp_path)
    assert report.files_seen == 1
    assert report.files_in_scope == 0
    assert report.skipped_non_pq == 1
    assert report.verdict == "NO_LEADS_IN_SCOPE"
    assert "not a clean bill of health" in render(report)


def test_every_rule_names_a_registered_executable_model():
    from blackheart.invariants.registry import get_spec

    for rule in MIGRATION_RULES:
        assert get_spec(rule.model) is not None, rule.model
        assert get_spec(rule.model + "-guarded").guarded


def test_the_report_is_json_serialisable_and_a_lead_is_not_a_finding(tmp_path):
    _tree(tmp_path, "Bad.sol",
          "// ML-DSA rotation\nfunction rotateKey(bytes calldata k) external {}\n")
    payload = scan_migration(tmp_path).to_dict()
    assert payload["verdict"] == "LEADS"
    assert "not a vulnerability" in payload["note"]
    for lead in payload["leads"]:
        assert "model" in lead


def test_an_unrelated_verifier_does_not_mask_a_claim_in_another_function(tmp_path):
    _tree(tmp_path, "Mixed.sol", """
contract Mixed {
    function claimPqKey(address legacy, bytes calldata pqPubKey) external {
        keys[legacy] = pqPubKey;
    }
    function ok(bytes memory s) internal view returns (bool) {
        return verifyMlDsa(pk, s);
    }
}
""")
    report = scan_migration(tmp_path)
    assert "pq-legacy-claim-without-proof" in _rules(report)
