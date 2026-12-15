"""The universal blind-spot ledger: every miss-gate is named, enforced and non-silent.

The load-bearing tests are:

* the taxonomy is consistent (no unknown gate, no empty gate, no duplicate, no
  non-``yes`` capability left out) -- this is the CI gate;
* a bare negative verdict carries the mandatory caveat;
* the scanner records a guard-suppressed lead instead of dropping it silently.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.capability import CAPABILITIES
from blackheart.limits import (
    GATES,
    Ledger,
    all_blind_spots,
    by_code,
    caveat,
    for_scan,
    inconsistencies,
)
from blackheart.scan import scan_text_with_suppressed, scan_tree

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_taxonomy_is_consistent():
    assert inconsistencies() == []


def test_every_gate_is_populated():
    used = {spot.gate for spot in all_blind_spots()}
    for gate in GATES:
        assert gate in used, gate


def test_every_non_yes_capability_is_represented():
    codes = {spot.code for spot in all_blind_spots()}
    for cap in CAPABILITIES:
        if cap.status != "yes":
            assert f"capability:{cap.name}" in codes, cap.name


def test_ledger_completeness_semantics():
    ledger = Ledger()
    assert ledger.complete is True
    spot = by_code("class-model:no-pair")
    assert spot is not None
    ledger.add(spot).add(spot)
    assert ledger.complete is False
    assert len(ledger.blind_spots) == 1  # de-duplicated
    assert ledger.to_dict()["meaning"].startswith("complete means")


def test_caveat_for_a_bare_negative_is_non_empty():
    scanned = caveat("SCANNED")
    codes = {s.code for s in scanned.blind_spots}
    assert "scanner:regex" in codes
    assert "class-model:no-pair" in codes
    assert scanned.complete is False
    # a blocked/partial result additionally carries the intake gap
    assert "intake:language-depth" in {s.code for s in caveat("BLOCKED").blind_spots}
    # a positive/confirmed verdict carries nothing mandatory
    assert caveat("CONFIRMED").complete is True


def test_limits_cli_check_and_json():
    check = subprocess.run(
        [sys.executable, "-m", "blackheart", "limits", "--check"],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert check.returncode == 0, check.stdout + check.stderr
    as_json = subprocess.run(
        [sys.executable, "-m", "blackheart", "limits", "--json"],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert as_json.returncode == 0
    data = json.loads(as_json.stdout)
    assert data["count"] == len(all_blind_spots())
    assert data["inconsistencies"] == []


# The Vyper rule `vy-missing-nonreentrant` matches `@external` and its guard is
# `@nonreentrant`; the guarded twin must be *recorded*, not silently dropped.
_GUARDED_VYPER = "@external\n@nonreentrant\ndef withdraw():\n    pass\n"
_VULNERABLE_VYPER = (
    "@external\ndef withdraw():\n"
    "    self.balance[msg.sender] = 0\n"
    "    send(msg.sender, 1)\n"
)


def test_scanner_records_a_guard_suppressed_lead():
    flags, suppressed = scan_text_with_suppressed(_GUARDED_VYPER, "a.vy", "Vyper")
    assert not any(f.rule == "vy-missing-nonreentrant" for f in flags)
    hits = [s for s in suppressed if s.rule == "vy-missing-nonreentrant"]
    assert hits, "the guarded twin was silently dropped, not recorded"
    assert "@nonreentrant" in hits[0].guard


def test_scanner_still_flags_the_vulnerable_twin():
    flags, _ = scan_text_with_suppressed(_VULNERABLE_VYPER, "a.vy", "Vyper")
    assert any(f.rule == "vy-missing-nonreentrant" for f in flags)


def test_scan_tree_surfaces_suppressed_in_report_and_dict(tmp_path: Path):
    (tmp_path / "a.vy").write_text(_GUARDED_VYPER)
    report = scan_tree(tmp_path)
    assert report.suppressed, "scan_tree did not collect suppressed leads"
    data = report.to_dict()
    assert data["suppressed_count"] == len(report.suppressed)
    assert data["suppressed"], "suppressed leads missing from to_dict"


def test_for_scan_ledger_reflects_the_report(tmp_path: Path):
    (tmp_path / "a.vy").write_text(_GUARDED_VYPER)
    report = scan_tree(tmp_path)
    ledger = for_scan(report)
    codes = {s.code for s in ledger.blind_spots}
    assert "scanner:regex" in codes
    assert "scanner:guard-suppressed" in codes


# -- result objects carry the caveat ---------------------------------------- #

def test_pipeline_negative_carries_blind_spots():
    from blackheart.pipeline import PipelineResult

    result = PipelineResult(address="0xabc", chain_id=1, status="NO_VIOLATION")
    codes = {s.code for s in result.blind_spots().blind_spots}
    assert "class-model:no-pair" in codes
    assert "scanner:regex" in codes
    assert result.to_dict()["blind_spots"]["complete"] is False


def test_pipeline_confirmed_has_no_blind_spots():
    from blackheart.findings import FindingVerdict
    from blackheart.pipeline import PipelineResult

    result = PipelineResult(
        address="0xabc", chain_id=1, status="VERIFIED",
        finding_status=FindingVerdict.CONFIRMED.value,
    )
    assert result.confirmed is True
    assert result.blind_spots().complete is True


def test_pipeline_lead_without_confirmation_carries_verdict_gap():
    from blackheart.pipeline import PipelineResult

    result = PipelineResult(
        address="0xabc", chain_id=1, status="VERIFIED",
        finding_status="STRONGLY_SUPPORTED",
    )
    codes = {s.code for s in result.blind_spots().blind_spots}
    assert "verdict:evidence-gate" in codes
    assert "verdict:scope-authorization" in codes


def test_pipeline_incomplete_model_adds_unmodelled_gap():
    from blackheart.pipeline import PipelineResult

    result = PipelineResult(
        address="0xabc", chain_id=1, status="NO_VIOLATION",
        model_coverage={"complete": False},
    )
    codes = {s.code for s in result.blind_spots().blind_spots}
    assert "synthesis:unmodelled-statement" in codes


def test_hunt_negative_carries_blind_spots():
    from blackheart.hunt.orchestrator import HuntResult

    result = HuntResult(target="t")
    assert result.blind_spots().complete is False
    assert result.to_dict()["blind_spots"]["complete"] is False


def test_hunt_verified_finding_has_no_blind_spots():
    from blackheart.hunt.orchestrator import HuntResult

    result = HuntResult(
        target="t",
        verifications=[{"disposition": "INDEPENDENTLY_VERIFIED",
                        "invariant_id": "inv"}],
    )
    assert result.blind_spots().complete is True


# -- SARIF carries the ledger ----------------------------------------------- #

def test_finding_record_round_trips_blind_spots_through_sarif():
    from blackheart.findings import FindingRecord
    from blackheart.findings.sarif import from_sarif, result_for, to_sarif
    from blackheart.limits import caveat

    record = FindingRecord(finding_id="F-1", title="t", target="0xabc")
    record.attach_blind_spots(caveat("NO_FINDING"))
    assert record.to_dict()["blind_spot_ledger"]["complete"] is False

    # through dict
    assert FindingRecord.from_dict(record.to_dict()).blind_spot_ledger["count"] >= 1
    # as a first-class SARIF property
    assert result_for(record)["properties"]["blind_spots"]["complete"] is False
    # and back through the lossless SARIF round-trip
    recovered = from_sarif(to_sarif([record]))
    assert recovered[0].blind_spot_ledger["complete"] is False


def test_confirmed_finding_carries_no_blind_spots():
    from blackheart.findings import FindingRecord
    from blackheart.limits import caveat

    class _Confirmed(FindingRecord):
        def is_confirmed(self) -> bool:
            return True

    record = _Confirmed(finding_id="F-3", title="t", target="0xabc")
    record.attach_blind_spots(caveat("NO_FINDING"))
    assert record.blind_spot_ledger == {}


def test_scan_sarif_carries_blind_spots_and_suppressed(tmp_path: Path):
    from blackheart.scan import scan_tree
    from blackheart.scan.sarif import to_sarif

    (tmp_path / "a.vy").write_text(_GUARDED_VYPER)
    props = to_sarif(scan_tree(tmp_path))["runs"][0]["properties"]
    assert props["blind_spots"]["complete"] is False
    assert "suppressed" in props
    assert "suppressed_count" in props
