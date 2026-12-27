import json
import zipfile

from blackheart.chainedlog import ChainedLog
from blackheart.exportverify import (
    FAIL,
    NO_EVIDENCE,
    PASS,
    PIN_ABSENT,
    PIN_MATCHED,
    PIN_MISMATCHED,
    REFUSED,
    build_export,
    parse_pin,
    verify_export,
)


def _evidence_dir(tmp_path):
    d = tmp_path / "ev"
    d.mkdir()
    (d / "a.txt").write_bytes(b"hello")
    return d


def _finding(evidence=("a.txt",)):
    return {"finding_id": "f1", "title": "T", "verdict": "CONFIRMED",
            "fingerprint": "fp", "evidence": list(evidence)}


def test_round_trip_passes(tmp_path):
    ev = _evidence_dir(tmp_path)
    out = tmp_path / "bundle.zip"
    build_export([_finding()], out, evidence_root=ev)
    res = verify_export(out)
    assert res.outcome == PASS
    assert res.evidence_checked == 1
    assert res.evidence_consistent == 1
    assert res.pin == PIN_ABSENT


def test_tampered_evidence_fails(tmp_path):
    ev = _evidence_dir(tmp_path)
    out = tmp_path / "bundle.zip"
    build_export([_finding()], out, evidence_root=ev)
    with zipfile.ZipFile(out, "r") as zf:
        entries = {n: zf.read(n) for n in zf.namelist()}
    entries["evidence/a.txt"] = b"tampered"
    with zipfile.ZipFile(out, "w") as zf:
        for n, d in entries.items():
            zf.writestr(n, d)
    res = verify_export(out)
    assert res.outcome == FAIL
    assert any(f.check == "evidence" for f in res.failures)


def test_pin_matched(tmp_path):
    ev = _evidence_dir(tmp_path)
    out = tmp_path / "bundle.zip"
    build_export([_finding()], out, evidence_root=ev)
    digest = verify_export(out).sha256
    res = verify_export(out, expected_sha256="sha256:" + digest)
    assert res.pin == PIN_MATCHED
    assert res.outcome == PASS


def test_pin_mismatched(tmp_path):
    ev = _evidence_dir(tmp_path)
    out = tmp_path / "bundle.zip"
    build_export([_finding()], out, evidence_root=ev)
    res = verify_export(out, expected_sha256="0" * 64)
    assert res.pin == PIN_MISMATCHED
    assert res.outcome == FAIL


def test_no_pin_is_absent_never_matched(tmp_path):
    ev = _evidence_dir(tmp_path)
    out = tmp_path / "bundle.zip"
    build_export([_finding()], out, evidence_root=ev)
    res = verify_export(out)
    assert res.pin == PIN_ABSENT
    assert res.pin != PIN_MATCHED


def test_chain_rehashes(tmp_path):
    log = ChainedLog(tmp_path / "chain.log")
    log.append("f1", {"finding_id": "f1", "verdict": "CONFIRMED"})
    log.append("f1", {"finding_id": "f1", "verdict": "STRONGLY_SUPPORTED"})
    ev = _evidence_dir(tmp_path)
    out = tmp_path / "bundle.zip"
    build_export([_finding()], out, evidence_root=ev, chain_log_path=tmp_path / "chain.log")
    res = verify_export(out)
    assert res.chain_checked and res.chain_consistent
    assert res.outcome == PASS


def test_tampered_chain_fails(tmp_path):
    log = ChainedLog(tmp_path / "chain.log")
    log.append("f1", {"finding_id": "f1", "verdict": "CONFIRMED"})
    ev = _evidence_dir(tmp_path)
    out = tmp_path / "bundle.zip"
    build_export([_finding()], out, evidence_root=ev, chain_log_path=tmp_path / "chain.log")
    with zipfile.ZipFile(out, "r") as zf:
        entries = {n: zf.read(n) for n in zf.namelist()}
    chain = json.loads(entries["chain.json"])
    chain["entries"][0]["content"]["verdict"] = "TAMPERED"
    entries["chain.json"] = json.dumps(chain).encode()
    with zipfile.ZipFile(out, "w") as zf:
        for n, d in entries.items():
            zf.writestr(n, d)
    res = verify_export(out)
    assert res.outcome == FAIL
    assert any(f.check == "chain" for f in res.failures)


def test_not_a_zip_is_refused(tmp_path):
    p = tmp_path / "not.zip"
    p.write_bytes(b"not a zip")
    res = verify_export(p)
    assert res.outcome == REFUSED


def test_no_evidence_is_no_evidence(tmp_path):
    out = tmp_path / "bundle.zip"
    build_export([_finding(evidence=())], out, evidence_root=tmp_path / "ev")
    res = verify_export(out)
    assert res.outcome == NO_EVIDENCE


def test_parse_pin():
    assert parse_pin("") == ("", "")
    assert parse_pin("SHA256:" + "A" * 64) == ("a" * 64, "")
    assert parse_pin("zz")[1] != ""
