"""Acceptance bar for the SVM probing layer.

Two things must never regress: the wire format must be exact (a wrong byte makes
every probe a lie), and the gate must refuse to probe a hypothesis that was not
studied, was disproved, or could not be tested.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blackheart.svm import (
    BLOCKED, REFUTED, SURVIVED, UNTESTABLE,
    AccountError, AltTable, StudyClaim, StudyError, StudyReport, b58decode,
    b58encode, decode_cpi_contexts, probe, require_studied, serialize_transaction,
    study,
)
from blackheart.svm.wire import AccountMeta, Instruction

PAYER = "11111111111111111111111111111111"
PROGRAM = "So11111111111111111111111111111111111111112"
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"


def _survived(statement="a claim that held"):
    return StudyClaim(statement, "test", SURVIVED, "checked")


def _report(status, claims, digest=""):
    return StudyReport("h", "t", tuple(claims), digest, status)


# --- wire -----------------------------------------------------------------

def test_base58_round_trip_and_zero_key():
    assert b58encode(b"\0" * 32) == "1" * 32
    assert b58decode("1" * 32) == b"\0" * 32
    assert b58decode(b58encode(b"\x01\x02\x03")) == b"\x01\x02\x03"


def test_transaction_layout_is_exact():
    ix = Instruction(PROGRAM, (AccountMeta(TOKEN, False, False),), b"\x01")
    tx, account_map = serialize_transaction([ix], PAYER, "1" * 32)

    assert tx[0] == 1                      # one signature
    assert tx[1:65] == b"\0" * 64          # blank signature
    assert tx[65:68] == bytes([1, 0, 2])   # 1 signer, 0 readonly signed, 2 readonly unsigned
    assert tx[68] == 3                     # three account keys

    keys = [account_map["accounts"][i]["pubkey"] for i in range(3)]
    assert keys == [PAYER, PROGRAM, TOKEN]  # payer first, then readonly unsigned
    assert account_map["accounts"][0]["is_signer"] is True
    assert account_map["accounts"][0]["is_writable"] is True

    body = tx[69:]
    assert body[:96] == b58decode(PAYER) + b58decode(PROGRAM) + b58decode(TOKEN)
    assert body[96:128] == b58decode("1" * 32)
    assert body[128] == 1                  # one instruction
    assert body[129] == 1                  # program index 1
    assert body[130] == 1                  # one account
    assert body[131] == 2                  # account index 2 (TOKEN)
    assert body[132] == 1 and body[133] == 0x01


def test_writable_account_precedes_readonly():
    ix = Instruction(
        PROGRAM,
        (AccountMeta(TOKEN, False, False), AccountMeta(PAYER, False, True)),
        b"",
    )
    _, account_map = serialize_transaction([ix], PAYER, "1" * 32)
    order = [a["pubkey"] for a in account_map["accounts"]]
    assert order.index(PAYER) < order.index(TOKEN)


# --- accounts -------------------------------------------------------------

def _alt_bytes(addresses):
    header = b"\x01\x00\x00\x00" + b"\xff" * 8 + b"\x00" * 8 + b"\x00" + b"\x00" + b"\x00" * 34
    assert len(header) == 56
    return header + b"".join(b58decode(a) for a in addresses)


def test_alt_resolves_by_exact_fit():
    table = AltTable.from_bytes("ALT", _alt_bytes([PAYER, TOKEN]))
    assert table.addresses == (PAYER, TOKEN)
    assert table.resolve(1) == TOKEN
    with pytest.raises(AccountError):
        table.resolve(2)


def test_alt_rejects_a_truncated_account():
    with pytest.raises(AccountError):
        AltTable.from_bytes("ALT", _alt_bytes([PAYER, TOKEN])[:-1])


def test_cpi_contexts_decode():
    buf = b"\x02\x00\x00\x00" + bytes([5, 0, 1]) + bytes([7, 1, 0])
    contexts, end = decode_cpi_contexts(buf, 0)
    assert [(c.alt_index, c.is_signer, c.is_writable) for c in contexts] == [(5, False, True), (7, True, False)]
    assert end == 10


# --- the gate -------------------------------------------------------------

def test_no_study_is_refused():
    with pytest.raises(StudyError, match="no study"):
        require_studied(None)


def test_refuted_hypothesis_is_refused():
    claim = StudyClaim("the mirror can drift", "test", REFUTED, "it cannot")
    with pytest.raises(StudyError, match="disproved"):
        require_studied(_report(REFUTED, [claim]))


def test_untestable_hypothesis_is_refused():
    claim = StudyClaim("something", "test", UNTESTABLE, "no endpoint")
    with pytest.raises(StudyError, match="could not be tested"):
        require_studied(_report(UNTESTABLE, [claim]))


def test_survived_hypothesis_passes():
    require_studied(_report(SURVIVED, [_survived()]))


def test_stale_study_is_refused(tmp_path: Path):
    (tmp_path / "a.sol").write_text("contract A {}", encoding="utf-8")
    report = study("h", path=tmp_path, extra_checks=(_survived(),))
    require_studied(report, path=tmp_path)
    (tmp_path / "a.sol").write_text("contract A { uint x; }", encoding="utf-8")
    with pytest.raises(StudyError, match="stale"):
        require_studied(report, path=tmp_path)


def test_a_refutation_outranks_a_survivor():
    claims = (_survived(), StudyClaim("other", "test", REFUTED, "broke"))
    with pytest.raises(StudyError, match="disproved"):
        require_studied(_report(REFUTED, claims))


def test_study_without_evidence_is_untestable():
    report = study("no checks possible")
    assert report.status == UNTESTABLE


def test_study_record_round_trips(tmp_path: Path):
    report = study("h", extra_checks=(_survived(),))
    path = report.save(tmp_path / "study.json")
    loaded = StudyReport.load(path)
    assert loaded.status == SURVIVED
    assert loaded.to_dict() == report.to_dict()


# --- probe ----------------------------------------------------------------

def test_probe_without_endpoint_is_blocked():
    spec = {"payer": PAYER,
            "instructions": [{"program": PROGRAM, "accounts": [], "data": ""}]}
    result = probe(spec, None)
    assert result.verdict == BLOCKED
    assert "no RPC" in result.detail


def test_probe_with_a_bad_spec_is_blocked():
    assert probe({"instructions": []}, "http://x").verdict == BLOCKED
    assert probe({"payer": "not-base58!", "instructions": [
        {"program": PROGRAM, "accounts": [], "data": ""}]}, "http://x").verdict == BLOCKED


def test_cli_study_exits_two_when_untestable(capsys):
    from blackheart.cli import main

    assert main(["svm", "study", "--hypothesis", "nothing to check"]) == 2
    assert "UNTESTABLE" in capsys.readouterr().out


def test_cli_probe_refuses_without_a_study(tmp_path: Path, capsys):
    from blackheart.cli import main

    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"payer": PAYER, "instructions": []}), encoding="utf-8")
    assert main(["svm", "probe", "--spec", str(spec)]) == 2
    assert "refused" in capsys.readouterr().err


def test_cli_probe_refuses_a_refuted_study(tmp_path: Path, capsys):
    from blackheart.cli import main

    report = _report(REFUTED, [StudyClaim("x", "t", REFUTED, "dead")])
    path = report.save(tmp_path / "study.json")
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"payer": PAYER, "instructions": []}), encoding="utf-8")
    assert main(["svm", "probe", "--spec", str(spec), "--study", str(path)]) == 2
    assert "disproved" in capsys.readouterr().err


def test_the_svm_rpc_client_uses_the_noise_pacer(monkeypatch):
    """A Solana RPC call must be paced like every other live HTTP path."""
    from contextlib import contextmanager

    import blackheart.svm.rpc as svmrpc

    seen: list = []

    @contextmanager
    def fake_paced(host):
        seen.append(host)

        class Slot:
            def report(self, status):
                seen.append(status)

        yield Slot()

    class Resp:
        status = 200

        def __init__(self, body):
            self._body = body

        def read(self):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(svmrpc, "paced", fake_paced)
    monkeypatch.setattr(
        svmrpc.urllib.request, "urlopen",
        lambda req, timeout=None: Resp(json.dumps({"result": {"ok": 1}}).encode()))

    rpc = svmrpc.SvmRpc("https://api.mainnet-beta.solana.com")
    assert rpc.call("getAccountInfo", ["x"]) == {"ok": 1}
    assert "api.mainnet-beta.solana.com" in seen
