"""Acceptance bar for blackheart.web3 -- the dApp transaction/signature analyzer.

A lead is never a finding, and the guarded twin must stay clean.
"""

import json
from pathlib import Path

from blackheart.web3 import Web3Report, analyze_tree

FIXTURES = Path(__file__).parent / "fixtures"


def test_vulnerable_fixture_fires_every_family():
    report = analyze_tree(FIXTURES / "web3_vuln")
    families = set(report.by_family())
    expected = {
        "tx-construction",
        "signature-raw-hash",
        "signature-domain",
        "approval-unbounded",
        "approval-spender-variable",
    }
    assert expected <= families, f"missing families: {expected - families} (got {families})"
    assert report.verdict() == "LEADS"
    assert report.files_read == 1


def test_guarded_twin_stays_clean():
    report = analyze_tree(FIXTURES / "web3_guarded")
    assert report.leads == [], [l.to_dict() for l in report.leads]
    assert report.verdict() == "NO_LEADS"


def test_report_is_json_serialisable():
    report = analyze_tree(FIXTURES / "web3_vuln")
    payload = json.dumps(report.to_dict())  # must not raise
    restored = json.loads(payload)
    assert restored["verdict"] == "LEADS"
    assert isinstance(restored["leads"], list)
    assert "not 'safe'" in restored["note"]


def test_missing_path_raises():
    import pytest

    with pytest.raises(FileNotFoundError):
        analyze_tree(FIXTURES / "does-not-exist")


def test_drive_attaches_web3_leads_to_the_operator_log():
    """The driver surfaces frontend leads in the same run (the ideate stage)."""
    from blackheart.drive import drive

    result = drive(str(FIXTURES / "web3_vuln"),
                   frontend=str(FIXTURES / "web3_vuln"), budget=1)
    assert len(result.web3_leads) == 5
    assert any(t.startswith("web3:") for t in result.trace)
    assert "## frontend leads" in result.render()
    assert result.as_dict()["web3"] == result.web3_leads


def test_drive_discovers_a_sibling_frontend_when_omitted():
    """`drive <contracts>` finds the sibling src/ frontend with no --frontend."""
    from blackheart.drive import _discover_frontend

    found = _discover_frontend(str(FIXTURES / "web3_dapp" / "contracts"))
    assert Path(found).name == "src"
    assert analyze_tree(found).by_family()


def test_taint_requires_a_data_path():
    """tx-construction fires only when the call references a value derived from an
    untrusted source -- a real data path, not a file-level coincidence."""
    from blackheart.web3 import _tainted_names

    chain = _tainted_names(
        "const params = new URLSearchParams(location.search);"
        " const target = params.get(\"to\"); const y = target;")
    assert {"params", "target", "y"} <= chain
    assert _tainted_names('const target = "0xabc";') == set()
    report = analyze_tree(FIXTURES / "web3_vuln")
    tx = [l for l in report.leads if l.family == "tx-construction"]
    assert tx and "data path" in tx[0].reason


def test_coarse_lead_when_no_path_is_traced():
    """A file that reads untrusted input but builds the tx from literals is a
    lower-severity coarse lead, never the high taint lead."""
    report = analyze_tree(FIXTURES / "web3_coarse")
    fam = report.by_family()
    assert fam.get("tx-construction-coarse") == 1
    assert "tx-construction" not in fam
    assert report.verdict() == "LEADS"


def test_a_url_in_a_string_is_not_a_comment():
    from blackheart.web3 import _blank_comments

    scan = _blank_comments('const u = "https://x"; // gone\n')
    assert "https://x" in scan
    assert "gone" not in scan


def test_deeper_discovery_walks_to_the_repo_root():
    """A contracts dir nested under a repo root still finds the root's src/."""
    from blackheart.drive import _discover_frontend

    found = _discover_frontend(str(FIXTURES / "web3_dapp" / "sub" / "contracts"))
    assert Path(found).name == "src"
