"""Acceptance bar for blackheart.web3 -- the dApp transaction/signature analyzer.

A lead is never a finding, and the guarded twin must stay clean.
"""

import json
from pathlib import Path

from blackheart.web3 import analyze_tree, is_minified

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


def test_cross_file_taint_propagates_an_exported_value():
    """A value tainted in one module and imported into another is tainted there."""
    report = analyze_tree(FIXTURES / "web3_crossfile")
    assert report.by_family().get("tx-construction") == 1
    assert analyze_tree(FIXTURES / "web3_crossfile_guarded").leads == []


def test_dynamic_source_forms_are_recognised():
    """new URL / decodeURIComponent / document.URL / atob are untrusted sources."""
    from blackheart.web3 import _tainted_names

    for expr in ("new URL(location.href)", "decodeURIComponent(x)",
                 "document.URL", "atob(s)", "window.location.search"):
        assert _tainted_names(f"const v = {expr};") == {"v"}, expr


def test_record_writes_unconfirmed_findings(tmp_path):
    """write_report_findings persists each lead as an UNCONFIRMED record."""
    from blackheart.findings import FindingRepository
    from blackheart.web3 import write_report_findings

    report = analyze_tree(FIXTURES / "web3_vuln")
    repo = FindingRepository(tmp_path)
    written = write_report_findings(repo, report)
    assert len(written) == len(report.leads)
    assert all(r.status == "UNCONFIRMED" for r in written)
    assert len({r.finding_id for r in written}) == len(written)
    assert len(repo.all()) == len(written)


def test_cli_record_writes_findings(tmp_path):
    from blackheart.cli import main
    from blackheart.findings import FindingRepository

    rc = main(["web3", str(FIXTURES / "web3_vuln"), "--record",
               "--findings", str(tmp_path), "--json"])
    assert rc == 0
    assert len(FindingRepository(tmp_path).all()) == len(analyze_tree(FIXTURES / "web3_vuln").leads)


def test_a_bundled_asset_is_refused_not_read():
    """A minified bundle is where these rules produced confident noise: 59 leads on a
    real Next.js app, every one a coincidence (a React dialog read as a signature
    domain, a library's error text as a transaction). A bundle cannot be judged by a
    source-level rule, so it is refused and named rather than read."""
    report = analyze_tree(FIXTURES / "web3_minified")
    assert report.leads == [], [l.to_dict() for l in report.leads]
    assert report.files_minified == 1
    assert report.files_read == 0
    assert report.verdict() == "UNSUPPORTED"
    assert "bundled" in report.reason()


def test_a_tree_that_read_nothing_is_unsupported_not_clean(tmp_path):
    report = analyze_tree(tmp_path)
    assert report.files_read == 0
    assert report.verdict() == "UNSUPPORTED"
    assert "no analysable source" in report.reason()


def test_a_bundle_beside_source_does_not_hide_the_source_leads(tmp_path):
    """The guarded direction: refusing bundles must not suppress a real lead in real
    source sitting beside one."""
    source = FIXTURES / "web3_vuln"
    for path in source.rglob("*"):
        if path.is_file():
            (tmp_path / path.relative_to(source)).write_text(
                path.read_text(encoding="utf-8"), encoding="utf-8"
            )
    bundle = (FIXTURES / "web3_minified" / "bundle.min.js").read_text(encoding="utf-8")
    (tmp_path / "bundle.min.js").write_text(bundle, encoding="utf-8")

    report = analyze_tree(tmp_path)
    assert report.verdict() == "LEADS"
    assert report.files_minified == 1
    assert report.leads
    assert all(lead.file != "bundle.min.js" for lead in report.leads)


def test_the_cli_exits_two_when_nothing_analysable_was_read():
    """A caller must not read 'nothing readable' as 'no leads'."""
    from blackheart.cli import main

    assert main(["web3", str(FIXTURES / "web3_minified")]) == 2
    assert main(["web3", str(FIXTURES / "web3_vuln")]) == 0


def test_a_small_bundle_is_refused_by_line_density():
    """The real build's smallest chunk is 879 bytes in 4 lines (a 544-character line).
    Every size-based signal misses it, so newline density decides."""
    line = ";!function(){var e=globalThis,n=(new e.Error).stack;" + "a" * 500 + "}();"
    text = "\n".join([line, line])
    assert len(text) < 2_000 and max(len(l) for l in text.split("\n")) < 2_000
    assert is_minified(text)


def test_formatted_source_is_never_refused():
    """The guarded direction: the refusal must not swallow real code."""
    for path in (FIXTURES / "web3_vuln" / "app.js", FIXTURES / "web3_guarded" / "app.js"):
        assert not is_minified(path.read_text(encoding="utf-8")), path


def test_a_minified_bundle_rewrapped_with_short_lines_is_refused():
    """A minified file re-wrapped so every line is short is still dense: whitespace
    density decides, not line length."""
    chunk = "a=1;b=2;c=a+b;d(c,b);" * 8
    text = "\n".join([chunk] * 6)
    assert max(len(l) for l in text.split("\n")) < 200
    assert is_minified(text)


def test_a_bundle_preamble_is_refused_however_it_is_formatted():
    """The bundler's own preamble survives formatting, so a well-indented bundle is
    still refused when its whitespace looks like source."""
    text = "globalThis.TURBOPACK = globalThis.TURBOPACK || [];\n" + "\n".join(
        f"  const module{i} = require('dep{i}');" for i in range(80)
    )
    assert is_minified(text)


def test_source_carrying_a_long_data_uri_is_not_refused():
    """The false refusal this rule must never cause: a real source file whose one long
    line is a data URI, not a bundle."""
    body = "\n".join(
        f"  const value{i} = compute({i}); // a normal line of source" for i in range(200)
    )
    uri = "const IMAGE = 'data:image/png;base64," + "A" * 3000 + "';"
    text = body + "\n" + uri + "\n"
    assert not is_minified(text)
