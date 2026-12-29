"""`blackheart ground --self`: the repository's own documents are claims too.

The documents an agent writes are the ones nobody audits, and a hallucinated path,
test or command in them is read by the next agent as fact. The gate must therefore
(a) pass on this repository as it stands, (b) fail on an invented citation, and
(c) not fail on a reference to a third-party tree it cannot check from here --
otherwise the operator learns to ignore it.
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart.grounding import audit_repository, documentation_paths
from blackheart.grounding.selfaudit import GROUNDED, SelfAudit

REPO = Path(__file__).resolve().parents[1]


def _tree(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_this_repository_grounds_its_own_documentation():
    report = audit_repository(REPO)
    assert report.documents, "the documentation set must not be empty"
    assert report.claims > 500, report.verdict_line()
    assert report.ok, report.render()


def test_an_invented_path_is_a_hallucination_and_exits_2(tmp_path):
    _tree(tmp_path, "README.md", "The rule lives in blackheart/nowhere.py:12.\n")
    report = audit_repository(tmp_path)
    assert not report.ok
    assert report.ungrounded == 1
    assert report.exit_code == 2
    assert "HALLUCINATED" in report.verdict_line()


def test_an_invented_command_is_a_hallucination(tmp_path):
    _tree(tmp_path, "docs/A.md", "Run `blackheart frobnicate --all` to begin.\n")
    report = audit_repository(tmp_path)
    assert not report.ok, report.render()
    assert report.ungrounded == 1


def test_a_citation_past_the_end_of_its_file_is_contradicted(tmp_path):
    source = tmp_path / "blackheart" / "thing.py"
    source.parent.mkdir(parents=True)
    source.write_text("def real_name():\n    return 1\n", encoding="utf-8")
    _tree(tmp_path, "docs/B.md", "The entry point is `blackheart/thing.py:99`.\n")
    report = audit_repository(tmp_path)
    assert not report.ok, report.render()
    assert report.contradicted == 1
    assert "past the end" in report.render()


def test_an_external_reference_is_counted_not_failed(tmp_path):
    # A target's own tree is not this repository: the path cannot be resolved
    # here, so it is UNVERIFIABLE -- never a hallucination, never grounded.
    _tree(tmp_path, "docs/C.md",
          "The bug is in `external:bughunter/tools/scope_checker.py` of the target.\n")
    report = audit_repository(tmp_path)
    assert report.ok, report.render()
    assert report.unverifiable == 1
    assert report.grounded == 0


def test_a_document_with_no_reference_makes_no_claim(tmp_path):
    _tree(tmp_path, "docs/D.md", "A prose document that cites nothing at all.\n")
    report = audit_repository(tmp_path)
    assert report.ok
    assert report.documents[0].claims == 0


def test_only_documentation_is_read(tmp_path):
    _tree(tmp_path, "docs/E.md", "See `blackheart/real.py:1`.\n")
    _tree(tmp_path, "vendor/notes.md", "See `blackheart/gone.py:1`.\n")
    _tree(tmp_path, "node_modules/pkg/README.md", "See `blackheart/gone.py:1`.\n")
    (tmp_path / "blackheart").mkdir()
    (tmp_path / "blackheart" / "real.py").write_text("x = 1\n", encoding="utf-8")
    paths = documentation_paths(tmp_path)
    names = [p.relative_to(tmp_path).as_posix() for p in paths]
    assert names == ["docs/E.md"], names
    assert audit_repository(tmp_path).ok


def test_the_cli_renders_json_and_returns_its_exit_code(tmp_path, capsys, monkeypatch):
    from blackheart import cli

    _tree(tmp_path, "README.md", "A prose document with no citation.\n")
    monkeypatch.chdir(tmp_path)
    code = cli.main(["ground", "--self", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["ok"] is True
    assert payload["documents"][0]["path"] == "README.md"

    _tree(tmp_path, "docs/Bad.md", "See `blackheart/missing.py:3`.\n")
    code = cli.main(["ground", "--self"])
    out = capsys.readouterr().out
    assert code == 2
    assert "HALLUCINATED" in out
    assert "blackheart/missing.py" in out


def test_the_status_vocabulary_matches_the_gate():
    from blackheart.grounding import audit

    assert GROUNDED == audit.GROUNDED
    assert isinstance(SelfAudit().documents, list)
