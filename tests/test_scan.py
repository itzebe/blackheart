"""The universal scanner opens every supported language and never calls an unread one clean.

The load-bearing tests are the vulnerable/guarded twins: each rule must fire on
the vulnerable shape and stay silent on the safe one. That is what keeps the
pack a detector rather than a keyword grep.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.objectives import _OBJECTIVE_CATALOG
from blackheart.scan import (
    ALLOWED,
    RULES,
    SCANNED,
    SUPPORTED_LANGUAGES,
    UNSUPPORTED,
    all_rules,
    scan_text,
    scan_tree,
)


# (language, filename, vulnerable, guarded, vulnerable_rule, guarded_rule)
TWINS = [
    ("Solidity", "a.sol",
     "contract C { function f() public { require(tx.origin == owner); } }\n",
     "contract C { function f() public { require(msg.sender == owner); } }\n",
     "sol-tx-origin", "sol-tx-origin"),
    ("Vyper", "a.vy",
     "@external\ndef f():\n    self.x = 1\n",
     "@external\n@nonreentrant\ndef f():\n    self.x = 1\n",
     "vy-missing-nonreentrant", "vy-missing-nonreentrant"),
    ("Move", "a.move",
     "public(friend) fun f() {}\n",
     "public fun f() {}\n",
     "move-public-friend", "move-public-friend"),
    ("Move", "b.move",
     "let a = signer::address_of(s);\n",
     "let a = signer::address_of(s);\nassert!(a == owner, 1);\n",
     "move-signer-no-assert", "move-signer-no-assert"),
    ("Cairo", "a.cairo",
     "#[external]\nfn f() {}\n",
     "#[internal]\nfn f() {}\n",
     "cairo-external", "cairo-external"),
    ("Cairo", "b.cairo",
     "let c = get_caller_address();\n",
     "let c = get_caller_address();\nassert(c == owner, 'x');\n",
     "cairo-caller", "cairo-caller"),
    ("JavaScript/TypeScript", "a.js", "eval(x)\n", "const v = JSON.parse(x);\n",
     "js-eval", "js-eval"),
    ("JavaScript/TypeScript", "b.js", "jwt.decode(t)\n", "jwt.verify(t, key)\n",
     "js-jwt-decode", "js-jwt-decode"),
    ("Python", "a.py", "import pickle\nx = pickle.loads(b)\n",
     "import json\nx = json.loads(b)\n", "py-pickle", "py-pickle"),
    ("Python", "b.py", "import yaml\nx = yaml.load(b)\n",
     "import yaml\nx = yaml.load(b, Loader=yaml.SafeLoader)\n",
     "py-yaml-load", "py-yaml-load"),
    ("Python", "c.py", "import subprocess\nsubprocess.run(c, shell=True)\n",
     "import subprocess\nsubprocess.run([c])\n",
     "py-subprocess-shell", "py-subprocess-shell"),
    ("C/C++", "a.c", "strcpy(dst, src);\n", "strncpy(dst, src, n);\n",
     "c-strcpy", "c-strcpy"),
    ("Java", "a.java", "Runtime.getRuntime().exec(cmd);\n", 'String s = "x";\n',
     "java-runtime-exec", "java-runtime-exec"),
    ("PHP", "a.php", "<?php eval($x); ?>\n", "<?php echo $x; ?>\n",
     "php-eval", "php-eval"),
    ("Ruby", "a.rb", "eval(x)\n", "puts x\n", "rb-eval", "rb-eval"),
    ("C#", "a.cs", "Process.Start(cmd);\n", "Console.WriteLine(x);\n",
     "cs-process", "cs-process"),
    ("Go", "a.go", "exec.Command(cmd)\n", "fmt.Println(x)\n",
     "go-exec", "go-exec"),
    ("Rust/Substrate", "a.rs", "let x = unsafe { y };\n", "let x = y;\n",
     "rs-unsafe", "rs-unsafe"),
    ("TON FunC/Tact", "a.tact", "receive(msg: String) {}\n", "fun f() {}\n",
     "tact-receive", "tact-receive"),
]


@pytest.mark.parametrize(
    "language,filename,vulnerable,guarded,vuln_rule,guarded_rule", TWINS
)
def test_vulnerable_fires_and_guarded_twin_is_clean(
    language, filename, vulnerable, guarded, vuln_rule, guarded_rule
):
    fired = scan_text(vulnerable, filename, language)
    assert any(f.rule == vuln_rule for f in fired), (
        f"{vuln_rule} did not fire; got {sorted({f.rule for f in fired})}"
    )
    clean = scan_text(guarded, filename, language)
    assert not any(f.rule == guarded_rule for f in clean), (
        f"{guarded_rule} fired on the guarded twin: {[f.evidence for f in clean]}"
    )


def test_every_rule_maps_to_a_known_category():
    for rule in all_rules():
        assert rule.category in _OBJECTIVE_CATALOG, rule.name


def test_rule_names_are_unique():
    names = [rule.name for rule in all_rules()]
    assert len(names) == len(set(names))


def test_supported_languages_have_a_pack():
    for language in SUPPORTED_LANGUAGES:
        assert RULES[language], language


def test_coverage_blocks_an_unsupported_production_language(tmp_path: Path):
    (tmp_path / "a.py").write_text("print(1)\n")
    (tmp_path / "b.kt").write_text("fun f() {}\n")
    report = scan_tree(tmp_path)
    assert report.verdict == "BLOCKED"
    kotlin = next(c for c in report.coverage if c.language == "Kotlin")
    assert kotlin.status == UNSUPPORTED and kotlin.blocked


def test_allow_unscanned_is_partial_not_clean(tmp_path: Path):
    (tmp_path / "b.kt").write_text("fun f() {}\n")
    report = scan_tree(tmp_path, allow_unscanned=["Kotlin"])
    assert report.verdict == "PARTIAL"
    kotlin = next(c for c in report.coverage if c.language == "Kotlin")
    assert kotlin.status == ALLOWED and not kotlin.blocked


def test_supported_language_is_scanned(tmp_path: Path):
    (tmp_path / "a.py").write_text("import pickle\npickle.loads(x)\n")
    report = scan_tree(tmp_path)
    assert report.verdict == "SCANNED"
    assert any(f.rule == "py-pickle" for f in report.flags)


def test_test_and_doc_trees_are_skipped(tmp_path: Path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "a.py").write_text("import pickle\npickle.loads(x)\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "b.py").write_text("import pickle\npickle.loads(x)\n")
    report = scan_tree(tmp_path)
    assert report.flags == ()


def test_generic_secret_runs_on_non_source_text(tmp_path: Path):
    (tmp_path / "a.txt").write_text("key = AKIAABCDEFGHIJKLMNOP\n")
    report = scan_tree(tmp_path)
    assert any(f.rule == "secret-aws-access-key" for f in report.flags)


def test_language_filter(tmp_path: Path):
    (tmp_path / "a.py").write_text("import pickle\npickle.loads(x)\n")
    (tmp_path / "b.js").write_text("eval(x)\n")
    report = scan_tree(tmp_path, languages=["Python"])
    assert report.scanned_languages == ("Python",)
    assert all(f.path.endswith(".py") for f in report.flags)


def test_dedup_same_line(tmp_path: Path):
    (tmp_path / "a.py").write_text("eval(eval(x))\n")
    report = scan_tree(tmp_path)
    py_eval = [f for f in report.flags if f.rule == "py-eval"]
    assert len(py_eval) == 1


def test_cli_json_and_fail_on_lead(tmp_path: Path):
    (tmp_path / "a.py").write_text("import pickle\npickle.loads(x)\n")
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "scan", str(tmp_path), "--json"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["verdict"] == "SCANNED"
    assert any(f["rule"] == "py-pickle" for f in data["flags"])

    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "scan", str(tmp_path), "--fail-on-lead"],
        capture_output=True, text=True,
    )
    assert result.returncode == 1


def test_cli_blocks_unsupported_language(tmp_path: Path):
    (tmp_path / "b.kt").write_text("fun f() {}\n")
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "scan", str(tmp_path)],
        capture_output=True, text=True,
    )
    assert result.returncode == 2
    assert "BLOCKED" in result.stdout


def test_arsenal_plan_names_the_scan_packs(tmp_path: Path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.move").write_text("module M {}\n")
    from blackheart.arsenal import plan, render_markdown

    target = plan(tmp_path)
    assert "Python" in target.scan_packs
    assert "Move" in target.scan_packs
    assert "blackheart scan" in render_markdown(target, [])
