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
    DISPOSITIONS,
    RULES,
    SUPPORTED_LANGUAGES,
    UNSUPPORTED,
    all_rules,
    scan_text,
    scan_tree,
    to_sarif,
    triage_flag,
)


# (language, filename, vulnerable, guarded, vulnerable_rule, guarded_rule)
TWINS = [
    ("Solidity", "collateral.sol",
     "contract C { mapping(address=>uint) collateral; function deposit(uint a) external { collateral[msg.sender] += a; } }\n",
     "contract C { mapping(address=>uint) collateral; function deposit(uint a) external { token.transferFrom(msg.sender, address(this), a); collateral[msg.sender] += a; } }\n",
     "sol-fabricated-collateral", "sol-fabricated-collateral"),
    ("Solidity", "reward.sol",
     "contract C { mapping(address=>uint) volume; function trade(uint a) external { volume[msg.sender] += a; } }\n",
     "contract C { mapping(address=>uint) volume; function trade(uint a) external { uint fee = a * feeRate; volume[msg.sender] += a; } }\n",
     "sol-wash-trade-reward", "sol-wash-trade-reward"),
    ("Solidity", "a.sol",
     "contract C { function f() public { require(tx.origin == owner); } }\n",
     "contract C { function f() public { require(msg.sender == owner); } }\n",
     "sol-tx-origin", "sol-tx-origin"),
    ("Solidity", "mint.sol",
     "contract C { uint256 s; function mint(address to, uint256 a) external { s += a; } }\n",
     "contract C { uint256 s; function mint(address to, uint256 a) external onlyOwner { s += a; } }\n",
     "sol-unguarded-mint", "sol-unguarded-mint"),
    ("Solidity", "own.sol",
     "contract C { address o; function setOwner(address n) external { o = n; } }\n",
     "contract C { address o; function setOwner(address n) external onlyOwner { o = n; } }\n",
     "sol-unguarded-owner-setter", "sol-unguarded-owner-setter"),
    ("Solidity", "send.sol",
     "contract C { function f(address payable x) external { x.send(1); } }\n",
     "contract C { function f(address payable x) external { require(x.send(1)); } }\n",
     "sol-unchecked-send", "sol-unchecked-send"),
    ("Solidity", "init.sol",
     "contract C { address o; function initialize() external { o = msg.sender; } }\n",
     "contract C { address o; function initialize() external initializer { o = msg.sender; } }\n",
     "sol-proxy-init", "sol-proxy-init"),
    ("Solidity", "oracle.sol",
     "contract C { function p() external { (,int a,,,) = feed.latestRoundData(); } }\n",
     "contract C { function p() external { (,int a,,,uint updatedAt) = feed.latestRoundData(); require(updatedAt > 0); } }\n",
     "sol-oracle-staleness", "sol-oracle-staleness"),
    ("Solidity", "flash.sol",
     "contract C { function onFlashLoan(address i, uint256 a) external returns (bool) { return true; } }\n",
     "contract C { function onFlashLoan(address i, uint256 a) external returns (bool) { require(msg.sender == pool); return true; } }\n",
     "sol-flashloan-callback", "sol-flashloan-callback"),
    ("Solidity", "val.sol",
     "contract C { function f(address payable x) external { x.call{value: 1}(\"\"); } }\n",
     "contract C { function f(address payable x) external nonReentrant { x.call{value: 1}(\"\"); } }\n",
     "sol-call-value-no-guard", "sol-call-value-no-guard"),
    ("Solidity", "reenter.sol",
     "contract C {\n    mapping(address=>uint) b;\n    function f() external\n    { msg.sender.call(\"\"); b[msg.sender] = 0; }\n}\n",
     "contract C {\n    mapping(address=>uint) b;\n    function f() external nonReentrant\n    { msg.sender.call(\"\"); b[msg.sender] = 0; }\n}\n",
     "sol-call-out-no-guard", "sol-call-out-no-guard"),
    ("Vyper", "a.vy",
     "@external\ndef f():\n    self.x = 1\n    tkn.transfer(msg.sender, 1)\n",
     "@external\n@nonreentrant\ndef f():\n    self.x = 1\n    tkn.transfer(msg.sender, 1)\n",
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
    ("Kotlin", "a.kt", "Runtime.getRuntime().exec(cmd);\n", "println(x)\n",
     "kt-runtime-exec", "kt-runtime-exec"),
    ("Swift", "a.swift", "let p = Process()\n", "let x = 1\n",
     "sw-process", "sw-process"),
    ("Scala", "a.scala", "Runtime.getRuntime().exec(cmd);\n", "println(x)\n",
     "sc-runtime-exec", "sc-runtime-exec"),
    ("Dart", "a.dart", "Process.run(cmd);\n", "print(x);\n",
     "dart-process", "dart-process"),
    ("Elixir", "a.ex", "Code.eval_string(x)\n", "IO.puts(x)\n",
     "ex-eval", "ex-eval"),
    ("Perl", "a.pl", "system($cmd);\n", "print $x;\n",
     "pl-system", "pl-system"),
    ("Lua", "a.lua", "os.execute(cmd)\n", "print(x)\n",
     "lua-execute", "lua-execute"),
    ("Zig", "a.zig", "std.ChildProcess\n", "const x = 1;\n",
     "zig-child-process", "zig-child-process"),
    ("Objective-C", "a.m", "system(cmd);\n", 'NSLog(@"x");\n',
     "objc-system", "objc-system"),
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


def test_an_unguarded_setter_beside_a_guarded_one_still_fires():
    # Regression: the guard window reached back two lines and picked up a
    # neighbouring function's `onlyOwner`, silently suppressing a real unguarded
    # setter -- a false negative on a High rule, the dangerous direction.
    src = (
        "contract C {\n"
        "    address o;\n"
        "    function setAdmin(address n)\n"
        "        external\n"
        "        onlyOwner\n"
        "    { o = n; }\n"
        "    function transferOwnership(address n) external { o = n; }\n"
        "}\n"
    )
    fired = scan_text(src, "adj.sol", "Solidity")
    owner_lines = sorted(f.line for f in fired if f.rule == "sol-unguarded-owner-setter")
    assert owner_lines == [7], (
        "an unguarded transferOwnership two lines below a guarded setAdmin must "
        f"still fire; got lines {owner_lines}"
    )


def test_a_call_out_function_beside_a_guarded_one_still_fires():
    # Regression: the same ±2-line window reached back into the previous
    # function's `nonReentrant`, suppressing an unguarded call-then-write (a
    # false negative on a Medium reentrancy rule).
    src = (
        "contract C {\n"
        "    mapping(address=>uint) b;\n"
        "    function g() external nonReentrant\n"
        "    { msg.sender.call(\"\"); b[msg.sender] = 0; }\n"
        "    function f() external\n"
        "    { msg.sender.call(\"\"); b[msg.sender] = 0; }\n"
        "}\n"
    )
    fired = scan_text(src, "adj.sol", "Solidity")
    lines = sorted(f.line for f in fired if f.rule == "sol-call-out-no-guard")
    assert lines == [5], lines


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
    (tmp_path / "b.hs").write_text("main = pure ()\n")
    report = scan_tree(tmp_path)
    assert report.verdict == "BLOCKED"
    haskell = next(c for c in report.coverage if c.language == "Haskell")
    assert haskell.status == UNSUPPORTED and haskell.blocked


def test_allow_unscanned_is_partial_not_clean(tmp_path: Path):
    (tmp_path / "b.hs").write_text("main = pure ()\n")
    report = scan_tree(tmp_path, allow_unscanned=["Haskell"])
    assert report.verdict == "PARTIAL"
    haskell = next(c for c in report.coverage if c.language == "Haskell")
    assert haskell.status == ALLOWED and not haskell.blocked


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


def test_a_product_lib_directory_is_scanned_for_its_own_language(tmp_path: Path):
    """`lib/` is product source in JavaScript, not a vendored tree.

    npm/cli keeps every command under `lib/`; pruning it for all languages made a
    scan report SCANNED while the product code was never opened.
    """
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "index.js").write_text(
        "const { exec } = require('child_process')\nexec(cmd, { shell: true })\n"
    )
    report = scan_tree(tmp_path)
    js = next(c for c in report.coverage if c.language == "JavaScript/TypeScript")
    assert js.files == 1
    assert any(f.rule == "js-shell-true" and f.path.endswith("lib/index.js")
               for f in report.flags)


def test_a_foundry_lib_is_still_vendored_for_solidity(tmp_path: Path):
    """A Foundry dependency under `lib/` is not the target's own code."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Main.sol").write_text("contract Main { function f() external {} }\n")
    dep = tmp_path / "lib" / "dep" / "src"
    dep.mkdir(parents=True)
    (dep / "Dep.sol").write_text("contract Dep { function f() external {} }\n")
    report = scan_tree(tmp_path)
    solidity = next(c for c in report.coverage if c.language == "Solidity")
    assert solidity.files == 1


def test_lib_is_judged_per_language_in_one_tree(tmp_path: Path):
    """The same `lib/` is product for JavaScript and vendored for Solidity."""
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "app.js").write_text("eval(userInput)\n")
    (lib / "Dep.sol").write_text("contract Dep { function f() external {} }\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Main.sol").write_text("contract Main { function f() external {} }\n")
    report = scan_tree(tmp_path)
    counts = {c.language: c.files for c in report.coverage}
    assert counts["JavaScript/TypeScript"] == 1
    assert counts["Solidity"] == 1


def test_a_foundry_tree_vendors_lib_for_every_language(tmp_path: Path):
    """A declared Foundry project's `lib/` is dependencies, including its JS."""
    (tmp_path / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.js").write_text("eval(userInput)\n")
    dep = tmp_path / "lib" / "dep" / "scripts"
    dep.mkdir(parents=True)
    (dep / "deploy.js").write_text("eval(userInput)\n")
    report = scan_tree(tmp_path)
    js = next(c for c in report.coverage if c.language == "JavaScript/TypeScript")
    assert js.files == 1
    assert all("lib/dep" not in f.path for f in report.flags)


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
    (tmp_path / "b.hs").write_text("main = pure ()\n")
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


# -- static triage --------------------------------------------------------- #

def test_triage_reachable_unguarded():
    text = "def handle(request):\n    cmd = request.args['cmd']\n    os.system(cmd)\n"
    flag = next(f for f in scan_text(text, "a.py", "Python") if f.rule == "py-subprocess-shell")
    assert triage_flag(flag, text, "Python").disposition == "REACHABLE_UNGUARDED"


def test_triage_guarded():
    text = (
        "def handle(request):\n"
        "    require(request.user.is_admin)\n"
        "    os.system(request.args['cmd'])\n"
    )
    flag = next(f for f in scan_text(text, "b.py", "Python") if f.rule == "py-subprocess-shell")
    assert triage_flag(flag, text, "Python").disposition == "GUARDED"


def test_triage_not_entry():
    text = "contract C { function helper(uint x) internal { require(tx.origin == owner); } }\n"
    flag = next(f for f in scan_text(text, "c.sol", "Solidity") if f.rule == "sol-tx-origin")
    assert triage_flag(flag, text, "Solidity").disposition == "NOT_ENTRY"


def test_triage_is_carried_on_the_report(tmp_path: Path):
    (tmp_path / "a.py").write_text(
        "def handle(request):\n    os.system(request.args['cmd'])\n"
    )
    report = scan_tree(tmp_path)
    assert report.triage
    assert report.triage[0].disposition in DISPOSITIONS
    assert report.to_dict()["triage"][0]["disposition"] == report.triage[0].disposition


# -- SARIF ----------------------------------------------------------------- #

def test_sarif_marks_leads(tmp_path: Path):
    (tmp_path / "a.py").write_text(
        "def handle(request):\n    os.system(request.args['cmd'])\n"
    )
    sarif = to_sarif(scan_tree(tmp_path))
    assert sarif["version"] == "2.1.0"
    result = sarif["runs"][0]["results"][0]
    assert result["properties"]["lead"] is True
    assert result["properties"]["triage"] in DISPOSITIONS


def test_cli_sarif_stdout(tmp_path: Path):
    (tmp_path / "a.py").write_text(
        "def handle(request):\n    os.system(request.args['cmd'])\n"
    )
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "scan", str(tmp_path), "--sarif", "-"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["properties"]["lead"] is True


def test_the_nonreentrant_rule_needs_an_outbound_call():
    # A decorator alone says nothing: a getter or a plain setter cannot be
    # re-entered into a state change. The rule fired on every ``@external``
    # (842 leads on crvUSD, 270 in interfaces/) before the body was read.
    text = (
        "@external\ndef getter() -> uint256:\n    return self.x\n\n"
        "@external\ndef mover():\n    self.x = 1\n\n"
        "@external\ndef caller():\n    self.x = 1\n    tkn.transfer(msg.sender, 1)\n"
    )
    fired = [f for f in scan_text(text, "a.vy", "Vyper")
             if f.rule == "vy-missing-nonreentrant"]
    assert [f.function for f in fired] == ["caller"]


def test_a_call_out_then_a_write_without_a_reentrancy_guard_is_a_lead():
    vuln = ('contract C {\n    mapping(address => uint256) balance;\n'
            '    function f(address t) external {\n'
            '        t.call("");\n        balance[msg.sender] = 0;\n    }\n}\n')
    guarded = ('contract C {\n    mapping(address => uint256) balance;\n'
               '    function f(address t) external nonReentrant {\n'
               '        t.call("");\n        balance[msg.sender] = 0;\n    }\n}\n')
    assert any(f.rule == "sol-call-out-no-guard" for f in scan_text(vuln, "C.sol", "Solidity"))
    assert not any(f.rule == "sol-call-out-no-guard"
                   for f in scan_text(guarded, "C.sol", "Solidity"))


def test_an_access_modifier_is_not_a_reentrancy_lead():
    # The rule asks what an *unprivileged* attacker can do. A function only the
    # owner (or a role, or the bridge) can call is not reachable by that actor,
    # so it is not a lead. ``onlyWhenPaused`` is the named false negative.
    guarded = ('contract C {\n    address public owner;\n    mapping(address => uint256) balance;\n'
               '    function f(address t) external onlyOwner {\n'
               '        t.call("");\n        balance[msg.sender] = 0;\n    }\n}\n')
    assert not any(f.rule == "sol-call-out-no-guard"
                   for f in scan_text(guarded, "C.sol", "Solidity"))


def test_checks_effects_interactions_is_not_a_reentrancy_lead():
    # The write happens before the call, so a re-entrant callee sees finished
    # state: the safe pattern, and not a lead. A write *after* the call is.
    cei = ('contract C {\n    mapping(address => uint256) balance;\n'
           '    function f(address t) external {\n'
           '        balance[msg.sender] = 0;\n        t.call("");\n    }\n}\n')
    after = ('contract C {\n    mapping(address => uint256) balance;\n'
             '    function f(address t) external {\n'
             '        t.call("");\n        balance[msg.sender] -= 1;\n    }\n}\n')
    assert not any(f.rule == "sol-call-out-no-guard" for f in scan_text(cei, "C.sol", "Solidity"))
    assert any(f.rule == "sol-call-out-no-guard" for f in scan_text(after, "C.sol", "Solidity"))


def test_a_missing_scan_path_is_refused_not_reported_clean(tmp_path):
    from blackheart.cli import main

    assert main(["scan", str(tmp_path / "gone")]) == 2


def test_an_empty_tree_is_not_a_clean_scan(tmp_path):
    from blackheart.cli import main

    assert main(["scan", str(tmp_path)]) == 2


def test_a_view_and_a_plain_getter_are_not_reentrancy_leads():
    view = ('contract C {\n    function f(address t) external view returns (bool) {\n'
            '        (bool ok,) = t.staticcall("");\n        return ok;\n    }\n}\n')
    getter = "contract C {\n    uint256 public x;\n    function f() external returns (uint256) {\n        return x;\n    }\n}\n"
    assert not any(f.rule == "sol-call-out-no-guard" for f in scan_text(view, "C.sol", "Solidity"))
    assert not any(f.rule == "sol-call-out-no-guard" for f in scan_text(getter, "C.sol", "Solidity"))


def test_the_body_check_reads_every_language():
    # The mechanism is not Vyper-only: a brace language and an indented one get
    # the same function-body filter, and a language with no reader is never
    # filtered (a rule is not suppressed for a body nobody claimed to read).
    from blackheart.scan.engine import _body_span

    sol = 'contract C {\n    function f() external {\n        token.transfer(a, b);\n    }\n}\n'
    assert "token.transfer" in _body_span(sol, sol.index("external"), "Solidity")
    rs = "impl V {\n    fn f(&self) {\n        transfer(a);\n    }\n}\n"
    assert "transfer" in _body_span(rs, rs.index("fn f"), "Rust/Substrate")
    py = "class C:\n    def f(self):\n        transfer(a)\n"
    assert "transfer" in _body_span(py, py.index("def f"), "Python")
    assert _body_span(py, py.index("def f"), "Elixir") is None
