"""A declarative reproduction is executed in the language's own runtime.

The interpreted breadth languages get a ``fork-repro``-shaped adapter: the
operator supplies the source, class and steps, and the harness replays them and
checks conservation. The guarded twin is the discriminating control.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.repro.lang import (
    LanguageReproSpec,
    render_harness,
    run_language_repro,
)

VULNERABLE_PY = """
class Token:
    def __init__(self):
        self.balances = {}
        self.total = 0

    def transfer(self, sender, to, amount):
        self.balances[to] += amount
"""

GUARDED_PY = """
class Token:
    def __init__(self):
        self.balances = {}
        self.total = 0

    def transfer(self, sender, to, amount):
        if self.balances[sender] < amount:
            raise ValueError("insufficient")
        self.balances[sender] -= amount
        self.balances[to] += amount
"""

needs_python = pytest.mark.skipif(shutil.which("python3") is None,
                                  reason="python3 is not installed")


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _spec(path: Path, args, language="python", cls="Token") -> LanguageReproSpec:
    return LanguageReproSpec.from_dict({
        "language": language, "source": str(path), "class_name": cls,
        "steps": [{"action": "transfer", "args": list(args)}],
    })


@needs_python
def test_python_source_is_reproduced(tmp_path: Path):
    path = _write(tmp_path, "token.py", VULNERABLE_PY)
    outcome = run_language_repro(_spec(path, ["alice", "alice", 1]))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["after"] != outcome.observed["total"]


@needs_python
def test_python_guarded_twin_does_not_reproduce(tmp_path: Path):
    path = _write(tmp_path, "token.py", GUARDED_PY)
    outcome = run_language_repro(_spec(path, ["bob", "alice", 1]))
    assert outcome.status == "FAIL", outcome.detail


CTOR_MINT_PY = """
class Token:
    def __init__(self, name, symbol, total_supply):
        self.name = name
        self.symbol = symbol
        self.total_supply = total_supply
        self.balances = {}

    def mint(self, to, amount):
        self.balances[to] = self.balances.get(to, 0) + amount
        self.total_supply += amount
"""


@needs_python
def test_python_repro_constructs_required_init_args(tmp_path: Path):
    path = _write(tmp_path, "token.py", CTOR_MINT_PY)
    outcome = run_language_repro(LanguageReproSpec.from_dict({
        "language": "python", "source": str(path), "class_name": "Token",
        "invariant": "supply-authorization",
        "steps": [{"action": "mint", "args": ["alice", 1]}],
    }))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["invariant"] == "supply-authorization"


@needs_python
def test_python_repro_conservation_with_required_init_args(tmp_path: Path):
    path = _write(tmp_path, "token.py", """
class Token:
    def __init__(self, name, total_supply):
        self.name = name
        self.total_supply = total_supply
        self.balances = {}

    def transfer(self, sender, to, amount):
        self.balances[to] += amount
""")
    outcome = run_language_repro(LanguageReproSpec.from_dict({
        "language": "python", "source": str(path), "class_name": "Token",
        "invariant": "conservation",
        "steps": [{"action": "transfer", "args": ["alice", "alice", 1]}],
    }))
    assert outcome.status == "REPRODUCED", outcome.detail


def test_ruby_harness_renders_the_steps(tmp_path: Path):
    path = _write(tmp_path, "token.rb", "class Token\nend\n")
    harness = render_harness(_spec(path, ["alice", "alice", 1], language="ruby"))
    assert "Object.const_get" in harness
    assert '"action" => "transfer"' in harness


def test_php_harness_renders_the_steps(tmp_path: Path):
    path = _write(tmp_path, "token.php", "<?php\nclass Token {}\n")
    harness = render_harness(_spec(path, ["alice", "alice", 1], language="php"))
    assert "call_user_func_array" in harness
    assert '"action" => "transfer"' in harness


def test_unsupported_language_is_unavailable():
    spec = LanguageReproSpec(language="cobol", source="x.cob", class_name="T")
    assert run_language_repro(spec).status == "UNAVAILABLE"


def test_missing_runtime_is_unavailable(tmp_path: Path, monkeypatch):
    path = _write(tmp_path, "token.py", VULNERABLE_PY)
    monkeypatch.setattr("blackheart.repro.lang.shutil.which", lambda _n: None)
    assert run_language_repro(_spec(path, ["alice", "alice", 1])).status == "UNAVAILABLE"


@needs_python
def test_cli_lang_repro_reproduces(tmp_path: Path):
    path = _write(tmp_path, "token.py", VULNERABLE_PY)
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps({
        "language": "python", "source": str(path), "class_name": "Token",
        "steps": [{"action": "transfer", "args": ["alice", "alice", 1]}],
    }), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "lang-repro",
         "--spec", str(spec_path), "--json"],
        capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["status"] == "REPRODUCED"


VULNERABLE_JAVA = """
import java.util.HashMap;
import java.util.Map;

public class Token {
    public Map<String, Integer> balances = new HashMap<>();
    public int total = 0;

    public void transfer(String from, String to, int amount) {
        balances.put(to, balances.getOrDefault(to, 0) + amount);
    }
}
"""

GUARDED_JAVA = """
import java.util.HashMap;
import java.util.Map;

public class Token {
    public Map<String, Integer> balances = new HashMap<>();
    public int total = 0;

    public void transfer(String from, String to, int amount) {
        int bal = balances.getOrDefault(from, 0);
        if (bal < amount) throw new IllegalArgumentException("insufficient");
        balances.put(from, bal - amount);
        balances.put(to, balances.getOrDefault(to, 0) + amount);
    }
}
"""

needs_java = pytest.mark.skipif(
    shutil.which("javac") is None or shutil.which("java") is None,
    reason="the JDK is not installed")


@needs_java
def test_java_source_is_reproduced(tmp_path: Path):
    path = _write(tmp_path, "Token.java", VULNERABLE_JAVA)
    outcome = run_language_repro(_spec(path, ["alice", "alice", 1], language="java"))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["after"] != outcome.observed["total"]


@needs_java
def test_java_guarded_twin_does_not_reproduce(tmp_path: Path):
    path = _write(tmp_path, "Token.java", GUARDED_JAVA)
    outcome = run_language_repro(_spec(path, ["bob", "alice", 1], language="java"))
    assert outcome.status == "FAIL", outcome.detail


def test_java_missing_jdk_is_unavailable(tmp_path: Path, monkeypatch):
    path = _write(tmp_path, "Token.java", VULNERABLE_JAVA)
    monkeypatch.setattr("blackheart.repro.lang.shutil.which", lambda _n: None)
    outcome = run_language_repro(_spec(path, ["alice", "alice", 1], language="java"))
    assert outcome.status == "UNAVAILABLE"


VULNERABLE_CS = """
using System.Collections.Generic;

public class Token {
    public Dictionary<string, int> balances = new Dictionary<string, int>();
    public int total = 0;

    public void transfer(string from, string to, int amount) {
        int bal = balances.ContainsKey(to) ? balances[to] : 0;
        balances[to] = bal + amount;
    }
}
"""

GUARDED_CS = """
using System.Collections.Generic;

public class Token {
    public Dictionary<string, int> balances = new Dictionary<string, int>();
    public int total = 0;

    public void transfer(string from, string to, int amount) {
        int bal = balances.ContainsKey(from) ? balances[from] : 0;
        if (bal < amount) throw new System.Exception("insufficient");
        balances[from] = bal - amount;
        int toBal = balances.ContainsKey(to) ? balances[to] : 0;
        balances[to] = toBal + amount;
    }
}
"""

needs_csharp = pytest.mark.skipif(
    (shutil.which("mcs") is None and shutil.which("csc") is None)
    or shutil.which("mono") is None,
    reason="the C# toolchain (mcs/csc + mono) is not installed")


@needs_csharp
def test_csharp_source_is_reproduced(tmp_path: Path):
    path = _write(tmp_path, "Token.cs", VULNERABLE_CS)
    outcome = run_language_repro(_spec(path, ["alice", "alice", 1], language="csharp"))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["after"] != outcome.observed["total"]


@needs_csharp
def test_csharp_guarded_twin_does_not_reproduce(tmp_path: Path):
    path = _write(tmp_path, "Token.cs", GUARDED_CS)
    outcome = run_language_repro(_spec(path, ["bob", "alice", 1], language="csharp"))
    assert outcome.status == "FAIL", outcome.detail


def test_csharp_missing_toolchain_is_unavailable(tmp_path: Path, monkeypatch):
    path = _write(tmp_path, "Token.cs", VULNERABLE_CS)
    monkeypatch.setattr("blackheart.repro.lang.shutil.which", lambda _n: None)
    outcome = run_language_repro(_spec(path, ["alice", "alice", 1], language="csharp"))
    assert outcome.status == "UNAVAILABLE"


@needs_python
def test_cli_lang_repro_spec_dir_summarises(tmp_path: Path):
    vuln = _write(tmp_path, "token_vuln.py", VULNERABLE_PY)
    guard = _write(tmp_path, "token_guard.py", GUARDED_PY)
    specs = tmp_path / "specs"
    specs.mkdir()
    (specs / "vuln.json").write_text(json.dumps({
        "language": "python", "source": str(vuln), "class_name": "Token",
        "steps": [{"action": "transfer", "args": ["alice", "alice", 1]}],
    }), encoding="utf-8")
    (specs / "guard.json").write_text(json.dumps({
        "language": "python", "source": str(guard), "class_name": "Token",
        "steps": [{"action": "transfer", "args": ["bob", "alice", 1]}],
    }), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "lang-repro",
         "--spec-dir", str(specs), "--json"],
        capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    statuses = sorted(item["status"] for item in json.loads(proc.stdout))
    assert statuses == ["FAIL", "REPRODUCED"]


@needs_python
def test_cli_lang_repro_cmd_parses_output(tmp_path: Path):
    harness = tmp_path / "harness.py"
    harness.write_text(
        'print(\'REPRODUCED {"before": 200, "after": 201, "total": 200}\')\n',
        encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "lang-repro",
         "--cmd", f"{sys.executable} {harness}", "--json"],
        capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "REPRODUCED"
    assert payload["observed"]["after"] == 201


VULNERABLE_RB = """
class Token
  def initialize
    @balances = {}
    @total = 0
  end
  def transfer(from, to, amount)
    @balances[to] = (@balances[to] || 0) + amount
  end
end
"""

GUARDED_RB = """
class Token
  def initialize
    @balances = {}
    @total = 0
  end
  def transfer(from, to, amount)
    raise "insufficient" if (@balances[from] || 0) < amount
    @balances[from] = (@balances[from] || 0) - amount
    @balances[to] = (@balances[to] || 0) + amount
  end
end
"""

SUPPLY_MINT_RB = """
class Token
  def initialize(name, symbol, total_supply)
    @name = name
    @symbol = symbol
    @total_supply = total_supply
    @balances = {}
  end
  def mint(to, amount)
    @balances[to] = (@balances[to] || 0) + amount
    @total_supply += amount
  end
end
"""

needs_ruby = pytest.mark.skipif(shutil.which("ruby") is None,
                                reason="ruby is not installed")


@needs_ruby
def test_ruby_source_is_reproduced(tmp_path: Path):
    path = _write(tmp_path, "token.rb", VULNERABLE_RB)
    outcome = run_language_repro(_spec(path, ["alice", "alice", 1], language="ruby"))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["after"] != outcome.observed["total"]


@needs_ruby
def test_ruby_guarded_twin_does_not_reproduce(tmp_path: Path):
    path = _write(tmp_path, "token.rb", GUARDED_RB)
    outcome = run_language_repro(_spec(path, ["bob", "alice", 1], language="ruby"))
    assert outcome.status == "FAIL", outcome.detail


@needs_ruby
def test_ruby_supply_witness_reproduces(tmp_path: Path):
    path = _write(tmp_path, "token.rb", SUPPLY_MINT_RB)
    outcome = run_language_repro(LanguageReproSpec.from_dict({
        "language": "ruby", "source": str(path), "class_name": "Token",
        "invariant": "supply-authorization",
        "steps": [{"action": "mint", "args": ["alice", 1]}],
    }))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["invariant"] == "supply-authorization"


VULNERABLE_PHP = """<?php
class Token {
    public $balances = array();
    public $total = 0;
    public function transfer($from, $to, $amount) {
        $this->balances[$to] = ($this->balances[$to] ?? 0) + $amount;
    }
}
"""

GUARDED_PHP = """<?php
class Token {
    public $balances = array();
    public $total = 0;
    public function transfer($from, $to, $amount) {
        if (($this->balances[$from] ?? 0) < $amount) {
            throw new Exception("insufficient");
        }
        $this->balances[$from] = ($this->balances[$from] ?? 0) - $amount;
        $this->balances[$to] = ($this->balances[$to] ?? 0) + $amount;
    }
}
"""

SUPPLY_MINT_PHP = """<?php
class Token {
    public $balances = array();
    public $totalSupply = 0;
    public function __construct($name, $totalSupply) {
        $this->totalSupply = $totalSupply;
    }
    public function mint($to, $amount) {
        $this->balances[$to] = ($this->balances[$to] ?? 0) + $amount;
        $this->totalSupply += $amount;
    }
}
"""

needs_php = pytest.mark.skipif(shutil.which("php") is None,
                               reason="php is not installed")


@needs_php
def test_php_source_is_reproduced(tmp_path: Path):
    path = _write(tmp_path, "token.php", VULNERABLE_PHP)
    outcome = run_language_repro(_spec(path, ["alice", "alice", 1], language="php"))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["after"] != outcome.observed["total"]


@needs_php
def test_php_guarded_twin_does_not_reproduce(tmp_path: Path):
    path = _write(tmp_path, "token.php", GUARDED_PHP)
    outcome = run_language_repro(_spec(path, ["bob", "alice", 1], language="php"))
    assert outcome.status == "FAIL", outcome.detail


@needs_php
def test_php_supply_witness_reproduces(tmp_path: Path):
    path = _write(tmp_path, "token.php", SUPPLY_MINT_PHP)
    outcome = run_language_repro(LanguageReproSpec.from_dict({
        "language": "php", "source": str(path), "class_name": "Token",
        "invariant": "supply-authorization",
        "steps": [{"action": "mint", "args": ["alice", 1]}],
    }))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["invariant"] == "supply-authorization"


SUPPLY_MINT_JAVA = """
import java.util.HashMap;
import java.util.Map;

public class Token {
    public Map<String, Integer> balances = new HashMap<>();
    public int totalSupply = 0;

    public Token(String name, int totalSupply) {
        this.totalSupply = totalSupply;
    }

    public void mint(String to, int amount) {
        balances.put(to, balances.getOrDefault(to, 0) + amount);
        totalSupply += amount;
    }
}
"""


@needs_java
def test_java_supply_witness_reproduces(tmp_path: Path):
    path = _write(tmp_path, "Token.java", SUPPLY_MINT_JAVA)
    outcome = run_language_repro(LanguageReproSpec.from_dict({
        "language": "java", "source": str(path), "class_name": "Token",
        "invariant": "supply-authorization",
        "steps": [{"action": "mint", "args": ["alice", 1]}],
    }))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["invariant"] == "supply-authorization"


SUPPLY_MINT_CS = """
using System.Collections.Generic;

public class Token {
    public Dictionary<string, int> balances = new Dictionary<string, int>();
    public int totalSupply = 0;

    public Token(string name, int totalSupply) {
        this.totalSupply = totalSupply;
    }

    public void mint(string to, int amount) {
        int bal = balances.ContainsKey(to) ? balances[to] : 0;
        balances[to] = bal + amount;
        totalSupply += amount;
    }
}
"""


@needs_csharp
def test_csharp_supply_witness_reproduces(tmp_path: Path):
    path = _write(tmp_path, "Token.cs", SUPPLY_MINT_CS)
    outcome = run_language_repro(LanguageReproSpec.from_dict({
        "language": "csharp", "source": str(path), "class_name": "Token",
        "invariant": "supply-authorization",
        "steps": [{"action": "mint", "args": ["alice", 1]}],
    }))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["invariant"] == "supply-authorization"

