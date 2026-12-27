"""The PHP ingest scanner: surface recovery, rules, and guarded twins.

A flag is a lead, never a finding. Every vulnerable method must fire its rule
and every guarded twin must stay silent; that is the acceptance bar this file
pins. The scanner is lexer-grade: it recovers the surface and records what it
could not parse, and a test tree is excluded because a test that calls a service
is not an unprivileged entry point of that service.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.php import ingest_php, strip_php_noise
from blackheart.ingest.php_flags import evaluate_php


VULNERABLE = """
<?php
namespace App\\Http;

class Vulnerable {
    private const API_KEY = "sk-live-abcdef123456";
    private $value;

    public function evalIt($x) {
        return eval($x);
    }

    public function execIt($cmd) {
        return shell_exec($cmd);
    }

    public function sqlIt($name) {
        return mysqli_query($this->conn, "select * from users where name = '" . $name . "'");
    }

    public function includeIt($page) {
        include($page);
    }

    public function deserIt($data) {
        return unserialize($data);
    }

    public function hashIt($v) {
        return md5($v);
    }

    public function uploadIt($tmp, $dest) {
        return move_uploaded_file($tmp, $dest);
    }

    public function fetchIt($url) {
        return file_get_contents($url);
    }

    public function updateIt($v) {
        $this->value = $v;
    }
}
"""

GUARDED = """
<?php
namespace App\\Http;

class Guarded {
    private $value;

    public function evalIt($x) {
        return htmlspecialchars($x);
    }

    public function execIt($cmd) {
        return shell_exec(escapeshellarg($cmd));
    }

    public function sqlIt($name) {
        $stmt = $this->pdo->prepare("select * from users where name = ?");
        $stmt->bindParam(1, $name);
        return $stmt->execute();
    }

    public function includeIt($page) {
        include(basename($page));
    }

    public function deserIt($data) {
        return unserialize($data, ['allowed_classes' => false]);
    }

    public function hashIt($v) {
        return password_hash($v, PASSWORD_BCRYPT);
    }

    public function uploadIt($tmp, $dest) {
        if (getimagesize($tmp) === false) { return false; }
        return move_uploaded_file($tmp, $dest);
    }

    public function fetchIt($url) {
        if (!in_array(parse_url($url, PHP_URL_HOST), ['api.example.com'])) {
            return '';
        }
        return file_get_contents($url);
    }

    public function updateIt($v) {
        if ($this->is_admin()) {
            $this->value = $v;
        }
    }
}
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_the_scanner_recovers_the_class_and_entry_point_surface(tmp_path):
    _write(tmp_path, "Vulnerable.php", VULNERABLE)
    report = ingest_php(tmp_path)
    assert not report.errors
    assert len(report.classes) == 1
    klass = report.classes[0]
    assert klass.name == "Vulnerable"
    assert klass.namespace == "App\\Http"
    names = {m.name for m in klass.methods}
    assert {"evalIt", "execIt", "sqlIt", "includeIt", "deserIt",
            "hashIt", "uploadIt", "fetchIt", "updateIt"} <= names
    assert all(m.is_entry for m in klass.methods)
    assert {f.name for f in klass.fields} >= {"API_KEY", "value"}


def test_every_vulnerable_method_fires_its_rule(tmp_path):
    _write(tmp_path, "Vulnerable.php", VULNERABLE)
    report = ingest_php(tmp_path)
    flags = evaluate_php(report)
    fired = {f.rule for f in flags}
    assert "php-eval" in fired
    assert "php-command-injection" in fired
    assert "php-sql-injection" in fired
    assert "php-file-inclusion" in fired
    assert "php-deserialization" in fired
    assert "php-weak-hash" in fired
    assert "php-upload" in fired
    assert "php-ssrf" in fired
    assert "php-unguarded-state-change" in fired
    assert "php-hardcoded-secret" in fired


def test_the_guarded_twin_does_not_fire(tmp_path):
    _write(tmp_path, "Guarded.php", GUARDED)
    report = ingest_php(tmp_path)
    flags = evaluate_php(report)
    assert flags == (), [f.as_dict() for f in flags]


def test_a_test_tree_is_not_an_unprivileged_entry_point(tmp_path):
    _write(tmp_path, "tests/VulnerableTest.php", VULNERABLE)
    report = ingest_php(tmp_path)
    assert report.classes == ()
    # ... but naming the file directly still reads it.
    direct = ingest_php(tmp_path / "tests" / "VulnerableTest.php")
    assert len(direct.classes) == 1


def test_strip_php_noise_preserves_offsets_and_newlines():
    src = "<?php\n$a = 1; // comment\n/* block */\n$b = \"str\";\n"
    stripped = strip_php_noise(src)
    assert len(stripped) == len(src)
    assert stripped.count("\n") == src.count("\n")
    assert "comment" not in stripped
    assert "str" not in stripped
    assert "$a = 1;" in stripped


def test_the_cli_ingests_a_php_tree_as_json(tmp_path, capsys):
    from blackheart.cli import main

    _write(tmp_path, "Vulnerable.php", VULNERABLE)
    code = main(["ingest", str(tmp_path), "--language", "php", "--json"])
    assert code in (0, 1)
    out = capsys.readouterr().out
    assert "Vulnerable" in out
