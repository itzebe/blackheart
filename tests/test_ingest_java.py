"""The Java ingest scanner: surface recovery, rules, and guarded twins.

A flag is a lead, never a finding. Every vulnerable method must fire its rule
and every guarded twin must stay silent; that is the acceptance bar this file
pins. The scanner is lexer-grade: it recovers the surface and records what it
could not parse, and a test tree is excluded because a test that calls a
service is not an unprivileged entry point of that service.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.java import ingest_java, strip_java_noise
from blackheart.ingest.java_flags import evaluate_java


VULNERABLE = """
package com.example.web;

import java.io.*;
import java.net.URL;
import java.sql.*;

@RestController
@RequestMapping("/api")
public class Vulnerable {
    private static final String API_KEY = "sk-live-abcdef123456";
    private String value;
    private final Connection conn = null;

    @PostMapping("/sql")
    public String sql(String name) throws Exception {
        Statement st = conn.createStatement();
        return st.executeQuery("select * from users where name = '" + name + "'").toString();
    }

    @PostMapping("/exec")
    public void exec(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }

    @PostMapping("/deser")
    public Object deser(InputStream in) throws Exception {
        return new ObjectInputStream(in).readObject();
    }

    @PostMapping("/read")
    public String read(String name) throws Exception {
        return new String(new FileInputStream(new File(name)).readAllBytes());
    }

    @PostMapping("/hash")
    public byte[] hash(String v) throws Exception {
        return MessageDigest.getInstance("MD5").digest(v.getBytes());
    }

    @PostMapping("/state")
    public void update(String v) {
        this.value = v;
    }

    @PostMapping("/fetch")
    public Object fetch(String u) throws Exception {
        return new URL(u).openConnection().getInputStream();
    }

    @PostMapping("/upload")
    public byte[] upload(HttpServletRequest request) throws Exception {
        return request.getInputStream().readAllBytes();
    }

    @PostMapping("/redirect")
    public void redirect(String next, HttpServletResponse response) throws Exception {
        response.sendRedirect(next);
    }
}
"""


GUARDED = """
package com.example.web;

import java.io.*;
import java.net.URL;
import java.sql.*;

@RestController
@RequestMapping("/api")
public class Guarded {
    private String value;
    private final Connection conn = null;

    @PostMapping("/sql")
    public String sql(String name) throws Exception {
        PreparedStatement st = conn.prepareStatement(
            "select * from users where name = ?");
        st.setString(1, name);
        return st.executeQuery().toString();
    }

    @PostMapping("/exec")
    public void exec() throws Exception {
        Runtime.getRuntime().exec("/usr/bin/uptime");
    }

    @PostMapping("/deser")
    public Object deser(String value) throws Exception {
        return value;
    }

    @PostMapping("/read")
    public String read(String name) throws Exception {
        File base = new File("/srv/data");
        File f = new File(base, name);
        if (!f.getCanonicalPath().startsWith(base.getCanonicalPath())) {
            throw new IOException("escape");
        }
        return new String(new FileInputStream(f).readAllBytes());
    }

    @PostMapping("/hash")
    public byte[] hash(String v) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(v.getBytes());
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/state")
    public void update(String v) {
        this.value = v;
    }

    @PostMapping("/fetch")
    public Object fetch() throws Exception {
        return new URL("https://api.example.com/health").openConnection().getInputStream();
    }

    @PostMapping("/upload")
    public byte[] upload(HttpServletRequest request) throws Exception {
        if (request.getContentLength() > 1024) {
            throw new IOException("too large");
        }
        return request.getInputStream().readAllBytes();
    }

    @PostMapping("/redirect")
    public void redirect(HttpServletResponse response) throws Exception {
        response.sendRedirect("/home");
    }
}
"""


def _write(tmp_path: Path, name: str, source: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


def _flags(tmp_path: Path, name: str, source: str):
    root = tmp_path / name
    root.mkdir()
    (root / f"{name}.java").write_text(source, encoding="utf-8")
    report = ingest_java(root)
    return report, evaluate_java(report)


def test_the_scanner_recovers_the_class_and_entry_point_surface(tmp_path):
    report, _ = _flags(tmp_path, "vuln", VULNERABLE)
    assert report.errors == ()
    klass = next(c for c in report.classes if c.name == "Vulnerable")
    assert klass.kind == "class"
    assert "RestController" in klass.annotation_names
    assert "RequestMapping" in klass.annotation_names
    assert klass.is_controller
    methods = {m.name: m for m in klass.methods}
    assert methods["sql"].is_handler
    assert methods["sql"].annotation_names == ("PostMapping",)
    assert methods["update"].is_state_changing
    assert not methods["update"].has_auth_guard
    assert [p.name for p in methods["redirect"].params] == ["next", "response"]


def test_every_vulnerable_method_fires_its_rule(tmp_path):
    _, flags = _flags(tmp_path, "vuln", VULNERABLE)
    found = {(f.rule, f.function) for f in flags}
    expected = {
        ("java-sql-injection", "sql"),
        ("java-command-injection", "exec"),
        ("java-deserialization", "deser"),
        ("java-path-traversal", "read"),
        ("java-weak-crypto", "hash"),
        ("java-unguarded-state-change", "update"),
        ("java-ssrf", "fetch"),
        ("java-unbounded-read", "upload"),
        ("java-open-redirect", "redirect"),
        ("java-hardcoded-secret", "API_KEY"),
    }
    assert expected <= found, expected - found


def test_the_guarded_twin_does_not_fire(tmp_path):
    _, flags = _flags(tmp_path, "safe", GUARDED)
    assert flags == ()


def test_a_test_tree_is_not_an_unprivileged_entry_point(tmp_path):
    root = tmp_path / "tree"
    _write(root / "src" / "main" / "java", "Service.java", VULNERABLE)
    _write(root / "src" / "test" / "java", "ServiceTest.java", VULNERABLE)
    report = ingest_java(root)
    assert report.files == ("src/main/java/Service.java",)
    assert report.errors == ()


def test_an_unreadable_body_read_requires_a_request_stream(tmp_path):
    # A FileInputStream read is not a request body; the rule keys off the
    # servlet request stream, so a file read is not a false positive.
    _, flags = _flags(tmp_path, "vuln", VULNERABLE)
    unbounded = [f for f in flags if f.rule == "java-unbounded-read"]
    assert [f.function for f in unbounded] == ["upload"]


def test_strip_java_noise_preserves_offsets_and_newlines():
    source = 'class A {\n  // comment\n  String s = "x"; /* block */\n}\n'
    stripped = strip_java_noise(source)
    assert len(stripped) == len(source)
    assert stripped.count("\n") == source.count("\n")
    assert '"x"' not in stripped
    assert "comment" not in stripped


def test_the_cli_ingests_a_java_tree_as_json(tmp_path):
    import json
    import subprocess
    import sys

    root = tmp_path / "tree"
    _write(root, "Vulnerable.java", VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(root),
         "--language", "java", "--json"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["language"] == "java"
    assert payload["classes"] >= 1
    assert payload["leads_by_rule"]["java-sql-injection"] >= 1
