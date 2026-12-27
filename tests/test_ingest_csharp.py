"""The C# ingest scanner: surface recovery, rules, and guarded twins.

A flag is a lead, never a finding. Every vulnerable method must fire its rule
and every guarded twin must stay silent; that is the acceptance bar this file
pins. The scanner is lexer-grade: it recovers the surface and records what it
could not parse, and a test tree is excluded because a test that calls a
service is not an unprivileged entry point of that service.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.csharp import ingest_csharp, strip_csharp_noise
from blackheart.ingest.csharp_flags import evaluate_csharp
from blackheart.ingest.report import csharp_as_dict, render_csharp_markdown


VULNERABLE = """
using System;
using System.IO;
using System.Net.Http;
using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace App.Web {
    [ApiController]
    [Route("api")]
    public class Vulnerable : ControllerBase {
        private const string API_KEY = "sk-live-abcdef123456";
        private string value;
        private readonly SqlConnection conn;

        [HttpPost("sql")]
        public string Sql(string name) {
            var cmd = new SqlCommand("select * from users where name = '" + name + "'", conn);
            return cmd.ExecuteScalar().ToString();
        }

        [HttpPost("exec")]
        public void Exec(string cmd) {
            Process.Start(cmd);
        }

        [HttpPost("deser")]
        public object Deser(Stream body) {
            return new BinaryFormatter().Deserialize(body);
        }

        [HttpPost("read")]
        public string Read(string name) {
            return File.ReadAllText(name);
        }

        [HttpPost("hash")]
        public byte[] Hash(string v) {
            return MD5.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(v));
        }

        [HttpPost("state")]
        public void Update(string v) {
            this.value = v;
        }

        [HttpPost("fetch")]
        public string Fetch(string u) {
            var client = new HttpClient();
            return client.GetStringAsync(u).Result;
        }

        [HttpPost("upload")]
        public string Upload(HttpRequest request) {
            return new StreamReader(request.Body).ReadToEnd();
        }

        [HttpPost("redirect")]
        public void Redirect(string next) {
            Response.Redirect(next);
        }
    }
}
"""


GUARDED = """
using System;
using System.IO;
using System.Net.Http;
using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace App.Web {
    [ApiController]
    [Route("api")]
    public class Guarded : ControllerBase {
        private string value;
        private readonly SqlConnection conn;

        [HttpPost("sql")]
        public string Sql(string name) {
            var cmd = new SqlCommand("select * from users where name = @name", conn);
            cmd.Parameters.AddWithValue("@name", name);
            return cmd.ExecuteScalar().ToString();
        }

        [HttpPost("exec")]
        public void Exec() {
            Process.Start("/usr/bin/uptime");
        }

        [HttpPost("deser")]
        public object Deser(string value) {
            return value;
        }

        [HttpPost("read")]
        public string Read(string name) {
            var baseDir = Path.GetFullPath("/srv/data");
            var full = Path.GetFullPath(Path.Combine(baseDir, name));
            if (!full.StartsWith(baseDir)) {
                throw new IOException("escape");
            }
            return File.ReadAllText(full);
        }

        [HttpPost("hash")]
        public byte[] Hash(string v) {
            return SHA256.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(v));
        }

        [Authorize]
        [HttpPost("state")]
        public void Update(string v) {
            this.value = v;
        }

        [HttpPost("fetch")]
        public string Fetch() {
            var client = new HttpClient();
            return client.GetStringAsync("https://api.example.com/health").Result;
        }

        [HttpPost("upload")]
        public string Upload(HttpRequest request) {
            if (request.ContentLength > 1024) {
                throw new IOException("too large");
            }
            return new StreamReader(request.Body).ReadToEnd();
        }

        [HttpPost("redirect")]
        public void Redirect() {
            Response.Redirect("/home");
        }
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
    (root / f"{name}.cs").write_text(source, encoding="utf-8")
    report = ingest_csharp(root)
    return report, evaluate_csharp(report)


def test_the_scanner_recovers_the_class_and_entry_point_surface(tmp_path):
    report, _ = _flags(tmp_path, "vuln", VULNERABLE)
    assert report.errors == ()
    klass = next(c for c in report.classes if c.name == "Vulnerable")
    assert klass.kind == "class"
    assert "ApiController" in klass.attribute_names
    assert "Route" in klass.attribute_names
    assert klass.is_controller
    assert klass.namespace == "App.Web"
    methods = {m.name: m for m in klass.methods}
    assert methods["Sql"].is_handler
    assert methods["Sql"].attribute_names == ("HttpPost",)
    assert methods["Update"].is_state_changing
    assert not methods["Update"].has_auth_guard
    assert [p.name for p in methods["Redirect"].params] == ["next"]


def test_every_vulnerable_method_fires_its_rule(tmp_path):
    _, flags = _flags(tmp_path, "vuln", VULNERABLE)
    found = {(f.rule, f.function) for f in flags}
    expected = {
        ("csharp-sql-injection", "Sql"),
        ("csharp-command-injection", "Exec"),
        ("csharp-deserialization", "Deser"),
        ("csharp-path-traversal", "Read"),
        ("csharp-weak-crypto", "Hash"),
        ("csharp-unguarded-state-change", "Update"),
        ("csharp-ssrf", "Fetch"),
        ("csharp-unbounded-read", "Upload"),
        ("csharp-open-redirect", "Redirect"),
        ("csharp-hardcoded-secret", "API_KEY"),
    }
    assert expected <= found, expected - found


def test_the_guarded_twin_does_not_fire(tmp_path):
    _, flags = _flags(tmp_path, "safe", GUARDED)
    assert flags == ()


def test_a_test_tree_is_not_an_unprivileged_entry_point(tmp_path):
    root = tmp_path / "tree"
    _write(root / "src", "HomeController.cs", VULNERABLE)
    _write(root / "tests", "HomeControllerTests.cs", VULNERABLE)
    report = ingest_csharp(root)
    assert report.files == ("src/HomeController.cs",)
    assert report.errors == ()


def test_a_request_body_read_is_not_a_path_traversal(tmp_path):
    # new StreamReader(request.Body) reads the request stream, not a file path.
    _, flags = _flags(tmp_path, "vuln", VULNERABLE)
    traversal = [f for f in flags if f.rule == "csharp-path-traversal"]
    assert [f.function for f in traversal] == ["Read"]


def test_a_verbatim_string_does_not_break_brace_matching(tmp_path):
    source = (
        'namespace N {\n'
        '  public class C {\n'
        '    public string P() { return @"C:\\path\\with\\"quotes\\""; }\n'
        '    [HttpPost("x")] public string Q(string s) { return s; }\n'
        '  }\n'
        '}\n'
    )
    root = tmp_path / "verbatim"
    root.mkdir()
    (root / "C.cs").write_text(source, encoding="utf-8")
    report = ingest_csharp(root)
    assert report.errors == ()
    klass = report.classes[0]
    assert {m.name for m in klass.methods} == {"P", "Q"}


def test_strip_csharp_noise_preserves_offsets_and_newlines():
    source = 'class A {\n  // comment\n  string s = "x"; /* block */\n}\n'
    stripped = strip_csharp_noise(source)
    assert len(stripped) == len(source)
    assert stripped.count("\n") == source.count("\n")
    assert '"x"' not in stripped


def test_the_report_renders_and_serializes(tmp_path):
    report, flags = _flags(tmp_path, "vuln", VULNERABLE)
    payload = csharp_as_dict(report, flags)
    assert payload["language"] == "csharp"
    assert payload["classes"] == 1
    assert payload["leads"] == len(flags)
    markdown = render_csharp_markdown(report, flags)
    assert "Attack-surface ingestion (C#)" in markdown
    assert "csharp-sql-injection" in markdown
