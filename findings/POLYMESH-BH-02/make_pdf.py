#!/usr/bin/env python3
"""Build the single-file POLYMESH-BH-02 submission PDF."""

from __future__ import annotations

import html
import subprocess
from pathlib import Path

import markdown

BASE = Path("/workspace/project/blackheart/findings/POLYMESH-BH-02")
OUT_HTML = BASE / "SUBMISSION" / "BH-02_SUBMISSION.html"
OUT_PDF = BASE / "SUBMISSION" / "BH-02_SUBMISSION.pdf"
FRESH_LOG = BASE / "evidence" / "bh02_fresh_repro.log"
V821_LOG = BASE / "evidence" / "bh02_v821_repro.log"


def md(text: str) -> str:
    return markdown.markdown(
        text,
        extensions=["tables", "fenced_code", "sane_lists", "toc"],
        output_format="html5",
    )


def pre(text: str, cls: str = "code") -> str:
    return f'<pre class="{cls}">{html.escape(text)}</pre>'


def section(title: str, body: str, kind: str = "md", cls: str = "code") -> str:
    inner = md(body) if kind == "md" else pre(body, cls)
    return f'<section><h1>{html.escape(title)}</h1>{inner}</section>'


def main() -> None:
    fresh = FRESH_LOG.read_text() if FRESH_LOG.exists() else "FRESH LOG NOT CAPTURED"
    v821 = V821_LOG.read_text() if V821_LOG.exists() else "V8.2.1 LOG NOT CAPTURED"
    sections = [
        section("Email draft", (BASE / "SUBMISSION" / "01_EMAIL.txt").read_text(), "text", "email"),
        section("Technical report", (BASE / "FINDING_BH-02.md").read_text()),
        section("PoC test source", (BASE / "SUBMISSION" / "04_poc_test.rs").read_text(), "text"),
        section("PoC patch", (BASE / "SUBMISSION" / "03_poc_tests.patch").read_text(), "text"),
        section("Reproduction", (BASE / "SUBMISSION" / "05_REPRODUCTION.md").read_text()),
        section("Fresh reproduction evidence", fresh, "text"),
        section("Latest release evidence (v8.2.1)", v821, "text"),
        section("Scope and eligibility", (BASE / "SUBMISSION" / "06_SCOPE_AND_ELIGIBILITY.md").read_text()),
        section("Source references", (BASE / "SUBMISSION" / "07_SOURCE_REFERENCES.md").read_text()),
        section("Audit dedupe", (BASE / "SUBMISSION" / "08_AUDIT_DEDUPE.md").read_text()),
    ]

    cover = """
    <div class="cover">
      <div class="kicker">Polymesh bug bounty submission</div>
      <h1>POLYMESH-BH-02</h1>
      <h2>Secondary key can rotate the primary key and take over the identity</h2>
      <table class="meta">
        <tr><th>Target</th><td>Polymesh node, <code>pallet-identity</code></td></tr>
        <tr><th>Source</th><td><code>PolymeshAssociation/Polymesh</code>, latest published release <code>v8.2.1</code> (commit <code>f304ddc9675239deb3c81b5f6f8b98fb9d0260a1</code>); also <code>develop</code> commit <code>5823de6d7c640934d2a1520144aa414c361a5cc8</code></td></tr>
        <tr><th>Severity</th><td>Critical / High — authorization bypass and identity takeover</td></tr>
        <tr><th>Status</th><td>PROVEN in the runtime test harness on v8.2.1 and develop; NOT disclosed</td></tr>
        <tr><th>Date</th><td>2026-11-30</td></tr>
        <tr><th>Contents</th><td>Email draft, technical report, PoC source and patch, reproduction steps, fresh test evidence, latest-release evidence, scope and payability analysis, source references, audit dedupe</td></tr>
      </table>
      <p class="notice">
        Prepared by an AI agent (OpenHands) on behalf of the account owner. The operator is
        responsible for reviewing this package before sending. Nothing has been sent,
        posted, or disclosed. The PoC is a unit test in the repository's runtime test
        harness; no mainnet or testnet transaction was submitted.
      </p>
    </div>
    """

    css = """
    @page { size: A4; margin: 16mm 14mm 18mm 14mm; }
    * { box-sizing: border-box; }
    body {
      font-family: "DejaVu Sans", "Liberation Sans", Arial, sans-serif;
      font-size: 10.2pt;
      line-height: 1.42;
      color: #1a1a1a;
      margin: 0;
    }
    .cover {
      page-break-after: always;
      padding-top: 22mm;
    }
    .cover .kicker {
      font-size: 9pt;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: #666;
      margin-bottom: 8mm;
    }
    .cover h1 {
      font-size: 28pt;
      line-height: 1.1;
      margin: 0 0 4mm 0;
      border: 0;
      padding: 0;
      page-break-before: avoid;
    }
    .cover h2 {
      font-size: 15pt;
      line-height: 1.25;
      font-weight: 500;
      margin: 0 0 10mm 0;
      color: #333;
      border: 0;
      padding: 0;
    }
    .cover .meta {
      width: 100%;
      border-collapse: collapse;
      font-size: 9.2pt;
      margin-bottom: 8mm;
    }
    .cover .meta th {
      text-align: left;
      width: 26mm;
      vertical-align: top;
      padding: 2.2mm 3mm 2.2mm 0;
      border-top: 1px solid #ddd;
      color: #555;
      font-weight: 600;
    }
    .cover .meta td {
      padding: 2.2mm 0;
      border-top: 1px solid #ddd;
      vertical-align: top;
    }
    .cover .notice {
      font-size: 9pt;
      color: #444;
      border-left: 3px solid #999;
      padding: 3mm 4mm;
      background: #f6f6f6;
    }
    section { page-break-before: always; }
    h1 {
      font-size: 16pt;
      line-height: 1.2;
      margin: 0 0 4mm 0;
      padding-bottom: 2mm;
      border-bottom: 1.5px solid #222;
      page-break-after: avoid;
    }
    h2 { font-size: 12.5pt; margin: 6mm 0 2.5mm; page-break-after: avoid; }
    h3 { font-size: 10.8pt; margin: 5mm 0 2mm; page-break-after: avoid; }
    p { margin: 0 0 2.6mm; }
    ul, ol { margin: 0 0 2.8mm 5mm; padding: 0; }
    li { margin-bottom: 1.2mm; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 8.8pt;
      margin: 2mm 0 4mm;
      page-break-inside: avoid;
    }
    th, td { border: 1px solid #cfcfcf; padding: 1.6mm 2mm; vertical-align: top; text-align: left; }
    th { background: #f2f2f2; font-weight: 600; }
    code {
      font-family: "DejaVu Sans Mono", "Liberation Mono", Consolas, monospace;
      font-size: 8.6pt;
      background: #f3f3f3;
      padding: 0.2mm 0.8mm;
      border-radius: 1mm;
    }
    pre {
      font-family: "DejaVu Sans Mono", "Liberation Mono", Consolas, monospace;
      font-size: 8.1pt;
      line-height: 1.32;
      background: #f6f6f6;
      border: 1px solid #ddd;
      border-left: 3px solid #999;
      padding: 2.5mm 3mm;
      white-space: pre-wrap;
      word-break: break-word;
      overflow-wrap: anywhere;
      margin: 2mm 0 4mm;
    }
    pre.email { font-family: "DejaVu Sans", Arial, sans-serif; font-size: 9.2pt; line-height: 1.38; }
    blockquote { margin: 2mm 0 3mm 4mm; padding-left: 3mm; border-left: 2px solid #bbb; color: #444; }
    a { color: #1a4f8a; text-decoration: none; }
    hr { border: 0; border-top: 1px solid #ddd; margin: 4mm 0; }
    .small { font-size: 8.6pt; color: #555; }
    """

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>POLYMESH-BH-02 — Submission</title>
<style>{css}</style>
</head>
<body>
{cover}
{''.join(sections)}
</body>
</html>
"""
    OUT_HTML.write_text(doc, encoding="utf-8")
    print(f"wrote {OUT_HTML} ({OUT_HTML.stat().st_size} bytes)")

    cmd = [
        "chromium",
        "--headless",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--no-pdf-header-footer",
        "--run-all-compositor-stages-before-draw",
        "--virtual-time-budget=2000",
        f"--print-to-pdf={OUT_PDF}",
        OUT_HTML.as_uri(),
    ]
    subprocess.run(cmd, check=True)
    print(f"wrote {OUT_PDF} ({OUT_PDF.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
