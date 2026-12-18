#!/usr/bin/env python3
"""OT1 delta watch: detect new commits on the OT1 repositories and scan only what changed.

Read-only: it reads public GitHub metadata and workflow files and never contacts,
tests or comments on a target repository. State lives in state/, reports in delta/.

Baseline comes from the local clones when present, so the first run reports the
delta since the clone rather than re-scanning the whole corpus.

Checks on a changed workflow file:
  FORK_GATE_MISSING          pull_request + non-GitHub runner, no fork gate
  TEMPLATE_INJECTION_PRIV    privileged trigger and an expression inside run:
  COMMENT_TOKEN_UNGUARDED    issue_comment/issues + secret, no permission guard
  WORKFLOW_RUN_HEAD_TRUST    workflow_run checks out head without an origin check
  CACHE_POISONING_PR_TARGET  pull_request_target + actions/cache

Usage: watch_ot1.py [--baseline] [--report DIR]
"""
import base64
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
STATE = ROOT / "state" / "ot1-heads.json"
TIERS = pathlib.Path(os.environ.get("OT1_TIERS", ROOT / "oss-tiers.txt"))
CORPUS = pathlib.Path(os.environ.get("OT1_CORPUS", "")) if os.environ.get("OT1_CORPUS") else None

GHOSTED = re.compile(r"^(ubuntu|windows|macos)-", re.I)
EFFECTIVE = re.compile(
    r"head\.repo\.full_name\s*==\s*github\.repository"
    r"|head\.repo\.fork\s*==\s*false"
    r"|head\.repo\.fork\s*!=\s*true"
    r"|!\s*github\.event\.pull_request\.head\.repo\.fork",
    re.I,
)
GUARD = re.compile(r"author_association|collaborators?/|permission|maintainer|member|OWNER|MEMBER", re.I)
ORIGIN = re.compile(r"head_repository\.full_name\s*==\s*github\.repository", re.I)
WATCH = re.compile(r"^(\.github/|ci/|build/|scripts/|Makefile|\.bazelrc|MODULE\.bazel)")


def gh_json(*args):
    env = dict(os.environ)
    env.setdefault("GH_TOKEN", env.get("GITHUB_TOKEN", ""))
    r = subprocess.run(["gh", "api", *args], capture_output=True, text=True, env=env, timeout=90)
    if r.returncode:
        raise RuntimeError((r.stderr or "gh failed").strip().splitlines()[-1][:200])
    return json.loads(r.stdout)


def ot1_repos():
    txt = TIERS.read_text()
    return [
        m.group(1)
        for m in re.finditer(
            r'url:\s*"https://github\.com/([^"/]+/[^"/]+)"\s*\n\s*tier:\s*(TIER_OT1)', txt
        )
    ]


def run_blocks(text):
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)-?\s*run:\s*(.*)$", lines[i])
        if not m:
            i += 1
            continue
        indent = len(m.group(1))
        rest = m.group(2).strip()
        if rest and not rest.startswith(("|", ">")):
            yield rest
            i += 1
            continue
        i += 1
        body = []
        while i < len(lines):
            if lines[i].strip() and (len(lines[i]) - len(lines[i].lstrip())) <= indent:
                break
            body.append(lines[i])
            i += 1
        yield "\n".join(body)


def triggers(text):
    m = re.search(r"^on:\s*$((?:\n[ \t]+.*)*)", text, re.M)
    if m:
        return set(re.findall(r"^\s{2,6}([a-z_]+):", m.group(1), re.M))
    m = re.search(r"^on:\s*\[([^\]]+)\]", text, re.M)
    if m:
        return {x.strip() for x in m.group(1).split(",")}
    m = re.search(r"^on:\s*([a-z_]+)\s*$", text, re.M)
    return {m.group(1)} if m else set()


def scan_workflow(text):
    out = []
    trig = triggers(text)
    if "pull_request" in trig and not EFFECTIVE.search(text):
        runners = [r.strip().strip("'\"") for r in re.findall(r"runs-on:\s*([^\n#]+)", text)]
        custom = [
            r for r in runners
            if r and not GHOSTED.match(r) and "matrix" not in r and "github." not in r
        ]
        if custom:
            out.append(("FORK_GATE_MISSING", f"runners={custom[:2]}"))
    priv = trig & {"pull_request_target", "workflow_run", "issue_comment", "issues"}
    if priv:
        for body in run_blocks(text):
            if re.search(r"\$\{\{\s*github\.(event|head_ref)", body):
                out.append(("TEMPLATE_INJECTION_PRIV", body.strip().splitlines()[0][:90]))
                break
        if "secrets." in text and not GUARD.search(text):
            out.append(("COMMENT_TOKEN_UNGUARDED", ""))
        if "workflow_run" in trig and "actions/checkout" in text and re.search(
            r"workflow_run\.(head_sha|head_branch)", text
        ) and not ORIGIN.search(text):
            out.append(("WORKFLOW_RUN_HEAD_TRUST", ""))
    if "pull_request_target" in trig and "actions/cache" in text:
        out.append(("CACHE_POISONING_PR_TARGET", ""))
    return out


def zizmor_scan(files):
    """files: dict path->text. Returns list of (rule, path, line)."""
    import shutil
    exe = shutil.which("zizmor") or os.path.expanduser("~/.local/bin/zizmor")
    if not os.path.exists(exe):
        return [("ZIZMOR_ABSENT", "", "")]
    out = []
    with tempfile.TemporaryDirectory() as d:
        for p, t in files.items():
            dest = pathlib.Path(d) / p
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(t)
        r = subprocess.run(
            [exe, "--pedantic", "--format", "json", "--no-progress", d],
            capture_output=True, text=True, timeout=300,
        )
        try:
            data = json.loads(r.stdout)
        except Exception:
            return [("ZIZMOR_ERROR", r.stderr.strip()[:100], "")]
        for f in data:
            loc = f["locations"][0]
            path = loc.get("symbolic", {}).get("key", {}).get("Local", {}).get("verbatim_path", "")
            row = loc.get("concrete", {}).get("location", {}).get("start_point", {}).get("row", "")
            out.append((f["ident"], path, row))
    return out


def clone_head(repo):
    if CORPUS is None:
        return None
    d = CORPUS / repo.replace("/", "__")
    if not (d / ".git").exists():
        return None
    r = subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"], capture_output=True, text=True)
    return r.stdout.strip() or None


def main():
    baseline = "--baseline" in sys.argv
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    repos = ot1_repos()
    changed_repos = []
    for repo in repos:
        try:
            meta = gh_json(f"repos/{repo}")
            branch = meta["default_branch"]
            head = gh_json(f"repos/{repo}/commits/{branch}")["sha"]
        except Exception as e:
            print(f"!! {repo}: {e}")
            continue
        prev = state.get(repo) or clone_head(repo)
        state[repo] = head
        if prev and prev != head:
            changed_repos.append((repo, prev, head))
        elif baseline:
            print(f"   {repo} {head[:10]}")
    STATE.parent.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=1, sort_keys=True))

    print(f"\nOT1 repos: {len(repos)}   changed since baseline: {len(changed_repos)}\n")
    report = []
    for repo, prev, head in changed_repos:
        try:
            cmp = gh_json(f"repos/{repo}/compare/{prev}...{head}")
            files = [f["filename"] for f in cmp.get("files", []) if WATCH.match(f["filename"])]
        except Exception:
            files = []
        print(f"## {repo} {prev[:8]}..{head[:8]}  {len(files)} watched file(s)")
        wf = {}
        for p in files[:60]:
            if not p.endswith((".yml", ".yaml")):
                continue
            try:
                c = gh_json(f"repos/{repo}/contents/{p}?ref={head}")
                text = base64.b64decode(c["content"]).decode("utf-8", "replace")
            except Exception as e:
                print(f"   ?? {p}: {e}")
                continue
            wf[p] = text
            for cls, detail in scan_workflow(text):
                print(f"   {cls:26s} {p} {detail}")
                report.append((repo, cls, p, detail))
        if wf:
            for rule, path, row in zizmor_scan(wf):
                if rule in ("FORK_GATE_MISSING", "ZIZMOR_ABSENT", "ZIZMOR_ERROR"):
                    continue
                print(f"   zizmor:{rule:22s} {path}:{row}")
                report.append((repo, f"zizmor:{rule}", path, str(row)))
    if report:
        DELTA = ROOT / "delta"
        DELTA.mkdir(exist_ok=True)
        name = DELTA / f"{__import__('datetime').datetime.now():%Y-%m-%d-%H%M}.md"
        name.write_text("\n".join(f"{r}\t{c}\t{p}\t{d}" for r, c, p, d in report))
        print(f"\nreport: {name}")
    else:
        print("\nno candidate findings in the delta")


if __name__ == "__main__":
    main()
