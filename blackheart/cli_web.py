"""CLI commands for the integrated web-recon and web-verification layer.

Kept in a separate module so ``blackheart/cli.py`` stays readable; ``cli.py``
imports :func:`register_parsers` and calls it. Every command is deterministic and
offline-safe: ``scope check`` and ``verify`` never open a socket unless the
target is in scope and (for ``verify --live``) the operator opts in.

Commands:
    web scope            deterministic allow/deny decision for a URL/host
    web verify           run the deterministic oracle for a finding's class
    web classes          list verifiable vulnerability classes
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .webscope import WebScopeChecker, WebScopeError
from .webverify import known_classes, validate_finding


def _load_patterns(path: str | None, inline: list[str] | None) -> list[str]:
    """Merge patterns from a file (one per line, ``#`` comments) and the CLI.

    Raises :class:`OSError` if the file cannot be read; callers turn that into a
    clean error rather than a traceback.
    """
    patterns: list[str] = []
    if path:
        text = Path(path).read_text(encoding="utf-8")
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    for value in inline or []:
        for part in value.split(","):
            part = part.strip()
            if part:
                patterns.append(part)
    return patterns


def cmd_web_scope_check(args: argparse.Namespace) -> int:
    try:
        allow = _load_patterns(args.allow_file, args.allow)
        exclude = _load_patterns(args.exclude_file, args.exclude)
        excluded_classes = _load_patterns(None, args.exclude_class)
    except OSError as exc:
        print(f"error: cannot read pattern file: {exc}", file=sys.stderr)
        return 2

    if not allow:
        print("error: at least one --allow or --allow-file pattern is required", file=sys.stderr)
        return 2

    try:
        checker = WebScopeChecker(allow=allow, exclude=exclude, excluded_classes=excluded_classes)
    except WebScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not args.asset and not args.input_file and not args.vuln_class:
        print("error: provide an asset, --input-file, or --vuln-class", file=sys.stderr)
        return 2

    result: dict = {
        "allow": allow,
        "exclude": exclude,
        "excluded_classes": excluded_classes,
    }
    exit_code = 0

    if args.asset:
        decision = checker.check(args.asset)
        result["asset"] = args.asset
        result.update({k: v for k, v in decision.to_dict().items() if k != "asset"})
        if not decision.in_scope:
            exit_code = 2

    if args.vuln_class:
        allowed = checker.is_vuln_class_allowed(args.vuln_class)
        result["vuln_class"] = args.vuln_class
        result["vuln_class_allowed"] = allowed
        if not allowed:
            exit_code = 2

    if args.input_file:
        try:
            lines = [ln.strip() for ln in Path(args.input_file).read_text(encoding="utf-8").splitlines() if ln.strip()]
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        in_scope, out_of_scope = checker.filter_urls(lines)
        result["input_file"] = args.input_file
        result["in_scope_count"] = len(in_scope)
        result["out_of_scope_count"] = len(out_of_scope)
        if args.output:
            Path(args.output).write_text("\n".join(in_scope) + ("\n" if in_scope else ""), encoding="utf-8")
            result["output"] = args.output

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        if "asset" in result:
            verdict = "IN SCOPE" if result["in_scope"] else "OUT OF SCOPE"
            print(f"{verdict}: {args.asset}")
            if args.explain:
                print(f"  host:   {result.get('host')}")
                print(f"  rule:   {result.get('matched_rule')}")
                print(f"  reason: {result.get('reason')}")
        if "vuln_class" in result:
            verdict = "ALLOWED" if result["vuln_class_allowed"] else "EXCLUDED"
            print(f"{verdict}: vulnerability class {args.vuln_class}")
        if "input_file" in result:
            print(f"filtered {result['in_scope_count']} in scope, "
                  f"{result['out_of_scope_count']} out of scope"
                  + (f" -> {result['output']}" if args.output else ""))
    return exit_code


def cmd_web_classes(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps({"classes": known_classes()}, indent=2))
        return 0
    print("verifiable vulnerability classes (deterministic oracles):")
    for name in known_classes():
        print(f"  {name}")
    return 0


def cmd_web_verify(args: argparse.Namespace) -> int:
    try:
        finding = json.loads(Path(args.finding).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read finding: {exc}", file=sys.stderr)
        return 2
    if not isinstance(finding, dict):
        print("error: finding JSON must be an object", file=sys.stderr)
        return 2

    scope_checker = None
    if args.allow or args.allow_file:
        try:
            scope_checker = WebScopeChecker(
                allow=_load_patterns(args.allow_file, args.allow),
                exclude=_load_patterns(args.exclude_file, args.exclude),
            )
        except WebScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"error: cannot read pattern file: {exc}", file=sys.stderr)
            return 2

    # Live requests must be scope-bound: refuse to open a socket without an
    # allow-list, so `--live` can never act on an unscoped target.
    if args.live and scope_checker is None:
        print(
            "error: --live requires a scope allow-list (--allow or --allow-file); "
            "refusing to send unscoped requests",
            file=sys.stderr,
        )
        return 2

    # Deterministic replay mode: a finding may carry a recorded `http_trace`
    # (list of {url,status,headers,body}) so the oracle runs offline and
    # reproducibly. Without it, --live is required to open real sockets.
    fetcher = None
    if finding.get("http_trace") is not None:
        # The offline replay path must enforce scope exactly like the live path:
        # a recorded trace is not a licence to act on an out-of-scope URL.
        fetcher = _TraceFetcher(finding["http_trace"], scope_checker=scope_checker)
    elif not args.live:
        print(
            "error: no recorded 'http_trace' in the finding; pass --live to run "
            "real requests against in-scope targets",
            file=sys.stderr,
        )
        return 2

    result = validate_finding(finding, scope_checker=scope_checker, fetcher=fetcher)

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"class:   {result['vuln_class'] or '(unknown)'}")
        print(f"status:  {result['status']}")
        print(f"oracle:  {result['verify']['oracle']}")
        print(f"evidence: {result['verify']['evidence']}")
        if result.get("kill_reason"):
            print(f"kill:    {result['kill_reason']}")
        if result.get("chain_required"):
            print(f"chain:   {result['chain_required']} (chain_proven={bool(finding.get('chain_proven'))})")
    # Exit non-zero unless the finding is a fully validated finding.
    return 0 if result["status"] == "validated_finding" else 1


class _TraceFetcher:
    """Replays a recorded HTTP trace so oracles run offline and reproducibly.

    The trace is a list of ``{"url", "status", "headers", "body"}`` objects
    captured from an earlier live run. A URL with no recorded entry returns a
    404 so a missing control request cannot be mistaken for a confirmation.
    """

    def __init__(self, trace: list, scope_checker=None) -> None:
        self.scope_checker = scope_checker
        self._by_url: dict[str, tuple[int, dict, bytes]] = {}
        for entry in trace or []:
            if not isinstance(entry, dict):
                continue
            url = str(entry.get("url", ""))
            status = int(entry.get("status") or 0)
            headers = entry.get("headers") or {}
            body = entry.get("body") or ""
            if isinstance(body, str):
                body = body.encode("utf-8")
            self._by_url[url] = (status, dict(headers), body)

    def fetch(self, url, *, method="GET", headers=None, data=None, timeout=15.0,
              note="", max_body=65536):
        from .safehttp import HttpExchange

        if self.scope_checker is not None and not self.scope_checker.is_in_scope(url):
            ex = HttpExchange(method, url, None, dict(headers or {}), {}, "", 0.0,
                              note or "blocked: out of scope", blocked=True)
            return ex, b""

        status, resp_headers, body = self._by_url.get(url, (404, {}, b""))
        snippet = body[:2048].decode("utf-8", "replace")
        ex = HttpExchange(method, url, status, dict(headers or {}), resp_headers,
                          snippet, 0.0, note)
        return ex, body


# --------------------------------------------------------------------------- #
# Parser registration (called from cli.build_parser)
# --------------------------------------------------------------------------- #


def register_parsers(sub) -> None:
    w = sub.add_parser("web", help="deterministic web scope + vulnerability verification")
    wsub = w.add_subparsers(dest="sub", required=True)

    sc = wsub.add_parser("scope", help="deterministic allow/deny scope decision")
    sc.add_argument("asset", nargs="?", help="URL or hostname to check")
    sc.add_argument("--allow", action="append", default=[],
                    help="allowed pattern (repeat or comma-separate), e.g. '*.target.com'")
    sc.add_argument("--allow-file", help="file of allowed patterns, one per line")
    sc.add_argument("--exclude", action="append", default=[],
                    help="excluded pattern (repeat or comma-separate)")
    sc.add_argument("--exclude-file", help="file of excluded patterns, one per line")
    sc.add_argument("--exclude-class", action="append", default=[],
                    help="excluded vulnerability class (repeat or comma-separate)")
    sc.add_argument("--vuln-class", help="check whether a vulnerability class is allowed")
    sc.add_argument("--input-file", help="filter URLs from a file, one per line")
    sc.add_argument("--output", help="write in-scope URLs here (with --input-file)")
    sc.add_argument("--json", action="store_true", help="machine-readable JSON")
    sc.add_argument("--explain", action="store_true", help="print the matched rule + reason")
    sc.set_defaults(func=cmd_web_scope_check)

    vf = wsub.add_parser("verify", help="run the deterministic oracle for a finding")
    vf.add_argument("--finding", required=True, help="finding JSON file")
    vf.add_argument("--live", action="store_true",
                    help="run real requests (requires in-scope target); without it a "
                         "recorded 'http_trace' in the finding is replayed offline")
    vf.add_argument("--allow", action="append", default=[], help="in-scope pattern (repeat)")
    vf.add_argument("--allow-file", help="file of in-scope patterns")
    vf.add_argument("--exclude", action="append", default=[], help="excluded pattern (repeat)")
    vf.add_argument("--exclude-file", help="file of excluded patterns")
    vf.add_argument("--json", action="store_true")
    vf.set_defaults(func=cmd_web_verify)

    cl = wsub.add_parser("classes", help="list verifiable vulnerability classes")
    cl.add_argument("--json", action="store_true")
    cl.set_defaults(func=cmd_web_classes)

