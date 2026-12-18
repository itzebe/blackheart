"""One bounded web scan: crawl the authorized origin, then drive the tools on it.

The crawler discovers endpoints and parameters; the adapters drive the real
binaries (httpx, nuclei, dalfox, katana, wafw00f, arjun, ffuf) against them and
parse their own machine-readable output. Every request passes the same
authorization gate, every run is bounded (page/depth/URL caps), and every run is
recorded as evidence by the caller. A tool finding is a lead, never a finding.

This is the composition the earlier web layer lacked: before it, the crawl result
and the tool adapters existed but nothing handed one to the other, so an operator
had to copy URLs by hand.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..models import AuthorizationRecord
from ..tools.adapters import (
    run_arjun,
    run_dalfox,
    run_ffuf,
    run_gobuster,
    run_httpx,
    run_katana,
    run_nuclei,
    run_sqlmap,
    run_wafw00f,
)
from ..tools.adapters.base import ToolRun
from .crawl import CrawlResult, crawl

#: Tools that need no extra operator input.
DEFAULT_TOOLS: tuple[str, ...] = ("httpx", "nuclei")
#: Tools that scan a URL carrying parameters.
PARAM_TOOLS: tuple[str, ...] = ("dalfox", "sqlmap")
KNOWN_TOOLS: tuple[str, ...] = (
    "httpx", "nuclei", "dalfox", "katana", "wafw00f", "arjun", "ffuf", "gobuster",
)


@dataclass
class WebScanResult:
    base: str
    crawl: CrawlResult
    runs: list[ToolRun] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)

    def findings(self) -> list[dict]:
        out: list[dict] = []
        for run in self.runs:
            for finding in run.findings:
                out.append({"tool": run.tool, **finding.to_dict()})
        return out

    def to_dict(self) -> dict:
        return {
            "base": self.base,
            "crawl": self.crawl.to_dict(),
            "tools": [r.to_dict() for r in self.runs],
            "skipped": self.skipped,
            "findings": self.findings(),
        }


def _targets(crawl_result: CrawlResult, limit: int) -> list[str]:
    seen: list[str] = []
    for url in [crawl_result.base, *crawl_result.pages, *crawl_result.js_endpoints]:
        if url and url not in seen:
            seen.append(url)
        if len(seen) >= limit:
            break
    return seen


def web_scan(
    record: AuthorizationRecord,
    base_url: str,
    *,
    asset: str = "",
    headers: Optional[dict] = None,
    allow_private: bool = False,
    tools: tuple[str, ...] = DEFAULT_TOOLS,
    wordlist: str = "",
    max_pages: int = 20,
    max_depth: int = 2,
    max_targets: int = 10,
    timeout: float = 10.0,
    tool_timeout: int = 600,
    runtime: bool = False,
    browser: Optional[str] = None,
    severity: str = "",
) -> WebScanResult:
    """Crawl, then drive each requested tool against the discovered surface.

    An unknown tool name raises before anything runs, so a typo cannot silently
    skip a check. A tool that needs a wordlist is recorded in ``skipped`` with
    its reason rather than run with a guessed one.
    """
    unknown = sorted(set(tools) - set(KNOWN_TOOLS))
    if unknown:
        raise ValueError(
            f"unknown web tool(s) {', '.join(unknown)}; known: "
            + ", ".join(KNOWN_TOOLS))

    crawl_result = crawl(
        base_url, record=record, allow_private=allow_private, headers=headers,
        max_pages=max_pages, max_depth=max_depth, timeout=timeout,
        runtime=runtime, browser=browser)
    result = WebScanResult(base_url, crawl_result)
    asset = asset or base_url
    targets = _targets(crawl_result, max_targets)
    param_urls = [u for u, params in crawl_result.params.items() if params]

    for tool in tools:
        if tool in ("ffuf", "gobuster"):
            if not wordlist:
                result.skipped.append({"tool": tool, "reason": "requires --wordlist"})
                continue
            fuzz = base_url if "FUZZ" in base_url else base_url.rstrip("/") + "/FUZZ"
            if tool == "ffuf":
                result.runs.append(run_ffuf(
                    fuzz, wordlist, record=record, asset=asset, timeout=tool_timeout))
            else:
                result.runs.append(run_gobuster(
                    base_url, wordlist, record=record, asset=asset, timeout=tool_timeout))
            continue
        if tool in PARAM_TOOLS:
            if not param_urls:
                result.skipped.append({
                    "tool": tool,
                    "reason": "no crawled URL carried a query parameter"})
                continue
            for url in param_urls[:max_targets]:
                if tool == "dalfox":
                    result.runs.append(run_dalfox(
                        url, record=record, asset=asset, timeout=tool_timeout))
                else:
                    result.runs.append(run_sqlmap(
                        url, record=record, asset=asset, timeout=tool_timeout))
            continue
        if tool == "katana":
            result.runs.append(run_katana(
                base_url, record=record, asset=asset, depth=max_depth,
                timeout=tool_timeout))
            continue
        if tool == "wafw00f":
            result.runs.append(run_wafw00f(
                base_url, record=record, asset=asset, timeout=tool_timeout))
            continue
        if tool == "arjun":
            for url in targets[:max_targets]:
                result.runs.append(run_arjun(
                    url, record=record, asset=asset, timeout=tool_timeout))
            continue
        if tool == "httpx":
            for url in targets[:max_targets]:
                result.runs.append(run_httpx(
                    url, record=record, asset=asset, timeout=tool_timeout))
            continue
        if tool == "nuclei":
            result.runs.append(run_nuclei(
                base_url, record=record, asset=asset, severity=severity,
                timeout=tool_timeout))
            continue
    return result
