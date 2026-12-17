"""Bounded, same-origin, read-only crawl to discover endpoints and query parameters.

It never leaves the authorized origin, never sends a state-changing request, and
stops at a page/depth bound. It also reads a JS bundle for the API paths a SPA
calls (fetch/axios/XHR/$.ajax and ``/api/`` ``/vN/`` literals), so a JavaScript
app's real surface is discovered statically without a headless browser. A crawl
is discovery, never a finding.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional

from ..models import AuthorizationRecord
from .gate import authorize, get
from .js_runtime import capture_js_endpoints

_LINK = re.compile(r'href\s*=\s*["\']([^"\'#]+)', re.I)
_FORM = re.compile(r'<form[^>]*action\s*=\s*["\']([^"\']*)', re.I)
_INPUT = re.compile(r'<(?:input|select|textarea)[^>]*name\s*=\s*["\']([^"\']+)', re.I)
_JS_CALL = re.compile(
    r'(?:fetch|axios\.(?:get|post|put|delete|patch)|\.open)\s*\(\s*["\']([^"\']+)["\']',
    re.I,
)
_JS_AJAX = re.compile(r'url\s*:\s*["\']([^"\']+)["\']', re.I)
_JS_PATH = re.compile(r'["\'](/(?:api|v\d+)/[^"\']*)["\']', re.I)


@dataclass
class CrawlResult:
    base: str
    pages: list[str] = field(default_factory=list)
    params: dict[str, list[str]] = field(default_factory=dict)
    js_endpoints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "base": self.base, "pages": self.pages,
            "params": self.params, "js_endpoints": self.js_endpoints,
        }


def js_endpoints(text: str) -> list[str]:
    """Same-origin API paths a JS bundle calls (the SPA surface, read statically)."""
    found: set[str] = set()
    for rx in (_JS_CALL, _JS_AJAX, _JS_PATH):
        for m in rx.finditer(text):
            path = m.group(1)
            if path.startswith("/") and " " not in path:
                found.add(path)
    return sorted(found)


def crawl(base_url: str, *, record: Optional[AuthorizationRecord] = None,
          allow_private: bool = False, headers: Optional[dict] = None,
          max_pages: int = 20, max_depth: int = 2, timeout: float = 10.0,
          runtime: bool = False, browser: Optional[str] = None) -> CrawlResult:
    authorize(record, base_url, allow_private)
    origin = urllib.parse.urlsplit(base_url).netloc
    result = CrawlResult(base_url)
    seen = {base_url}
    js_seen: set[str] = set()
    frontier: list[tuple[str, int]] = [(base_url, 0)]
    while frontier and len(result.pages) < max_pages:
        url, depth = frontier.pop(0)
        status, _h, body = get(url, headers=headers, timeout=timeout)
        if status == 0:
            continue
        result.pages.append(url)
        text = body.decode("utf-8", "replace")
        names = set(_INPUT.findall(text))
        names.update(k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if names:
            result.params[url] = sorted(names)
        for path in js_endpoints(text):
            full = urllib.parse.urljoin(url, path)
            if urllib.parse.urlsplit(full).netloc != origin or full in js_seen:
                continue
            js_seen.add(full)
            result.js_endpoints.append(full)
            if full not in seen and len(result.pages) < max_pages:
                seen.add(full)
                frontier.append((full, depth + 1))
        if depth < max_depth:
            for m in _LINK.finditer(text):
                nxt = urllib.parse.urljoin(url, m.group(1))
                if urllib.parse.urlsplit(nxt).netloc == origin and nxt not in seen:
                    seen.add(nxt)
                    frontier.append((nxt, depth + 1))
    if runtime:
        capture = capture_js_endpoints(base_url, timeout=timeout, browser=browser)
        if capture.available:
            for endpoint in capture.endpoints:
                if urllib.parse.urlsplit(endpoint).netloc == origin and endpoint not in result.js_endpoints:
                    result.js_endpoints.append(endpoint)
    return result
