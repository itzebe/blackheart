"""Capture a JavaScript app's API calls at runtime, with an honest fallback.

The static extractor (``crawl.js_endpoints``) reads literal paths. A bundle that
builds a URL at runtime, or fetches a remote API host, needs a real browser. This
module runs the page in Playwright when it is installed and records every request
the page makes; when Playwright is absent it returns ``available=False`` with the
reason, so the caller never mistakes a static read for a runtime capture.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass
class JsCapture:
    url: str
    endpoints: list[str] = field(default_factory=list)
    available: bool = False
    detail: str = ""

    def to_dict(self) -> dict:
        return {"url": self.url, "endpoints": self.endpoints,
                "available": self.available, "detail": self.detail}


def capture_js_endpoints(url: str, *, timeout: float = 20.0,
                         same_origin_only: bool = True) -> JsCapture:
    """Load ``url`` in a headless browser and record the requests it makes."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception as exc:  # noqa: BLE001 - an absent browser is a gap, not clean
        return JsCapture(url, [], False,
                         f"playwright not installed ({type(exc).__name__}); "
                         "using the static extractor")
    origin = urlsplit(url).netloc
    seen: set[str] = set()
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.on("request", lambda req: seen.add(req.url))
                page.goto(url, wait_until="networkidle", timeout=int(timeout * 1000))
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001
        return JsCapture(url, [], False, f"browser run failed: {type(exc).__name__}: {exc}")
    endpoints = sorted(
        u for u in seen
        if not same_origin_only or urlsplit(u).netloc == origin
    )
    return JsCapture(url, endpoints, True, f"captured {len(endpoints)} request(s) at runtime")
