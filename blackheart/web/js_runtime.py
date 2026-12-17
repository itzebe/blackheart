"""Capture a JavaScript app's API calls at runtime, with an honest fallback.

The static extractor (``crawl.js_endpoints``) reads literal paths. A bundle that
builds a URL at runtime, or fetches a remote API host, needs a real browser. This
module runs the page in Playwright when it is installed and records every request
the page makes; when Playwright is absent it returns ``available=False`` with the
reason, so the caller never mistakes a static read for a runtime capture.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from urllib.parse import urlsplit


def chromium_path() -> str | None:
    """The system Chromium, if one is installed (``$BLACKHEART_CHROMIUM`` wins)."""
    for candidate in (
        os.environ.get("BLACKHEART_CHROMIUM"),
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def _same_origin(endpoints: list[str], url: str, same_origin_only: bool) -> list[str]:
    if not same_origin_only:
        return sorted(set(endpoints))
    origin = urlsplit(url).netloc
    return sorted({e for e in endpoints if urlsplit(e).netloc in ("", origin)})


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
    """Load ``url`` in a real browser and record the requests it makes."""
    chromium = chromium_path()
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:  # noqa: BLE001 - Playwright is optional
        sync_playwright = None  # type: ignore[assignment]
    if sync_playwright is not None:
        seen: set[str] = set()
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True, executable_path=chromium)
                try:
                    page = browser.new_page()
                    page.on("request", lambda req: seen.add(req.url))
                    page.goto(url, wait_until="networkidle", timeout=int(timeout * 1000))
                finally:
                    browser.close()
            endpoints = _same_origin(list(seen), url, same_origin_only)
            return JsCapture(url, endpoints, True, f"playwright captured {len(endpoints)} request(s)")
        except Exception as exc:  # noqa: BLE001
            return JsCapture(url, [], False, f"playwright run failed: {type(exc).__name__}: {exc}")
    if chromium is not None:
        try:
            out = subprocess.run(
                [chromium, "--headless", "--disable-gpu", "--no-sandbox",
                 "--virtual-time-budget=5000", "--dump-dom", url],
                capture_output=True, timeout=timeout, check=False,
            )
            from .crawl import js_endpoints

            text = out.stdout.decode("utf-8", "replace")
            endpoints = _same_origin(js_endpoints(text), url, same_origin_only)
            return JsCapture(url, endpoints, True,
                             f"chromium --dump-dom captured {len(endpoints)} endpoint(s)")
        except Exception as exc:  # noqa: BLE001
            return JsCapture(url, [], False, f"chromium dump failed: {type(exc).__name__}: {exc}")
    return JsCapture(url, [], False, "no browser: install playwright or set BLACKHEART_CHROMIUM")
