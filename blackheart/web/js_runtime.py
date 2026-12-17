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
import sys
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


def ensure_browser(*, install: bool = False) -> tuple[bool, str]:
    """Report whether the runtime capture can run, optionally installing Playwright.

    ``install=True`` runs ``pip install playwright`` and, when the system Chromium is
    absent, ``playwright install chromium``. It returns ``(available, detail)``; a
    failure is a gap with the exact remedy, never a silent static read.
    """
    try:
        import playwright  # noqa: F401

        return True, "playwright available"
    except Exception:
        if not install:
            return False, "playwright not installed: pip install playwright"
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--quiet", "playwright"],
            capture_output=True, timeout=600, check=True,
        )
    except Exception as exc:  # noqa: BLE001
        return False, f"playwright install failed: {type(exc).__name__}: {exc}"
    if chromium_path() is None:
        try:
            subprocess.run(
                [sys.executable, "-m", "playwright", "install", "chromium"],
                capture_output=True, timeout=900, check=True,
            )
        except Exception as exc:  # noqa: BLE001
            return False, f"playwright browser install failed: {type(exc).__name__}: {exc}"
    try:
        import playwright  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return False, f"playwright still unavailable after install: {type(exc).__name__}"
    return True, "playwright installed"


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
                         same_origin_only: bool = True,
                         browser: str | None = None) -> JsCapture:
    """Load ``url`` in a real browser and record the requests it makes.

    ``browser`` overrides the Chromium path, so a host with a browser but no network
    can still capture without installing anything.
    """
    chromium = browser or chromium_path()
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:  # noqa: BLE001 - Playwright is optional
        sync_playwright = None  # type: ignore[assignment]
    if sync_playwright is not None:
        seen: set[str] = set()
        try:
            with sync_playwright() as pw:
                pw_browser = pw.chromium.launch(headless=True, executable_path=chromium)
                try:
                    page = pw_browser.new_page()
                    page.on("request", lambda req: seen.add(req.url))
                    page.goto(url, wait_until="networkidle", timeout=int(timeout * 1000))
                finally:
                    pw_browser.close()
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
    _available, detail = ensure_browser()
    return JsCapture(url, [], False, f"no browser: {detail}")
