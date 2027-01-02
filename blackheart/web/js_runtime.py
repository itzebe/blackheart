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
import tempfile
from dataclasses import dataclass, field
from functools import lru_cache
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


@lru_cache(maxsize=8)
def _probe_browser(chromium: str) -> tuple[bool, str]:
    """Ask one binary a trivial page. Cached per *path*, so every caller agrees."""
    try:
        with tempfile.TemporaryDirectory(prefix="blackheart-chromium-probe-") as profile:
            out = subprocess.run(
                _chromium_command(chromium, "about:blank", profile),
                capture_output=True, timeout=15, check=False,
            )
    except subprocess.TimeoutExpired:
        return False, f"{chromium} did not exit within 15s (a snap stub or a hung profile)"
    except Exception as exc:  # noqa: BLE001
        return False, f"{chromium} could not start: {type(exc).__name__}: {exc}"
    code = getattr(out, "returncode", 0)
    if code:
        return False, f"{chromium} exited {code}"
    if not out.stdout.strip():
        return False, f"{chromium} produced no output for about:blank"
    return True, chromium


def chromium_ready(browser: str | None = None) -> tuple[bool, str]:
    """Whether the resolved binary can load a page, not merely whether it exists.

    Some images ship ``/usr/bin/chromium`` as a snap stub: the path resolves, the
    process starts, and it never exits inside a container. A path check called that
    "available", and the capture it guarded then hung until its own timeout -- a
    runner failure that reads as a broken test. A runtime is ready when its own
    binary answers, so the probe asks one trivial page and requires an exit. The
    answer is cached per binary path, so a caller that names the binary and one that
    lets it be resolved cannot disagree about the same browser.
    """
    chromium = browser or chromium_path()
    if chromium is None:
        return False, "no chromium/chrome binary"
    return _probe_browser(chromium)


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


def _chromium_command(chromium: str, url: str, profile: str) -> list[str]:
    """The headless command, with the flags a container needs to finish.

    ``--disable-dev-shm-usage`` keeps Chromium off a small ``/dev/shm`` (the
    default on a CI runner, where the browser otherwise hangs until the timeout),
    and a private ``--user-data-dir`` avoids the profile lock and first-run setup
    that a shared or absent profile triggers.
    """
    return [chromium, "--headless", "--disable-gpu", "--no-sandbox",
            "--disable-dev-shm-usage", "--no-first-run",
            "--no-default-browser-check", "--disable-background-networking",
            f"--user-data-dir={profile}",
            "--virtual-time-budget=5000", "--dump-dom", url]


def dump_dom(url: str, *, timeout: float = 60.0,
             browser: str | None = None) -> tuple[str, str]:
    """Render ``url`` in a real browser and return its DOM, or ``("", reason)``.

    The one caller that needs this is a page whose rules are rendered in
    JavaScript: a plain fetch returns a shell whose visible prose is the page
    title, and no amount of reading the bytes finds a rule. Returns the rendered
    DOM and the reason it worked (or did not), so a caller can never mistake an
    empty render for a page with no rules.
    """
    ready, why = chromium_ready(browser)
    if not ready:
        return "", f"no browser to render the page: {why}"
    chromium = browser or chromium_path()
    assert chromium is not None  # chromium_ready() proved a binary exists
    try:
        with tempfile.TemporaryDirectory(prefix="blackheart-chromium-") as profile:
            out = subprocess.run(_chromium_command(chromium, url, profile),
                                 capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return "", f"the browser did not finish within {timeout:.0f}s"
    except Exception as exc:  # noqa: BLE001
        return "", f"{type(exc).__name__}: {exc}"
    if out.returncode:
        return "", f"the browser exited {out.returncode}"
    dom = out.stdout.decode("utf-8", "replace")
    if not dom.strip():
        return "", "the browser produced no output"
    return dom, f"rendered {len(dom)} bytes of DOM"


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
    if chromium is not None:
        ready, detail = chromium_ready(chromium)
        if not ready:
            return JsCapture(url, [], False, f"no usable browser: {detail}")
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
        failure = ""
        # A browser launch is an external process and its startup failure is
        # transient (a profile lock, a slow first paint); one retry separates that
        # from a browser that cannot capture at all.
        for _attempt in range(2):
            try:
                with tempfile.TemporaryDirectory(prefix="blackheart-chromium-") as profile:
                    out = subprocess.run(
                        _chromium_command(chromium, url, profile),
                        capture_output=True, timeout=timeout + 10, check=False,
                    )
                text = out.stdout.decode("utf-8", "replace")
                if not text.strip():
                    failure = "chromium produced no output"
                    continue
                from .crawl import js_endpoints

                endpoints = _same_origin(js_endpoints(text), url, same_origin_only)
                return JsCapture(url, endpoints, True,
                                 f"chromium --dump-dom captured {len(endpoints)} endpoint(s)")
            except Exception as exc:  # noqa: BLE001
                failure = f"{type(exc).__name__}: {exc}"
        return JsCapture(url, [], False, f"no usable browser: {failure}")
    _available, detail = ensure_browser()
    return JsCapture(url, [], False, f"no browser: {detail}")
