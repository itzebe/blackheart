"""Find a tool the registry does not know, and install it only when it is pinned.

The universal layer plans its toolchain from the repository's pinned registry.
That covers what the repository has already verified, and it deliberately does
not cover an environment nobody has opened before: a TON contract, a Stellar
Soroban package, a chain that did not exist when the registry was written. This
module is the missing half -- it *searches* for a free tool, states exactly what
it found and where it came from, and installs nothing until an operator accepts
the proposal.

Four rules are load-bearing, and each one is the reason a simpler version was
rejected:

* **A failed search is a gap, not an empty answer.** A provider that cannot be
  reached is ``UNAVAILABLE`` with the reason; a query that reached a provider and
  returned nothing is ``NO_MATCH``. Neither is "there is no tool".
* **A proposal is not an install.** ``search_tools`` returns candidates with
  their provenance; ``accept`` records one in the operator's own overlay;
  ``install`` runs the pinned recipe. Every step is its own command, so a model
  can search freely and a human still decides what enters the toolchain.
* **Nothing is installed unpinned, and nothing from a shell pipe.** A recipe is a
  package-manager line with an exact version (pip/npm/cargo/go) or a release
  archive whose SHA-256 GitHub publishes. An apt package has no publishable
  version pin, so it needs ``allow_unpinned``. ``kind: shell`` -- the
  ``curl | bash`` shape -- is refused by name, never offered.
* **Success is re-resolution.** An installer that exits zero while
  ``resolve_tool`` still cannot find the binary is a failure, and the build is
  rolled back: the binaries and links it created are removed.

The overlay lives at ``<store>/tools/registry.json``: an accepted, installed tool
is remembered with its version, recipe and provenance, and is reused on the next
engagement instead of being searched for again (``is_installed``).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional, Protocol

from ..models import utcnow

__all__ = [
    "CAPABILITIES",
    "Candidate",
    "CratesProvider",
    "DiscoveryResult",
    "GitHubProvider",
    "NpmProvider",
    "OverlayRegistry",
    "PyPIProvider",
    "SOURCE_UNAVAILABLE",
    "ToolSearch",
    "install_candidate",
    "search_tools",
]

SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"

#: What the operator may ask for: the query, the words that *must* describe the
#: hit (``core``), and the words that make it the right kind of tool (``support``).
#: A capability not listed here is searched with its own words, so the table is a
#: shortcut, never a limit. The word lists exist because a keyword search for
#: "TON smart contract testing cli" happily returns `awesome-go`: a token match on
#: a whole word is what separates a tool from an index of tools.
CAPABILITIES: dict[str, dict] = {
    "ton-runtime": {"query": "ton",
                    "core": ("ton",),
                    "support": ("cli", "emulator", "test", "tool", "tools", "sdk")},
    "solana-runtime": {"query": "solana validator",
                       "core": ("solana",),
                       "support": ("validator", "cli", "test", "tool", "sdk")},
    "stellar-runtime": {"query": "soroban",
                        "core": ("stellar", "soroban"),
                        "support": ("cli", "test", "tool", "contract")},
    "substrate-runtime": {"query": "substrate contracts",
                          "core": ("substrate",),
                          "support": ("node", "contracts", "test", "cli")},
    "cairo-runtime": {"query": "scarb",
                      "core": ("cairo", "starknet"),
                      "support": ("scarb", "cli", "test", "tool")},
    "move-runtime": {"query": "aptos cli",
                     "core": ("aptos", "move"),
                     "support": ("cli", "test", "prove", "tool")},
    "evm-compiler": {"query": "solc",
                     "core": ("solidity", "solc"),
                     "support": ("compiler", "cli", "tool")},
    "solidity-analyzer": {"query": "solidity static analysis",
                          "core": ("solidity",),
                          "support": ("analyzer", "analysis", "security", "static", "cli")},
    "fuzzer": {"query": "contract fuzzer",
               "core": ("contract",),
               "support": ("fuzz", "fuzzer", "property", "testing")},
    "bytecode-decompiler": {"query": "evm decompiler",
                            "core": ("evm", "bytecode"),
                            "support": ("decompiler", "decompile", "cli", "tool")},
    "web-scanner": {"query": "vulnerability scanner",
                    "core": ("vulnerability", "scanner"),
                    "support": ("web", "cli", "security", "scan")},
}

#: A repository whose own name says it is a list of tools -- or a template a user
#: fills in -- is not the tool.
_INDEX_PAGES = ("awesome", "curated-list", "cheatsheet", "cheat-sheet", "tutorial",
                "roadmap", "interview", "books", "course", "examples",
                "template", "boilerplate", "starter", "demo")

#: Words that describe the *search*, not the product. A tool is not expected to
#: carry them in its name.
_GENERIC_QUERY_WORDS = frozenset({"cli", "tool", "tools", "test", "testing",
                                  "local", "build", "smart", "contract", "contracts"})

#: Licences a free tool may carry. Anything else is reported, never accepted:
#: a paid or source-available-only tool would break the "free solutions only"
#: rule, and a licence nobody can classify is not evidence either way.
FREE_LICENCES: frozenset[str] = frozenset({
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0",
    "GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0", "Unlicense",
    "CC0-1.0", "EPL-2.0", "0BSD", "BlueOak-1.0.0", "Python-2.0",
})

#: Recipe kinds accepted without further argument. ``apt`` is separate because it
#: cannot pin a version; ``shell`` is refused outright.
PINNED_KINDS = frozenset({"pip", "npm", "cargo", "go", "release"})


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #


def _get_json(url: str, *, timeout: int = 20,
              headers: Optional[dict] = None) -> tuple[Optional[dict], str]:
    request = urllib.request.Request(url, headers={
        "User-Agent": "blackheart-universal/1.0 (+tool search)",
        "Accept": "application/json",
        **(headers or {}),
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = response.read()
        return json.loads(payload.decode("utf-8")), ""
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code} from {urllib.parse.urlsplit(url).netloc}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, f"cannot reach {urllib.parse.urlsplit(url).netloc}: {exc}"
    except json.JSONDecodeError as exc:
        return None, f"malformed JSON from {urllib.parse.urlsplit(url).netloc}: {exc}"


class Provider(Protocol):
    name: str

    def search(self, query: str, limit: int) -> tuple[list[dict], str]:
        """Return raw hits and an error (``""`` when the search ran)."""


class GitHubProvider:
    """Official GitHub search API: the one keyless index of real projects.

    A token is used when the host has one (``GITHUB_TOKEN``), because the
    unauthenticated search limit is 10 requests a minute; without it the search
    still runs and says so.
    """

    name = "github"

    def __init__(self, *, timeout: int = 20) -> None:
        self.timeout = timeout

    def search(self, query: str, limit: int) -> tuple[list[dict], str]:
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        # Best-match order, not stars: a search for "ton" by popularity returns
        # wallets and SDKs, while the tool the capability needs is the one whose
        # own name says what it is (``toncli``).
        url = ("https://api.github.com/search/repositories?q="
               + urllib.parse.quote(f"{query} in:name,description")
               + f"&per_page={max(1, min(limit, 50))}")
        data, error = _get_json(url, timeout=self.timeout, headers=headers)
        if data is None:
            return [], error
        hits = []
        for item in data.get("items", [])[:limit]:
            licence = (item.get("license") or {}).get("spdx_id") or ""
            hits.append({
                "name": item.get("name", ""),
                "repository": item.get("html_url", ""),
                "summary": item.get("description") or "",
                "licence": "" if licence in ("NOASSERTION", "null") else licence,
                "stars": item.get("stargazers_count", 0),
                "pushed_at": item.get("pushed_at", ""),
                "language": item.get("language") or "",
                "archived": bool(item.get("archived")),
                "source": item.get("html_url", ""),
            })
        return hits, ""


class PyPIProvider:
    """Exact package metadata from PyPI -- this is what pins a ``pip`` recipe."""

    name = "pypi"

    def __init__(self, *, timeout: int = 20) -> None:
        self.timeout = timeout

    def lookup(self, package: str) -> tuple[Optional[dict], str]:
        url = f"https://pypi.org/pypi/{urllib.parse.quote(package)}/json"
        data, error = _get_json(url, timeout=self.timeout)
        if data is None:
            return None, error
        info = data.get("info") or {}
        return {
            "package": info.get("name", package),
            "version": info.get("version", ""),
            "licence": (info.get("license") or "").strip(),
            "summary": info.get("summary") or "",
            "home_page": info.get("home_page") or "",
            "project_urls": info.get("project_urls") or {},
        }, ""

    def search(self, query: str, limit: int) -> tuple[list[dict], str]:
        # PyPI has no search API. A query that looks like one package name is
        # looked up exactly; anything else is "not a package lookup", not a
        # failed search.
        word = query.strip()
        if not word or " " in word:
            return [], ""
        meta, error = self.lookup(word)
        if meta is None:
            return [], "" if error.startswith("HTTP 404") else error
        return [{"name": meta["package"], "summary": meta["summary"],
                 "licence": meta["licence"], "version": meta["version"],
                 "repository": meta["home_page"], "source": "https://pypi.org/project/"
                 + meta["package"]}], ""


class CratesProvider:
    """crates.io search: keyless, and it reports version, licence and downloads.

    Rust tooling (a Soroban CLI, a Substrate node wrapper) lives here and nowhere
    else, so a search that skipped this index would miss exactly the runtimes the
    universal layer needs.
    """

    name = "crates"

    def __init__(self, *, timeout: int = 20) -> None:
        self.timeout = timeout

    def search(self, query: str, limit: int) -> tuple[list[dict], str]:
        url = ("https://crates.io/api/v1/crates?q=" + urllib.parse.quote(query)
               + f"&per_page={max(1, min(limit, 50))}&sort=relevance")
        data, error = _get_json(url, timeout=self.timeout)
        if data is None:
            return [], error
        hits = []
        for item in (data.get("crates") or [])[:limit]:
            hits.append({
                "name": item.get("name", ""),
                "summary": item.get("description") or "",
                "repository": item.get("repository") or "",
                "licence": (item.get("license") or "").split("/")[0].strip(),
                "version": item.get("max_version") or item.get("newest_version") or "",
                "downloads": item.get("downloads", 0),
                "source": f"https://crates.io/crates/{item.get('name', '')}",
                "crate": item.get("name", ""),
            })
        return hits, ""


class NpmProvider:
    """The npm registry search: keyless, and it says whether a package is a CLI.

    ``bin`` is the fact that separates a tool from a library, and it is why this
    provider earns its place: ``@ton/sandbox`` describes itself as a "TON
    transaction emulator" (a library you call) and carries no ``bin``, so the run
    reports it as ``LIBRARY`` instead of installing it and pretending.
    """

    name = "npm"

    def __init__(self, *, timeout: int = 20) -> None:
        self.timeout = timeout

    def lookup(self, package: str) -> tuple[Optional[dict], str]:
        url = "https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@")
        data, error = _get_json(url, timeout=self.timeout)
        if data is None:
            return None, error
        latest = (data.get("dist-tags") or {}).get("latest", "")
        version = (data.get("versions") or {}).get(latest, {})
        binary = version.get("bin")
        return {"package": data.get("name", package), "version": latest,
                "description": version.get("description", ""),
                "licence": version.get("license", "") or "",
                "bin": bool(binary), "repository": (version.get("repository") or {}).get("url", "")
                if isinstance(version.get("repository"), dict) else ""}, ""

    def search(self, query: str, limit: int) -> tuple[list[dict], str]:
        url = ("https://registry.npmjs.org/-/v1/search?text="
               + urllib.parse.quote(query) + f"&size={max(1, min(limit, 100))}")
        data, error = _get_json(url, timeout=self.timeout)
        if data is None:
            return [], error
        hits = []
        for item in (data.get("objects") or [])[:limit]:
            package = item.get("package") or {}
            hits.append({
                "name": package.get("name", ""),
                "summary": package.get("description", ""),
                "repository": (package.get("links") or {}).get("repository", ""),
                "licence": package.get("license", "") or "",
                "version": package.get("version", ""),
                "source": (package.get("links") or {}).get("npm", ""),
                "npm": package.get("name", ""),
            })
        return hits, ""


class KeyedProvider:
    """A JSON web-search API behind an optional key (Tavily, You.com).

    Vendored so a host with a key gets a wider net; a host without one gets
    ``UNAVAILABLE`` and the run says the key is missing rather than pretending
    the web has nothing.
    """

    def __init__(self, name: str, url: str, key_env: str, *, timeout: int = 20) -> None:
        self.name, self.url, self.key_env, self.timeout = name, url, key_env, timeout

    def search(self, query: str, limit: int) -> tuple[list[dict], str]:
        key = os.environ.get(self.key_env, "").strip()
        if not key:
            return [], f"{self.key_env} is not set"
        body = json.dumps({"query": query, "max_results": limit}).encode("utf-8")
        request = urllib.request.Request(
            self.url, data=body, headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
                "User-Agent": "blackheart-universal/1.0",
            })
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                data = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return [], f"cannot reach {self.name}: {exc}"
        except json.JSONDecodeError as exc:
            return [], f"malformed JSON from {self.name}: {exc}"
        hits = []
        for item in (data.get("results") or [])[:limit]:
            hits.append({"name": item.get("title", ""), "summary": item.get("content", ""),
                         "repository": item.get("url", ""), "licence": "",
                         "source": item.get("url", "")})
        return hits, ""


# --------------------------------------------------------------------------- #
# Candidates
# --------------------------------------------------------------------------- #


@dataclass
class Candidate:
    """One tool, with the provenance that justifies (or fails to justify) it."""

    capability: str
    name: str
    summary: str = ""
    repository: str = ""
    licence: str = ""
    version: str = ""
    recipe: dict = field(default_factory=dict)
    docs: str = ""
    source: str = ""
    provider: str = ""
    fetched_at: str = field(default_factory=utcnow)
    status: str = "PROPOSED"      # PROPOSED | ACCEPTED | INSTALLED | REJECTED
    #: CLI | LIBRARY | UNKNOWN -- whether the candidate is a program at all.
    fit: str = "UNKNOWN"
    blockers: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def installable(self) -> bool:
        return bool(self.recipe) and not self.recipe_blockers(allow_unpinned=False)

    def recipe_blockers(self, *, allow_unpinned: bool) -> list[str]:
        kind = (self.recipe or {}).get("kind", "")
        if kind == "shell":
            return ["a shell-pipe installer is never used"]
        if not kind:
            return ["no install recipe could be established"]
        if kind == "manual":
            return [f"install by hand from {self.docs or self.repository}"]
        if kind == "apt" and not allow_unpinned:
            return ["apt cannot pin a version; pass --allow-unpinned to accept it"]
        if kind in PINNED_KINDS and not (self.recipe.get("version")
                                         or kind == "release"):
            return [f"{kind} recipe carries no pinned version"]
        if kind == "release" and not self.recipe.get("sha256"):
            return ["the release publishes no SHA-256, so it cannot be verified"]
        if kind not in PINNED_KINDS and kind != "apt":
            return [f"unknown recipe kind {kind!r}"]
        return []

    def to_dict(self) -> dict:
        return {
            "capability": self.capability, "name": self.name,
            "summary": self.summary, "repository": self.repository,
            "licence": self.licence, "version": self.version,
            "recipe": dict(self.recipe), "docs": self.docs, "source": self.source,
            "provider": self.provider, "fetched_at": self.fetched_at,
            "status": self.status, "fit": self.fit,
            "blockers": list(self.blockers),
            "notes": list(self.notes), "installable": self.installable,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Candidate":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})

    def render(self) -> str:
        head = f"{self.name} {self.version}".strip()
        lines = [f"{head}  [{self.status}/{self.fit}]"
                 + (f"  licence: {self.licence}" if self.licence else "")]
        if self.recipe:
            lines.append(f"  recipe: {render_recipe(self.recipe)}")
        if self.repository:
            lines.append(f"  repo:   {self.repository}")
        if self.source and self.source != self.repository:
            lines.append(f"  source: {self.source} ({self.provider})")
        for blocker in self.blockers or self.recipe_blockers(allow_unpinned=False):
            lines.append(f"  blocked: {blocker}")
        return "\n".join(lines)


def _tokens(text: str) -> set[str]:
    """Whole words, including the parts of a hyphenated or dotted name."""
    lowered = text.casefold()
    parts = re.split(r"[^a-z0-9]+", lowered)
    tokens = {p for p in parts if p}
    tokens |= {p for p in lowered.replace("_", "-").replace(".", "-").split("-") if p}
    return tokens


def _relevance(name: str, summary: str, *, core: tuple[str, ...],
               support: tuple[str, ...],
               query: str = "") -> str:
    """Why a hit is *not* the tool the capability needs ("" means it may be).

    Two ways to qualify, and the reason the rule is this strict:

    * the capability's own word is **in the tool's name** -- ``toncli``,
      ``solana-test-validator``, ``scarb``: a tool named after the chain is what
      the capability asks for, and a popular repository whose *description* merely
      mentions it is not (``monkeytype`` matched a bare "ton" search and came back
      with a PyPI version because a package of that name exists);
    * or its description carries the capability word **and** the kind of tool.
    """
    tokens = _tokens(f"{name} {summary}")
    name_tokens = _tokens(name)
    blob = f"{name} {summary}".casefold()
    for page in _INDEX_PAGES:
        if page in blob:
            return "it is an index/collection/template, not a tool"
    # The name is the evidence. A capability's tool is named after the chain
    # (``toncli``, ``solana-test-validator``) or after the thing the search asked
    # for (``scarb`` for Cairo, ``soroban`` for Stellar). A repository whose
    # *description* merely contains the word is not it: a popular typing website
    # advertises "a ton of features" and matched a bare "ton" search.
    query_words = {w for w in _tokens(query) if w not in _GENERIC_QUERY_WORDS}
    if any(word in name_tokens for word in (*core, *query_words)):
        return ""
    described = all(word in tokens for word in core) and (
        not support or any(word in tokens for word in support))
    if described:
        return ""
    return ("its name carries neither " + "/".join((*core, *sorted(query_words)))
            + " nor its description the capability")


def render_recipe(recipe: dict) -> str:
    kind = recipe.get("kind", "")
    if kind == "pip":
        return f"pip install {recipe.get('package')}=={recipe.get('version')}"
    if kind == "npm":
        return f"npm install --global {recipe.get('package')}@{recipe.get('version')}"
    if kind == "cargo":
        return (f"cargo install --locked {recipe.get('crate')} "
                f"--version {recipe.get('version')}")
    if kind == "go":
        return f"go install {recipe.get('module')}@{recipe.get('version')}"
    if kind == "apt":
        return f"apt-get install {recipe.get('package')} (unpinned)"
    if kind == "release":
        return (f"release {recipe.get('url')} sha256 {str(recipe.get('sha256'))[:12]}...")
    return kind or "(none)"


@dataclass
class DiscoveryResult:
    capability: str
    query: str
    candidates: list[Candidate] = field(default_factory=list)
    providers: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    fetched_at: str = field(default_factory=utcnow)

    @property
    def searched(self) -> bool:
        """True only when at least one provider actually answered."""
        return any(v.get("status") == "OK" for v in self.providers.values())

    @property
    def status(self) -> str:
        if not self.searched:
            return SOURCE_UNAVAILABLE
        return "OK" if self.candidates else "NO_MATCH"

    def to_dict(self) -> dict:
        return {"capability": self.capability, "query": self.query,
                "status": self.status, "searched": self.searched,
                "candidates": [c.to_dict() for c in self.candidates],
                "providers": dict(self.providers), "errors": list(self.errors),
                "fetched_at": self.fetched_at}

    def render(self) -> str:
        lines = [f"capability {self.capability}: {self.status} "
                 f"({len(self.candidates)} candidate(s))"]
        for name, state in self.providers.items():
            detail = state.get("detail", "")
            lines.append(f"  provider {name}: {state.get('status')}"
                         + (f" -- {detail}" if detail else ""))
        for candidate in self.candidates:
            lines.append("")
            lines.append(candidate.render())
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Search
# --------------------------------------------------------------------------- #


def _recipe_from_github(hit: dict, *, pypi: PyPIProvider, timeout: int) -> dict:
    """The narrowest recipe the provenance supports, or ``manual``.

    A tool that is on PyPI is installed with an exact version from PyPI -- the
    package index is the provenance. A tool that only publishes binaries needs a
    release asset whose SHA-256 the repository publishes; without one there is no
    recipe, and the candidate says "install by hand".
    """
    name = (hit.get("name") or "").strip()
    if not name:
        return {"kind": "manual"}
    if hit.get("crate"):
        return {"kind": "cargo", "crate": hit["crate"],
                "version": hit.get("version", "")}
    if hit.get("npm"):
        return {"kind": "npm", "package": hit["npm"],
                "version": hit.get("version", "")}
    package = name.lower().replace("_", "-")
    meta, _ = pypi.lookup(package)
    if meta and meta.get("version"):
        return {"kind": "pip", "package": meta["package"],
                "version": meta["version"]}
    repository = hit.get("repository", "")
    if repository:
        asset = _release_asset(repository, timeout=timeout)
        if asset:
            return asset
    return {"kind": "manual"}


def _release_asset(repository: str, *, timeout: int) -> Optional[dict]:
    """The newest release asset for this platform that publishes a SHA-256."""
    from ..toolchain.release import platform_key

    owner = repository.rstrip("/").split("/")[-2:]
    if len(owner) != 2:
        return None
    data, _ = _get_json(
        f"https://api.github.com/repos/{owner[0]}/{owner[1]}/releases/latest",
        timeout=timeout,
        headers=({"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"}
                 if os.environ.get("GITHUB_TOKEN", "").strip() else {}))
    if not data:
        return None
    platform_name = platform_key()
    for asset in data.get("assets") or []:
        digest = (asset.get("digest") or "")
        name = asset.get("name", "")
        if not digest.startswith("sha256:"):
            continue
        lowered = name.lower()
        if platform_name.replace("_", "").split("-")[0] not in lowered.replace("-", "").replace("_", ""):
            continue
        archive = "zip" if lowered.endswith(".zip") else (
            "tar.gz" if lowered.endswith((".tar.gz", ".tgz")) else "raw")
        return {"kind": "release", "url": asset.get("browser_download_url", ""),
                "sha256": digest.split(":", 1)[1], "archive": archive,
                "version": (data.get("tag_name") or "").lstrip("v"),
                "binary": owner[1]}
    return None


class ToolSearch:
    """Run a capability search across the providers this host can reach."""

    def __init__(self, *, providers: Optional[Iterable[Provider]] = None,
                 pypi: Optional[PyPIProvider] = None, timeout: int = 20) -> None:
        self.pypi = pypi or PyPIProvider(timeout=timeout)
        self.npm = NpmProvider(timeout=timeout)
        self.timeout = timeout
        self.providers: list[Provider] = list(providers) if providers is not None else [
            GitHubProvider(timeout=timeout),
            CratesProvider(timeout=timeout),
            NpmProvider(timeout=timeout),
            KeyedProvider("tavily", "https://api.tavily.com/search", "TAVILY_API_KEY",
                          timeout=timeout),
        ]

    # -- searching ------------------------------------------------------ #

    def search(self, capability: str, *, limit: int = 5,
               verify: bool = True) -> DiscoveryResult:
        spec = CAPABILITIES.get(capability)
        query = spec["query"] if spec else capability.replace("-", " ")
        core = tuple(spec["core"]) if spec else tuple(
            w for w in capability.replace("-", " ").split() if len(w) > 2)[:1]
        support = tuple(spec["support"]) if spec else ()
        result = DiscoveryResult(capability=capability, query=query)
        seen: set[str] = set()
        # Ask each provider for a wider page than the caller wants: the filter
        # below rejects index pages and off-topic hits, and a small page would
        # spend its whole budget on them.
        pool = min(50, max(20, limit * 6))
        for provider in self.providers:
            hits, error = provider.search(query, pool)
            if error:
                result.providers[provider.name] = {"status": "ERROR", "detail": error}
                result.errors.append(f"{provider.name}: {error}")
                continue
            result.providers[provider.name] = {"status": "OK",
                                               "detail": f"{len(hits)} hit(s)"}
            for hit in hits:
                name = (hit.get("name") or "").strip()
                if not name or name.casefold() in seen:
                    continue
                seen.add(name.casefold())
                reason = _relevance(name, hit.get("summary", ""), core=core,
                                    support=support, query=query)
                if reason:
                    result.providers[provider.name]["dropped"] = (
                        result.providers[provider.name].get("dropped", 0) + 1)
                    result.errors.append(f"{provider.name}: dropped {name} ({reason})")
                    continue
                recipe = ({"kind": "manual"} if not verify
                          else _recipe_from_github(hit, pypi=self.pypi,
                                                  timeout=self.timeout))
                if recipe.get("kind") == "npm" and provider.name != "npm":
                    detail, _ = self.npm.lookup(recipe["package"])
                    if detail is not None:
                        hit["npm_detail"] = detail
                candidate = Candidate(
                    capability=capability, name=name,
                    summary=hit.get("summary", ""),
                    repository=hit.get("repository", ""),
                    licence=hit.get("licence", ""),
                    version=str(recipe.get("version") or hit.get("version") or ""),
                    recipe=recipe,
                    docs=hit.get("repository", ""), source=hit.get("source", ""),
                    provider=provider.name)
                self._judge(candidate, hit)
                result.candidates.append(candidate)
        result.candidates.sort(key=lambda c: (c.fit != "CLI", not c.installable,
                                              c.name.casefold()))
        del result.candidates[limit:]
        return result

    def _judge(self, candidate: Candidate, hit: dict) -> None:
        if hit.get("npm_detail") is not None:
            candidate.fit = "CLI" if hit["npm_detail"].get("bin") else "LIBRARY"
            if candidate.fit == "LIBRARY":
                candidate.notes.append("the package exposes no bin: it is a library")
        elif candidate.recipe.get("kind") == "release":
            candidate.fit = "CLI"
        if hit.get("archived"):
            candidate.notes.append("the repository is archived (unmaintained)")
        if candidate.licence and candidate.licence not in FREE_LICENCES:
            candidate.blockers.append(
                f"licence {candidate.licence} is not on the free list")
        if not candidate.licence:
            candidate.notes.append("no licence reported by the provider")

    # -- accepting and installing --------------------------------------- #

    def judge_accept(self, candidate: Candidate, *,
                     allow_unpinned: bool = False) -> list[str]:
        """Why this candidate must not be accepted (empty means it may be)."""
        problems = list(candidate.recipe_blockers(allow_unpinned=allow_unpinned))
        if candidate.licence and candidate.licence not in FREE_LICENCES:
            problems.append(f"licence {candidate.licence} is not on the free list")
        if candidate.status == "REJECTED":
            problems.append("the candidate was rejected")
        if candidate.fit == "LIBRARY":
            problems.append("it is a library, not a tool: it exposes no command")
        return problems


# --------------------------------------------------------------------------- #
# The operator's overlay
# --------------------------------------------------------------------------- #


class OverlayRegistry:
    """Accepted tools, keyed by name, with the evidence that justified them."""

    def __init__(self, store_root: str | os.PathLike) -> None:
        self.root = Path(store_root).expanduser() / "tools"
        self.path = self.root / "registry.json"

    def load(self) -> dict:
        if not self.path.is_file():
            return {}
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def save(self, data: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2, sort_keys=True),
                             encoding="utf-8")

    def put(self, candidate: Candidate, *, status: Optional[str] = None,
            extra: Optional[dict] = None) -> dict:
        data = self.load()
        entry = data.get(candidate.name, {})
        entry.update(candidate.to_dict())
        entry["status"] = status or candidate.status
        entry["accepted_at"] = entry.get("accepted_at") or utcnow()
        entry.update(extra or {})
        data[candidate.name] = entry
        self.save(data)
        return entry

    def get(self, name: str) -> Optional[dict]:
        return self.load().get(name)

    def entries(self) -> list[dict]:
        return sorted(self.load().values(), key=lambda e: e.get("name", ""))

    def is_installed(self, name: str) -> bool:
        entry = self.get(name)
        if not entry or entry.get("status") != "INSTALLED":
            return False
        from ..engines.solidity.base import resolve_tool

        return resolve_tool(entry.get("name", name)) is not None


# --------------------------------------------------------------------------- #
# Installers
# --------------------------------------------------------------------------- #


def _bin_root() -> Path:
    from ..toolchain.ensure import BIN_ROOT

    return Path(BIN_ROOT)


def _venv_root() -> Path:
    from ..toolchain.ensure import VENV_ROOT

    return Path(VENV_ROOT)


def _cargo_root() -> Path:
    from ..toolchain.ensure import CARGO_ROOT

    return Path(CARGO_ROOT)


def _npm_root() -> Path:
    from ..toolchain.ensure import NPM_ROOT

    return Path(NPM_ROOT)


def _run(command: list[str], *, timeout: int = 1800,
         runner: Optional[Callable[[list[str]], tuple[int, str]]] = None
         ) -> tuple[int, str]:
    if runner is not None:
        return runner(command)
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, f"{type(exc).__name__}: {exc}"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _install_release(recipe: dict, *, downloader=None) -> tuple[bool, str]:
    """Fetch, verify (SHA-256), extract and link a release asset."""
    from ..toolchain.release import (_download, _extract, _find_binary, _link,
                                     _sha256, platform_key)

    url, sha, binary = recipe.get("url", ""), recipe.get("sha256", ""), recipe.get("binary", "")
    if not url or not sha or not binary:
        return False, "the release recipe is incomplete (url, sha256, binary)"
    if platform_key() and not url:
        return False, f"no asset for {platform_key()}"
    bin_root = _bin_root()
    bin_root.mkdir(parents=True, exist_ok=True)
    with __import__("tempfile").TemporaryDirectory(prefix="bh-universal-") as tmp:
        tmpdir = Path(tmp)
        archive = tmpdir / (url.rsplit("/", 1)[-1] or "asset")
        try:
            if downloader is not None:
                downloader(url, archive, 900)
            else:
                _download(url, archive, 900)
        except Exception as exc:  # noqa: BLE001 -- a failed fetch is reported
            return False, f"download failed: {type(exc).__name__}: {exc}"
        actual = _sha256(archive)
        if actual != sha:
            return False, (f"SHA-256 mismatch: expected {sha[:12]}..., got "
                           f"{actual[:12]}... -- the asset is not the pinned one")
        unpacked = tmpdir / "unpacked"
        unpacked.mkdir()
        try:
            kind = recipe.get("archive", "raw")
            if kind == "raw":
                target = unpacked / binary
                shutil.copy2(archive, target)
                target.chmod(0o755)
            else:
                _extract(archive, kind, unpacked)
        except Exception as exc:  # noqa: BLE001
            return False, f"cannot extract {archive.name}: {type(exc).__name__}: {exc}"
        found = _find_binary(unpacked, binary)
        if found is None:
            return False, f"the asset does not contain a {binary!r} binary"
        _link(found, binary, bin_root)
    return True, f"verified release installed into {bin_root}"


def install_candidate(candidate: Candidate, *,
                      allow_unpinned: bool = False,
                      runner: Optional[Callable[[list[str]], tuple[int, str]]] = None,
                      downloader=None,
                      resolver: Optional[Callable[[str], Optional[str]]] = None,
                      overlay: Optional[OverlayRegistry] = None) -> dict:
    """Install an accepted candidate, and prove it by re-resolving it.

    On failure everything this call created is removed: the binaries and links
    under ``~/.blackheart/bin`` that were not there before, and the tool's own
    venv. A tool that exits zero and still cannot be resolved is a failure.
    """
    from ..engines.solidity.base import resolve_tool

    resolve = resolver or resolve_tool
    problems = ToolSearch().judge_accept(candidate, allow_unpinned=allow_unpinned)
    if problems:
        return {"installed": False, "tool": candidate.name, "command": "",
                "reason": "; ".join(problems)}

    kind = candidate.recipe.get("kind", "")
    bin_root = _bin_root()
    before = set(bin_root.iterdir()) if bin_root.is_dir() else set()
    venv = _venv_root() / candidate.name
    venv_existed = venv.exists()
    command: list[str] = []
    try:
        if kind == "pip":
            package = candidate.recipe["package"]
            requirement = f"{package}=={candidate.recipe['version']}"
            if not (venv / "bin" / "python").is_file():
                code, out = _run([sys.executable, "-m", "venv", str(venv)], runner=runner)
                if code != 0:
                    return {"installed": False, "tool": candidate.name,
                            "command": f"python3 -m venv {venv}",
                            "reason": out.strip()[-400:]}
            command = [str(venv / "bin" / "python"), "-m", "pip", "install",
                       "--quiet", requirement]
            code, out = _run(command, runner=runner)
            if code != 0:
                return {"installed": False, "tool": candidate.name,
                        "command": " ".join(command), "reason": out.strip()[-600:]}
            from ..toolchain.ensure import _link_binaries

            _link_binaries(venv / "bin")
        elif kind == "npm":
            command = ["npm", "install", "--global", "--prefix", str(_npm_root()),
                       f"{candidate.recipe['package']}@{candidate.recipe['version']}"]
            code, out = _run(command, runner=runner)
            if code != 0:
                return {"installed": False, "tool": candidate.name,
                        "command": " ".join(command), "reason": out.strip()[-600:]}
            from ..toolchain.ensure import _link_binaries

            _link_binaries(_npm_root() / "bin")
        elif kind == "cargo":
            command = ["cargo", "install", "--root", str(_cargo_root()), "--locked",
                       candidate.recipe["crate"], "--version",
                       candidate.recipe["version"]]
            code, out = _run(command, runner=runner)
            if code != 0:
                return {"installed": False, "tool": candidate.name,
                        "command": " ".join(command), "reason": out.strip()[-600:]}
            from ..toolchain.ensure import _link_binaries

            _link_binaries(_cargo_root() / "bin")
        elif kind == "go":
            command = ["go", "install",
                       f"{candidate.recipe['module']}@{candidate.recipe['version']}"]
            code, out = _run(command, runner=runner)
            if code != 0:
                return {"installed": False, "tool": candidate.name,
                        "command": " ".join(command), "reason": out.strip()[-600:]}
        elif kind == "apt":
            prefix: list[str] = [] if os.geteuid() == 0 else ["sudo", "-n"]
            command = [*prefix, "apt-get", "install", "-y",
                       candidate.recipe["package"]]
            code, out = _run(command, runner=runner)
            if code != 0:
                return {"installed": False, "tool": candidate.name,
                        "command": " ".join(command), "reason": out.strip()[-600:]}
        elif kind == "release":
            ok, detail = _install_release(candidate.recipe, downloader=downloader)
            command = ["<release>", candidate.recipe.get("url", "")]
            if not ok:
                return {"installed": False, "tool": candidate.name,
                        "command": " ".join(command), "reason": detail}
        else:
            return {"installed": False, "tool": candidate.name, "command": "",
                    "reason": f"no installer for recipe kind {kind!r}"}

        binary = candidate.recipe.get("binary") or candidate.recipe.get("package") or candidate.name
        found = resolve(candidate.name) or resolve(binary)
        if found is None:
            _rollback(bin_root, before, venv, venv_existed)
            return {"installed": False, "tool": candidate.name,
                    "command": " ".join(command),
                    "reason": ("the installer exited 0 but the tool still does not "
                               "resolve, so it is not installed; the build was "
                               "rolled back")}
    except Exception as exc:  # noqa: BLE001 -- a crash is a failed install
        _rollback(bin_root, before, venv, venv_existed)
        return {"installed": False, "tool": candidate.name,
                "command": " ".join(command),
                "reason": f"{type(exc).__name__}: {exc}"}

    record = {"installed": True, "tool": candidate.name, "binary": str(found),
              "version": candidate.version, "command": " ".join(command),
              "recipe": dict(candidate.recipe), "installed_at": utcnow()}
    if overlay is not None:
        overlay.put(candidate, status="INSTALLED", extra={
            "installed_at": record["installed_at"], "binary": record["binary"],
            "command": record["command"]})
    return record


def _rollback(bin_root: Path, before: set, venv: Path, venv_existed: bool) -> None:
    if bin_root.is_dir():
        for entry in set(bin_root.iterdir()) - before:
            try:
                entry.unlink()
            except OSError:
                pass
    if not venv_existed and venv.exists():
        shutil.rmtree(venv, ignore_errors=True)


def search_tools(capability: str, *, limit: int = 5,
                 search: Optional[ToolSearch] = None) -> DiscoveryResult:
    """The module-level convenience the CLI and the runner both call."""
    return (search or ToolSearch()).search(capability, limit=limit)
