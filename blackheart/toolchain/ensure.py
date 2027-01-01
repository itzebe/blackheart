"""Install the tool a run needs at the moment it needs it.

``engines bootstrap`` installs the pinned EVM engines, and ``ingest
--install-tools`` plans the tools a *detected stack* needs. Both are commands the
operator has to know to run, and a run that hit a missing binary returned
``NOT_INSTALLED``/``UNAVAILABLE`` -- a negative the operator then had to answer by
hand. This module removes that round trip: :func:`ensure_tool` resolves the
binary, and if it is absent installs it from the most official recipe available,
re-resolves, and reports what actually landed.

The safety rules are the ones the rest of the toolchain obeys, and they are not
negotiable:

* a **pinned** recipe wins (``engines bootstrap --engine <name>`` installs the
  manifest's exact version; a pip/npm entry uses the registry's pin);
* only official package managers are run automatically (pip into an isolated
  venv, npm, cargo, go, apt) -- a raw ``curl | bash`` never is;
* a recipe whose own installer needs a runtime first (``go install`` needs Go,
  ``cargo install`` needs Rust) installs that runtime through apt first;
* a tool with no safe recipe is reported with its official docs, never guessed at;
* ``BLACKHEART_AUTO_INSTALL=off`` disables installation entirely, so a host or a
  test suite can keep the old fail-closed behaviour;
* success is *re-resolution*, not an exit code: a command that exits zero while
  the resolver still cannot find the tool is not installed.

Installation is not execution. A tool that needs input a project must supply
(``pip-audit -r requirements.txt``, ``clang-tidy`` with a compile database) can be
installed automatically and is still reported as needing that input.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from .lockfile import (InstallLockTimeout, apt_lock_path, install_lock_path,
                       single_flight)
from .provision import PROVISION_SPECS, ProvisionSpec, plan_provision

#: Where a run's installed binaries live. ``resolve_tool`` searches both roots.
HOME_ROOT = Path.home() / ".blackheart"


def venv_path(tool: str) -> Path:
    """The isolated venv a tool is installed into, named by the registry.

    The installer named the directory after the tool while the verifier resolved
    the registry's declared ``venv``, so a correctly installed ``myth`` (in
    ``venvs/myth``) read as **missing** (the registry looked in
    ``venvs/mythril``). One name, resolved from ``tools.ISOLATED_TOOLS``.
    """
    from ..tools import ISOLATED_TOOLS

    lowered = tool.lower()
    for spec in ISOLATED_TOOLS:
        if spec.name == lowered and spec.venv:
            return VENV_ROOT / str(spec.venv)
    return VENV_ROOT / lowered
BIN_ROOT = HOME_ROOT / "bin"
VENV_ROOT = HOME_ROOT / "venvs"
NPM_ROOT = HOME_ROOT / "npm"
CARGO_ROOT = HOME_ROOT / "cargo"

#: pip package (and the console script it installs) for a tool the runs need.
#: A tool absent here falls through to its ``PROVISION_SPECS`` entry.
PIP_PACKAGES: dict[str, str] = {
    "semgrep": "semgrep",
    "vyper": "vyper",
    "boa": "titanoboa",
    "bandit": "bandit",
    "pip-audit": "pip-audit",
    "njsscan": "njsscan",
    "pytest": "pytest",
    "myth": "mythril",
    "slither": "slither-analyzer",
    "halmos": "halmos",
    "wake": "wake",
    "crytic-compile": "crytic-compile",
    "solc-select": "solc-select",
    "evmole": "evmole",
    "sqlmap": "sqlmap",
    "wafw00f": "wafw00f",
    "arjun": "arjun",
}

#: A pip venv is created from the stock interpreter, and since Python 3.12 that
#: venv no longer ships ``setuptools`` -- so a package whose dependency imports
#: ``pkg_resources`` (mythril's ``eth`` does) installs cleanly and then cannot
#: start, which ``tools verify`` reports as missing. Bootstrapping the build
#: tooling with the package is what makes the install operational -- pinned
#: below 81 because setuptools 81 **removed** ``pkg_resources``, so an unpinned
#: bootstrap reinstalls the same failure with a newer version number.
PIP_BOOTSTRAP: tuple[str, ...] = ("setuptools<81", "wheel")

#: npm package for a tool installed through npm.
NPM_PACKAGES: dict[str, str] = {"retire": "retire"}

#: go module path (pinned) for a tool installed through ``go install``. ``go`` is
#: an official package manager, so these run automatically without the
#: remote-installer consent that ``install.sh`` needs -- which is what makes the
#: whole recon / web / supply layer self-provision instead of reporting
#: NOT_INSTALLED until a human installs a binary by hand.
GO_MODULES: dict[str, str] = {
    # recon / web
    "nuclei": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7",
    "httpx": "github.com/projectdiscovery/httpx/cmd/httpx@v1.6.10",
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7",
    "katana": "github.com/projectdiscovery/katana/cmd/katana@v1.1.2",
    "dnsx": "github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.1",
    "naabu": "github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.1",
    "ffuf": "github.com/ffuf/ffuf/v2@v2.1.0",
    "gobuster": "github.com/OJ/gobuster/v3@v3.6.0",
    "dalfox": "github.com/hahwul/dalfox/v2@v2.9.2",
    "gau": "github.com/lc/gau/v2/cmd/gau@v2.2.3",
    "waybackurls": "github.com/tomnomnom/waybackurls@v0.1.0",
    # secrets / dependency / SBOM
    # gitleaks v8.30.1 still declares the legacy module path
    # (github.com/zricethezav/gitleaks/v8), so `go install` must use that path;
    # the renamed github.com/gitleaks/gitleaks/v8 is rejected as a module-path
    # mismatch, and its cmd/gitleaks package does not exist at this tag.
    "gitleaks": "github.com/zricethezav/gitleaks/v8@v8.30.1",
    "trivy": "github.com/aquasecurity/trivy/cmd/trivy@v0.76.2",
    "syft": "github.com/anchore/syft/cmd/syft@v1.57.2",
    "grype": "github.com/anchore/grype/cmd/grype@v0.122.1",
    # go static analysis
    "gosec": "github.com/securego/gosec/v2/cmd/gosec@v2.30.0",
    "govulncheck": "golang.org/x/vuln/cmd/govulncheck@v1.11.0",
    "staticcheck": "honnef.co/go/tools/cmd/staticcheck@v0.8.2",
    "osv-scanner": "github.com/google/osv-scanner/cmd/osv-scanner@v1.9.2",
}

#: cargo crate for a tool installed through ``cargo install``.
CARGO_CRATES: dict[str, str] = {
    "cargo-fuzz": "cargo-fuzz",
    "cargo-audit": "cargo-audit",
    "cargo-deny": "cargo-deny",
}

#: apt package names that differ from the executable.
APT_PACKAGES: dict[str, str] = {
    "node": "nodejs",
    "npm": "npm",
    "cargo": "cargo",
    "rustc": "rustc",
    "go": "golang-go",
    "dotnet": "dotnet-sdk-8.0",
    "mvn": "maven",
    "gradle": "gradle",
}

#: Runtimes an official package manager provides (apt package == name unless
#: mapped). These are what "install any tool" means for a language toolchain: a
#: compiler/runtime is installed like any other prerequisite.
APT_RUNTIMES: dict[str, str] = {
    "rustc": "rustc",
    "cargo": "cargo",
    "go": "golang-go",
    "node": "nodejs",
    "npm": "npm",
    "python3": "python3",
    "mvn": "maven",
    "gradle": "gradle",
    "dotnet": "dotnet-sdk-8.0",
    "composer": "composer",
    "clang": "clang",
    "gcc": "gcc",
    "make": "make",
    "cmake": "cmake",
}

#: Tools an apt package provides that are not language *runtimes* (the scanner /
#: solver layer). Installed like any other prerequisite, via apt -- so they
#: self-provision instead of needing the consent-gated ``install.sh``.
APT_TOOLS: dict[str, str] = {
    "nmap": "nmap",
    "z3": "z3",
}

#: Official upstream installers for the tools no package manager provides. They
#: pipe a remote script into a shell, so they run only when the operator sets
#: ``BLACKHEART_ALLOW_REMOTE_INSTALLER`` -- the same rule ``install.sh`` obeys.
REMOTE_RECIPES: dict[str, str] = {
    "scarb": "curl --proto '=https' --tlsv1.2 -sSf https://docs.swmansion.com/scarb/install.sh | sh",
    "snforge": "curl -L https://foundry.paradigm.xyz | bash && snfoundryup",
    "aptos": "curl -fsSL https://aptos.dev/scripts/install_cli.py | python3 -",
    "sui": "curl -fsSL https://raw.githubusercontent.com/MystenLabs/sui/main/scripts/install.sh | sh",
    "rustup": "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y",
}

#: Tools the repository's own ``install.sh`` provides (the live-protocol layer).
#: They have no package-manager recipe here, so ``install.sh`` is their installer
#: and it is run only with the operator's consent.
REPO_INSTALLED: frozenset[str] = frozenset({
    "nuclei", "httpx", "subfinder", "katana", "dnsx", "gau", "naabu", "ffuf",
    "gobuster", "dalfox", "sqlmap", "nmap", "wafw00f", "arjun", "gitleaks",
    "trivy", "syft", "grype", "bandit", "pip-audit", "njsscan", "retire",
})

#: The runtime a package-manager installer needs before it can run.
RUNTIME_REQUIREMENTS: dict[str, tuple[str, str]] = {
    # installer family -> (runtime executable, apt package)
    "go": ("go", "golang-go"),
    "cargo": ("cargo", "cargo"),
}

#: The installer's own words for "this interpreter has no C headers". A source
#: build needs ``Python.h``, and a stock image ships the runtime without the
#: development package, so every sdist carrying a C extension fails this way --
#: measured on the execution machine: ``eth-wake``'s ``abch_tree_sitter`` and
#: ``mythril``'s ``pyethash``/``ckzg`` all died on the same missing header while
#: ``gcc``, ``make`` and ``rustc`` were present.
PYTHON_HEADER_ERRORS: tuple[str, ...] = (
    "Python.h: No such file or directory",
    "fatal error: Python.h",
    "cannot open include file: 'Python.h'",
)


def missing_python_headers(detail: str) -> bool:
    """Whether an installer failed because the interpreter has no C headers."""
    return any(marker in detail for marker in PYTHON_HEADER_ERRORS)


def python_dev_packages(version_info: Any = None) -> tuple[str, ...]:
    """The apt packages that provide ``Python.h``, most exact first.

    The versioned package is what actually carries the headers on Debian and
    Ubuntu; ``python3-dev`` is the metapackage, kept as the fallback for a distro
    that names only the general one.
    """
    info = version_info or sys.version_info
    return (f"python3.{info[1]}-dev", "python3-dev")


def install_python_headers(
    run: Optional[Callable[[list[str]], tuple[int, str]]] = None,
    attempts: Optional[list] = None,
) -> tuple[int, str]:
    """Install the interpreter's C headers, which a source build needs.

    The caller decides *when* to call this: only when the installer's own message
    named the missing header, so a host that installs from wheels never runs an
    apt command. The package is installed with the same privilege rule the apt
    recipes use, and a stale index is refreshed once (a fresh host has no index,
    so the package looks absent rather than the install failing).
    """
    run = run or _run
    attempts = attempts if attempts is not None else []
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    last: tuple[int, str] = (1, "no python development package tried")
    for package in python_dev_packages():
        command = [*prefix, "apt-get", "install", "-y", package]
        code, detail = run(command)
        attempts.append({"command": f"apt-get install -y {package}", "exit": code,
                         "detail": detail})
        if code != 0 and "Unable to locate package" in detail:
            run([*prefix, "apt-get", "update"])
            code, detail = run(command)
            attempts.append({"command": f"apt-get install -y {package}", "exit": code,
                             "detail": detail})
        last = (code, detail)
        if code == 0:
            return code, detail
    return last


_OFF = {"0", "off", "no", "false", "disabled"}


def auto_install_enabled() -> bool:
    """Whether a missing tool may be installed without being asked.

    On by default: the operator asked the run to finish, and a missing binary is
    a setup fact rather than a finding. ``BLACKHEART_AUTO_INSTALL=off`` restores
    the old fail-closed behaviour for a host that must not change.
    """
    return os.environ.get("BLACKHEART_AUTO_INSTALL", "on").strip().lower() not in _OFF


def remote_installer_allowed() -> bool:
    """Whether an official *remote* installer (the repo's ``install.sh``) may run.

    Never implied by auto-install: that script pipes remote installers into a
    shell, which the engineering rules require an operator to authorise.
    """
    return os.environ.get("BLACKHEART_ALLOW_REMOTE_INSTALLER", "").strip().lower() in {
        "1", "on", "yes", "true"}


def _resolve(tool: str) -> Optional[str]:
    from ..engines.solidity.base import resolve_tool

    paths = resolve_tool(tool)
    return paths.binary if paths is not None else None


#: How long a failed install is remembered, so a run that cannot install a tool
#: does not spend the install budget again on the next run. A host with no
#: network, or a release host that is down, otherwise pays the full timeout on
#: every run -- measured at ~95 s on a four-tool stack.
FAILURE_TTL_SECONDS = 3600.0


def failure_ttl() -> float:
    """The negative-cache lifetime. ``BLACKHEART_INSTALL_RETRY_TTL`` overrides."""
    raw = os.environ.get("BLACKHEART_INSTALL_RETRY_TTL", "").strip()
    if not raw:
        return FAILURE_TTL_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return FAILURE_TTL_SECONDS


def force_install() -> bool:
    """Whether a remembered failure must be retried anyway."""
    return os.environ.get("BLACKHEART_FORCE_INSTALL", "").strip().lower() in {
        "1", "on", "yes", "true"}


def _failure_cache_path() -> Path:
    return HOME_ROOT / "install-attempts.json"


def _load_failures() -> dict[str, dict[str, Any]]:
    try:
        import json

        payload = json.loads(_failure_cache_path().read_text(encoding="utf-8"))
        return payload if isinstance(payload, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_failures(entries: dict[str, dict[str, Any]]) -> None:
    try:
        import json

        path = _failure_cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(entries, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def recent_failure(tool: str) -> Optional[dict[str, Any]]:
    """The remembered failure for ``tool`` if it is still inside its TTL."""
    entry = _load_failures().get(tool.casefold())
    if not isinstance(entry, dict):
        return None
    try:
        age = time.time() - float(entry.get("at", 0.0))
    except (TypeError, ValueError):
        return None
    if age < 0 or age > failure_ttl():
        return None
    return entry


def _record_failure(tool: str, reason: str) -> None:
    entries = _load_failures()
    entries[tool.casefold()] = {"at": time.time(), "reason": reason}
    _save_failures(entries)


def _clear_failure(tool: str) -> None:
    entries = _load_failures()
    if entries.pop(tool.casefold(), None) is not None:
        _save_failures(entries)


def _run(command: list[str], *, timeout: int = 1800) -> tuple[int, str]:
    """Run one installer command. ``command`` is a list: no shell, no injection."""
    try:
        proc = subprocess.run(command, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, f"{command[0]}: {exc}"
    tail = ((proc.stdout or "") + (proc.stderr or "")).strip().splitlines()
    return proc.returncode, " | ".join(tail[-3:])


def _apt_serialised(run: Callable[[list[str]], tuple[int, str]]
                    ) -> Callable[[list[str]], tuple[int, str]]:
    """Serialise ``apt``/``dpkg`` across processes.

    ``apt-get`` takes a global database lock of its own and fails loudly when
    another run holds it, so two runs installing a runtime at once produced a
    spurious "could not provide it". The global lock makes the second run wait
    instead of failing, and an installer that does not touch apt is unaffected.
    """

    def wrapped(command: list[str]) -> tuple[int, str]:
        if not any("apt-get" in part for part in command[:3]):
            return run(command)
        with single_flight(apt_lock_path(HOME_ROOT)):
            return run(command)

    return wrapped


#: Tool-registry names that are bundles rather than one manifest entry.
#: ``foundry`` provisions forge+cast+anvil (see ``provision.py``); ``bootstrap``
#: knows the bundle only through its engine entry, ``forge``.
_ENGINE_ALIASES = {"foundry": "forge", "cast": "forge", "anvil": "forge"}


def _engine_names() -> set[str]:
    try:
        from ..engines.toolchain import load_manifest

        data = load_manifest()
    except Exception:  # noqa: BLE001 -- a missing manifest means "no engines here"
        return set()
    names: set[str] = set()
    for key in ("engines", "bytecode_tools", "toolchain"):
        names.update(str(k) for k in (data.get(key) or {}))
    return names


def _pinned(tool: str) -> str:
    """The registry's pinned version for ``tool``, when it records one."""
    try:
        from ..tools import (DEFAULT_TOOLCHAIN, ISOLATED_TOOLS, LANGUAGE_TOOLCHAIN,
                             LIVE_TOOLCHAIN, RUST_TOOLCHAIN)

        for spec in (*DEFAULT_TOOLCHAIN, *LIVE_TOOLCHAIN, *RUST_TOOLCHAIN,
                     *LANGUAGE_TOOLCHAIN, *ISOLATED_TOOLS):
            entry: Any = spec
            if entry.name == tool and getattr(entry, "pinned", ""):
                return str(entry.pinned)
    except Exception:  # noqa: BLE001 -- the registry is optional here
        pass
    return ""


#: Names that belong to an isolated venv and must never be linked into the
#: toolchain path: ``BIN_ROOT`` is searched first, so a linked ``python`` or
#: ``pip`` shadows the host interpreter for every child process (a ``pip install
#: --user`` then writes into a tool's venv, and nothing behaves as it reads).
_NEVER_LINKED_PREFIXES = ("python", "pip", "activate", "wheel")


def registered_tool_names() -> set:
    """Every name the registry declares, so a dependency cannot claim one.

    A tool's venv carries its *dependencies'* console scripts too, and linking
    them all let a dependency shadow a registered tool: semgrep's venv installs
    the Python ``httpx`` HTTP library, whose ``httpx`` script was linked into
    ``~/.blackheart/bin`` ahead of the ProjectDiscovery ``httpx`` the web layer
    needs. ``tools verify`` then reported the HTTP client's usage line as the
    version and its functional probe failed with "No such option '-e'" -- a
    working tool read as unverified because the wrong binary answered.
    """
    names: set = set()
    try:
        from ..tools import (DEFAULT_TOOLCHAIN, ISOLATED_TOOLS, LANGUAGE_TOOLCHAIN,
                             LIVE_TOOLCHAIN, RUST_TOOLCHAIN)

        for spec in (*DEFAULT_TOOLCHAIN, *LIVE_TOOLCHAIN, *RUST_TOOLCHAIN,
                     *LANGUAGE_TOOLCHAIN, *ISOLATED_TOOLS):
            names.add(str(spec.name).casefold())
    except Exception:  # noqa: BLE001 -- the registry is optional here
        pass
    names.update(name.casefold() for name in _engine_names())
    return names


#: The install roots a *non-venv* recipe writes into, and the registry family
#: each one owns. A ``cargo install --root ~/.blackheart/cargo`` lands the tool in
#: ``cargo/bin``, which is not a venv, so the venv rule alone read every cargo
#: tool as "a dependency claiming a registry name" and refused to link it:
#: ``cargo-audit`` 0.22.1 built and ran from ``~/.blackheart/cargo/bin`` while
#: ``ensure_tool`` reported "the installer exited 0 but cargo-audit still does
#: not resolve" and ``tools verify`` reported it missing (measured 2026-12-31).
_ROOT_FAMILIES: tuple[tuple[Path, dict[str, str]], ...] = (
    (CARGO_ROOT, CARGO_CRATES),
)


def _owned_names(directory: Path, registered: set) -> set:
    """The registry names this install directory is allowed to claim.

    A venv may only claim the registry name it *is*, and a package manager's
    root may only claim the tools its own recipe family installs there -- so a
    dependency's console script named after another registered tool is still
    never linked.
    """
    owned = {tool for tool in registered if venv_path(tool) == directory.parent}
    for root, family in _ROOT_FAMILIES:
        if directory.parent == root:
            owned |= {tool for tool in family if tool in registered}
    return owned


def _link_binaries(directory: Path) -> None:
    """Make every executable in ``directory`` resolvable through ``BIN_ROOT``.

    A venv may only claim the registry name it *is*: a script named after another
    registered tool is a dependency, and linking it shadows that tool. A package
    manager's own root claims the tools its recipe family installs there.
    """
    if not directory.is_dir():
        return
    BIN_ROOT.mkdir(parents=True, exist_ok=True)
    registered = registered_tool_names()
    owned = _owned_names(directory, registered)
    for entry in directory.iterdir():
        if entry.name.casefold().startswith(_NEVER_LINKED_PREFIXES):
            continue
        if entry.name.casefold() in registered and entry.name.casefold() not in owned:
            continue
        if not entry.is_file() or not os.access(entry, os.X_OK):
            continue
        target = BIN_ROOT / entry.name
        if target.exists() or target.is_symlink():
            continue
        try:
            target.symlink_to(entry)
        except OSError:
            pass


def _command_for(tool: str) -> tuple[Optional[list[str]], str]:
    """The automatic install command for ``tool``, or ``(None, why)``.

    Ordered by how official the recipe is: the repository's pinned installer
    first, then an official package manager with the registry's pin, then a
    documented upstream installer only when the operator allowed one.
    """
    lowered = tool.casefold()
    from .release import RELEASE_ALIASES, RELEASE_DOWNLOADS, platform_key

    _rkey = RELEASE_ALIASES.get(lowered, lowered)
    if _rkey in RELEASE_DOWNLOADS:
        release = RELEASE_DOWNLOADS[_rkey]
        plat = platform_key()
        if plat in release.assets:
            filename, sha = release.assets[plat]
            return (["<release>", filename],
                    f"verified release {filename} (sha256 {sha[:12]}...)")
        return None, (f"{lowered} publishes no verified release for {plat}")
    if lowered in APT_RUNTIMES:
        package = APT_RUNTIMES[lowered]
        if os.geteuid() == 0:
            return (["apt-get", "install", "-y", package],
                    f"apt-get install -y {package}")
        return (["sudo", "-n", "apt-get", "install", "-y", package],
                f"sudo -n apt-get install -y {package}")
    if lowered in APT_TOOLS:
        package = APT_TOOLS[lowered]
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        return ([*prefix, "apt-get", "install", "-y", package],
                f"apt-get install -y {package}")
    if lowered in {"clippy", "rustfmt"}:
        # ``rustup component add`` on an installed rustup is a local command (it
        # fetches from Rust's static servers like any package manager), not the
        # remote shell installer -- so it needs no remote consent when rustup is
        # present. Only bootstrapping rustup itself is a remote installer.
        if shutil.which("rustup") is not None:
            return (["rustup", "component", "add", lowered],
                    f"rustup component add {lowered}")
        # No rustup: Debian/Ubuntu ship clippy as the ``rust-clippy`` apt package,
        # so a host with a distro rustc but no rustup still gets clippy.
        if lowered == "clippy":
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            return ([*prefix, "apt-get", "install", "-y", "rust-clippy"],
                    "apt-get install -y rust-clippy")
        if remote_installer_allowed():
            return (["bash", "-c", f"rustup component add {lowered}"],
                    f"rustup component add {lowered}")
        return None, (f"{lowered} is a rustup component; install rustup and run "
                      f"`rustup component add {lowered}` "
                      "(BLACKHEART_ALLOW_REMOTE_INSTALLER=1 allows the installer)")
    if lowered in REMOTE_RECIPES:
        if remote_installer_allowed():
            return (["bash", "-c", REMOTE_RECIPES[lowered]],
                    f"official installer for {lowered}")
        return None, (f"only an official remote installer provides {lowered}; set "
                      "BLACKHEART_ALLOW_REMOTE_INSTALLER=1 to allow it")
    if tool in _engine_names() or tool in {"solc", "foundry", "forge", "cast", "anvil"}:
        # ``bootstrap`` selects with ``--engine`` and knows engine/toolchain names
        # (``forge``, ``solc``), not the bundle name ``foundry`` the registry uses.
        # Passing ``--only`` made every pinned-engine install die in argparse and
        # ``--engine foundry`` raised KeyError; cast/anvil ship in the foundry
        # bundle, so both alias to ``forge``.
        engine = _ENGINE_ALIASES.get(tool.casefold(), tool)
        return ([sys.executable, "-m", "blackheart", "engines", "bootstrap",
                 "--engine", engine],
                f"engines bootstrap --engine {engine} (pinned)")
    if lowered in PIP_PACKAGES:
        package = PIP_PACKAGES[lowered]
        pin = _pinned(lowered)
        requirement = f"{package}=={pin}" if pin and "==" not in package else package
        venv = venv_path(lowered)
        python = venv / "bin" / "python"
        return ([str(python), "-m", "pip", "install", "--quiet",
                 *PIP_BOOTSTRAP, requirement],
                f"pip install {requirement} into {venv}")
    if lowered in NPM_PACKAGES:
        package = NPM_PACKAGES[lowered]
        pin = _pinned(lowered)
        requirement = f"{package}@{pin}" if pin else package
        return (["npm", "install", "--global", "--prefix", str(NPM_ROOT),
                 requirement],
                f"npm install --global --prefix {NPM_ROOT} {requirement}")
    if lowered in GO_MODULES:
        return (["go", "install", GO_MODULES[lowered]],
                f"go install {GO_MODULES[lowered]}")
    if lowered in CARGO_CRATES:
        return (["cargo", "install", "--root", str(CARGO_ROOT), "--locked",
                 CARGO_CRATES[lowered]],
                f"cargo install --root {CARGO_ROOT} {CARGO_CRATES[lowered]}")

    # A *different* type from the release spec above: mypy pins a variable to the
    # type of its first assignment, so reusing the name made every `spec.kind`
    # below an attr-defined error on ReleaseSpec (11 of them, gate-red on main).
    provision: Optional[ProvisionSpec] = PROVISION_SPECS.get(lowered)
    spec = provision
    if spec is None:
        if lowered in REPO_INSTALLED:
            return _repo_installer(lowered)
        return None, ("no registered install recipe; see the tool's own docs, "
                      "and `blackheart engines bootstrap` for the EVM engines")
    if spec.kind in {"pip", "npm", "cargo", "go"}:
        # A spec without a PIP/NPM/GO/CARGO entry: use its recorded command,
        # which is an official package-manager line and carries no shell pipe.
        if spec.kind == "pip":
            venv = venv_path(lowered)
            python = venv / "bin" / "python"
            pin = _pinned(lowered)
            package = PIP_PACKAGES.get(lowered, lowered)
            requirement = f"{package}=={pin}" if pin and "==" not in package else package
            return ([str(python), "-m", "pip", "install", "--quiet",
                     *PIP_BOOTSTRAP, requirement],
                    f"pip install {requirement} into {venv}")
        return spec.command.split(), spec.command
    if spec.kind == "apt":
        package = APT_PACKAGES.get(lowered, spec.command.split()[-1])
        if os.geteuid() == 0:
            return (["apt-get", "install", "-y", package],
                    f"apt-get install -y {package}")
        return (["sudo", "-n", "apt-get", "install", "-y", package],
                f"sudo -n apt-get install -y {package}")
    if spec.kind in {"engines", "solc"}:
        return ([sys.executable, "-m", "blackheart", "engines", "bootstrap"],
                "engines bootstrap (pinned)")
    if spec.kind == "install.sh":
        if remote_installer_allowed():
            return (["bash", "install.sh"], "install.sh")
        return None, ("only the repository installer provides this tool, and "
                      "BLACKHEART_ALLOW_REMOTE_INSTALLER is not set")
    return None, f"no safe automatic installer for {tool} ({spec.kind}); see {spec.docs}"


def _repo_installer(tool: str) -> tuple[Optional[list[str]], str]:
    if remote_installer_allowed():
        # The full installer: ``--core`` leaves out the live-protocol layer, so a
        # web tool requested through ``--core`` would come back "still missing".
        # install.sh is idempotent and skips what is already present.
        return (["bash", "install.sh"], f"install.sh (provides {tool})")
    return None, (f"only the repository installer provides {tool}; set "
                  "BLACKHEART_ALLOW_REMOTE_INSTALLER=1 to allow install.sh")


def _rustc_compatible_version(detail: str) -> str:
    """The release cargo itself says this rustc supports, from its own message."""
    match = re.search(r"`?([A-Za-z0-9_.-]+) ([0-9]+\.[0-9]+\.[0-9]+)`? "
                      r"supports rustc ([0-9.]+)", detail)
    return match.group(2) if match else ""


#: A crate whose newest release needs a newer rustc than the host's, with the
#: older releases to try, newest first. Pinned, not guessed: each entry is a
#: published release, and it is tried only after cargo itself says the newest
#: cannot build here (``cargo-platform@0.3.5 requires rustc 1.97``).
CARGO_TOOLCHAIN_FALLBACKS: dict[str, tuple[str, ...]] = {
    "cargo-fuzz": ("0.12.0", "0.11.3"),
}


def _install(tool: str, *, runner: Optional[Callable[[list[str]], tuple[int, str]]] = None,
             resolver: Optional[Callable[[str], Optional[str]]] = None) -> dict:
    """Run the recipe for ``tool`` and report whether the resolver now finds it."""
    attempts: list[dict] = []
    from .release import RELEASE_ALIASES, RELEASE_DOWNLOADS, install_release

    _key = tool.casefold()
    if _key in RELEASE_DOWNLOADS or _key in RELEASE_ALIASES:
        # A verified release download, not a shell pipe -- so no remote consent.
        outcome = install_release(tool, resolver=resolver)
        return {"installed": outcome["installed"], "command": outcome["command"],
                "binary": outcome.get("binary", ""), "reason": outcome["reason"],
                "attempts": outcome["attempts"]}
    command, description = _command_for(tool)
    if command is None:
        return {"installed": False, "command": "", "reason": description,
                "attempts": attempts}

    # A pip venv has to exist before its pip can install anything.
    lowered = tool.casefold()
    if lowered in PIP_PACKAGES or bool(
            PROVISION_SPECS.get(lowered)
            and PROVISION_SPECS[lowered].kind == "pip"):
        venv = venv_path(lowered)
        python = venv / "bin" / "python"
        if not python.is_file():

            VENV_ROOT.mkdir(parents=True, exist_ok=True)
            code, detail = (runner or _run)([sys.executable, "-m", "venv", str(venv)])
            attempts.append({"command": f"python -m venv {venv}", "exit": code,
                             "detail": detail})
            if code != 0:
                return {"installed": False, "command": description,
                        "reason": f"could not create the venv: {detail}",
                        "attempts": attempts}

    run = _apt_serialised(runner or _run)

    # The runtime an installer needs comes first (``go install`` needs Go). This is
    # a real-host concern: when a ``runner`` is injected the caller is simulating
    # the environment, so the host's own PATH must not decide the outcome (a host
    # without cargo would otherwise abort before the retry the caller is testing).
    family = ("go" if lowered in GO_MODULES else
              "cargo" if lowered in CARGO_CRATES else "")
    if family and runner is None:
        runtime, package = RUNTIME_REQUIREMENTS[family]
        if shutil.which(runtime) is None:
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            code, detail = run([*prefix, "apt-get", "install", "-y", package])
            attempts.append({"command": f"apt-get install -y {package}",
                             "exit": code, "detail": detail})
            if code != 0 or shutil.which(runtime) is None:
                return {"installed": False, "command": description,
                        "reason": (f"the {family} runtime is not installed and apt "
                                   f"could not provide it: {detail}"),
                        "attempts": attempts}

    code, detail = run(command)
    attempts.append({"command": " ".join(command), "exit": code, "detail": detail})
    if code != 0 and missing_python_headers(detail):
        # The installer names the cause itself: a source build needs the
        # interpreter's own C headers, and a stock image ships the runtime
        # without them. Install exactly what the message named and retry the
        # SAME command -- a different recipe would be a guess, and the headers
        # are a host prerequisite rather than a change of plan.
        header_code, header_detail = install_python_headers(run, attempts)
        if header_code == 0:
            code, detail = run(command)
            attempts.append({"command": " ".join(command), "exit": code,
                             "detail": detail})
        else:
            detail = (f"{detail}\n[could not install the Python headers: "
                      f"{header_detail.strip()[:300]}]")
    if code != 0 and "cargo" in command:
        # Cargo names the newest release its own compiler supports when the pin
        # needs a newer rustc ("cargo-audit 0.22.1 supports rustc 1.85"). That is
        # the installer's statement, not a guess: retry exactly that release.
        compatible = _rustc_compatible_version(detail)
        if compatible:
            # Keep ``--locked``: the older release's own lockfile pins the
            # dependency versions the older compiler can build.
            retry = list(command)
            if "--version" in retry:
                retry[retry.index("--version") + 1] = compatible
            else:
                retry = [*retry, "--version", compatible]
            code, detail = run(retry)
            attempts.append({"command": " ".join(retry), "exit": code,
                             "detail": detail})
        elif "requires rustc" in detail:
            # The host's rustc is older than the crate's newest dependencies
            # allow and cargo named no release to fall back to. Try the pinned
            # older releases, newest first, keeping ``--locked`` so each one
            # builds the dependencies its own lockfile pins.
            for version in CARGO_TOOLCHAIN_FALLBACKS.get(lowered, ()):
                retry = list(command)
                if "--version" in retry:
                    retry[retry.index("--version") + 1] = version
                else:
                    retry = [*retry, "--version", version]
                code, detail = run(retry)
                attempts.append({"command": " ".join(retry), "exit": code,
                                 "detail": detail})
                if code == 0:
                    break
    if code != 0 and "Unable to locate package" in detail and "apt-get" in command:
        # A fresh host has no package index, so the package looks absent rather
        # than the install failing. Refresh once and retry the same command.
        prefix = command[: command.index("apt-get") + 1]
        refresh = [*prefix, "update"]
        code, detail = run(refresh)
        attempts.append({"command": " ".join(refresh), "exit": code, "detail": detail})
        if code == 0:
            code, detail = run(command)
            attempts.append({"command": " ".join(command), "exit": code,
                             "detail": detail})

    # The package managers put their binaries in their own prefix; the resolver
    # only searches the repository's install roots, so link them once.
    _link_binaries(NPM_ROOT / "bin")
    _link_binaries(CARGO_ROOT / "bin")
    _link_binaries(venv_path(lowered) / "bin")

    resolve = resolver or _resolve
    binary = resolve(tool)
    if binary is None:
        if "Permission denied" in detail or "are you root" in detail:
            reason = (f"{tool} is provided by apt and this host does not allow the "
                      f"install without root: {detail}")
        elif code == 0:
            reason = f"the installer exited 0 but {tool} still does not resolve"
        else:
            reason = f"the installer failed: {detail}"
        return {"installed": False, "command": description, "reason": reason,
                "attempts": attempts}
    return {"installed": True, "command": description, "reason": "", "binary": binary,
            "attempts": attempts}


def ensure_tool(tool: str, *, install: Optional[bool] = None,
                runner: Optional[Callable[[list[str]], tuple[int, str]]] = None,
                resolver: Optional[Callable[[str], Optional[str]]] = None) -> dict:
    """Make ``tool`` resolvable, installing it when the policy allows.

    ``install`` overrides :func:`auto_install_enabled` for one call; ``runner``
    and ``resolver`` are injectable so the policy and the fail-closed reporting
    are testable without a network.
    """
    resolve = resolver or _resolve
    report: dict = {"tool": tool, "present": False, "binary": "", "installed": False,
                    "command": "", "reason": "", "attempts": []}
    binary = resolve(tool)
    if binary is not None:
        report.update(present=True, binary=binary, reason="already present")
        if runner is None:
            _clear_failure(tool)
        return report
    allowed = auto_install_enabled() if install is None else bool(install)
    if not allowed:
        spec = PROVISION_SPECS.get(tool.casefold())
        report["reason"] = ("installation is not allowed here "
                            "(BLACKHEART_AUTO_INSTALL=off or install=False); "
                            f"install manually: {spec.command if spec else tool}")
        return report
    # A failure this host already proved (no network, a package that does not
    # exist for it, a release host that is down) is not re-paid on every run.
    # Only a real host is cached: an injected ``runner`` is a simulation, and a
    # test that expects a retry must see one.
    if runner is None and not force_install():
        remembered = recent_failure(tool)
        if remembered is not None:
            report["reason"] = (f"a recent install attempt failed: "
                                f"{remembered.get('reason', '')}; retrying in "
                                f"{int(failure_ttl())}s or set "
                                f"BLACKHEART_FORCE_INSTALL=1")
            report["cached_failure"] = True
            return report
    # One installer per tool at a time, across processes: a second run that
    # needs the same binary waits, then finds it, instead of replacing the file
    # under the first one (which read as "installed but the resolver cannot
    # find it" on a healthy toolchain).
    try:
        with single_flight(install_lock_path(HOME_ROOT, tool)) as lock:
            report["lock"] = lock
            binary = resolve(tool)
            if binary is not None:
                report.update(present=True, binary=binary, installed=False,
                              reason="installed by another process while this run "
                                     "waited for the install lock")
                if runner is None:
                    _clear_failure(tool)
                return report
            outcome = _install(tool, runner=runner, resolver=resolve)
    except InstallLockTimeout as exc:
        report["reason"] = f"could not take the install lock: {exc}"
        return report
    report.update(outcome)
    if report.get("installed"):
        report["present"] = True
        binary = resolve(tool)
        if binary is None:
            report.update(present=False, installed=False,
                          reason="installed, but the resolver still cannot find it")
        else:
            report["binary"] = binary
    if runner is None:
        if report.get("present"):
            _clear_failure(tool)
        else:
            _record_failure(tool, str(report.get("reason", "")))
    return report


def ensure_tools(tools: Iterable[str], **kwargs) -> dict:
    """Ensure several tools, reporting each one's verdict.

    ``present`` lists what is resolvable after the attempt, ``installed`` what
    this call installed, and ``unavailable`` every tool it could not make
    resolvable -- with the reason, so a caller never reports a missing tool as
    "not found" without saying why.
    """
    reports = [ensure_tool(tool, **kwargs) for tool in tools]
    return {
        "present": [row["tool"] for row in reports if row["present"]],
        "installed": [row["tool"] for row in reports if row.get("installed")],
        "unavailable": [{"tool": row["tool"], "reason": row["reason"]}
                        for row in reports if not row["present"]],
        "tools": reports,
    }


def wanted_tools(plan: Any) -> list[str]:
    """The **binaries** an install attempt must produce, never the display label.

    A plan step is named the way the language registry names a tool ("Foundry"),
    and `ensure_tool` resolves a binary, so a label installs a tool that already
    exists, fails to resolve it, caches that failure for an hour and makes a
    working Foundry read as missing in every verdict. Each step is expanded to
    the binaries its own spec declares (`forge`, `anvil`, ...).
    """
    wanted: list[str] = []
    for step in getattr(plan, "missing", ()) or ():
        if not step.tool or step.installed is not False:
            continue
        binaries = [b for b in (getattr(step.spec, "binaries", ()) or ()) if b]
        wanted.extend(binaries or [step.tool])
    return wanted


def ensure_stack(source: str | os.PathLike, **kwargs) -> dict:
    """Install what the *detected stack* of ``source`` needs before a run.

    The same plan ``ingest --install-tools`` uses, executed automatically: the
    languages in the tree decide the tools, and every missing binary-checkable
    tool is ensured. A tool with no recipe stays in ``unavailable`` with its
    reason, and the caller reports it as a named gap rather than a clean run.
    """
    plan = plan_provision(str(source))
    wanted = wanted_tools(plan)
    report = ensure_tools(wanted, **kwargs)
    report.update(source=str(source), languages=list(plan.languages),
                  compile=list(plan.compile), plan_status=plan.status)
    return report


__all__ = [
    "APT_PACKAGES", "APT_TOOLS", "CARGO_CRATES", "GO_MODULES", "NPM_PACKAGES",
    "PIP_PACKAGES",
    "auto_install_enabled", "ensure_stack", "ensure_tool", "ensure_tools",
    "wanted_tools",
    "remote_installer_allowed",
]
