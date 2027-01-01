"""Reproducible installation and verification of the Solidity engine toolchain.

Two operations, both driven by the pinned manifest in ``engines/toolchain.json``:

* :func:`bootstrap` installs every engine at its pinned version into an isolated
  location, so a fresh sandbox reaches the same toolchain with one command.
* :func:`doctor` verifies what is *actually* installed against the manifest and
  reports, per engine, whether it is installed, configured and usable -- never
  inferring availability from the presence of an adapter.

Design rules that this module exists to enforce:

* **Isolation.** Every Python engine gets its own venv. Installing slither into
  the system interpreter would shadow this repository's ``tests/`` package with
  slither's own, breaking ``pytest`` for everyone.
* **Exact pins.** A floating version makes a finding unreproducible. The
  manifest pins a version; bootstrap installs that version and doctor compares
  the *reported* version against it, so drift is visible rather than silent.
* **Honesty.** A missing tool is reported missing, a version mismatch is
  reported as a mismatch, and neither is ever upgraded to "operational". The
  only path to "operational" is a successful real execution, which doctor does
  not claim on its own -- that is ``tests/test_engines_live.py``'s job.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

#: The manifest ships inside the package, so a fresh clone -- and an installed
#: wheel -- carries its own definition of the toolchain.
MANIFEST_PATH = Path(__file__).resolve().parent / "toolchain.json"

def home_root() -> Path:
    """The install root: ``$BLACKHEART_HOME`` or ``~/.blackheart``.

    ``install.sh`` and the clean-install verifier export ``BLACKHEART_HOME`` to
    put a toolchain somewhere other than the home directory. Ignoring it made an
    "isolated" bootstrap silently reuse (and report on) the host's toolchain,
    which is the opposite of what isolation is for.
    """
    override = os.environ.get("BLACKHEART_HOME", "").strip()
    return Path(override).expanduser() if override else Path.home() / ".blackheart"


VENV_ROOT = home_root() / "venvs"
BIN_ROOT = home_root() / "bin"


def load_manifest(path: Optional[Path] = None) -> dict[str, Any]:
    """Read and minimally validate the pinned toolchain manifest."""
    p = Path(path) if path else MANIFEST_PATH
    data = json.loads(p.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError(f"unsupported toolchain manifest schema: {data.get('schema_version')}")
    if not isinstance(data.get("engines"), dict) or not data["engines"]:
        raise ValueError("toolchain manifest declares no engines")
    return data


def host_arch() -> str:
    """The machine architecture, normalised to the names release assets use."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    return machine


# --------------------------------------------------------------------------- #
# Report types
# --------------------------------------------------------------------------- #

@dataclass
class CheckResult:
    """One engine's or tool's verification outcome."""

    name: str
    kind: str
    expected_version: str
    actual_version: str = ""
    location: str = ""
    state: str = "MISSING"          # INSTALLED | VERSION_MISMATCH | MISSING | BLOCKED
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.state == "INSTALLED" and not self.problems

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "expected_version": self.expected_version,
            "actual_version": self.actual_version,
            "location": self.location,
            "state": self.state,
            "problems": list(self.problems),
            "notes": list(self.notes),
            "ok": self.ok,
        }


# --------------------------------------------------------------------------- #
# Version probing
# --------------------------------------------------------------------------- #

def _first_semver(text: str) -> str:
    """The first ``N.N[.N]`` token in a version banner."""
    import re

    m = re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b", text or "")
    return m.group(1) if m else ""


def _resolve(name: str, install_dir: str = "") -> Optional[Path]:
    """Locate a tool the way the engine adapters do.

    Doctor must agree with the adapter, or it reports a blocker that does not
    exist. Explicit install locations win over PATH: a pinned tool must not be
    shadowed by a different version that happens to be earlier on the shell's
    PATH (a ``solc-select`` current-version ``solc`` on PATH once made a pinned
    0.8.26 install read as a 0.9.0 mismatch). PATH is the last resort.
    """
    dirs: list[Path] = []
    if install_dir:
        dirs.append(Path(install_dir).expanduser())
    dirs.extend([
        Path.home() / ".foundry" / "bin",
        VENV_ROOT / "slither" / "bin",
        BIN_ROOT,
    ])
    for directory in dirs:
        candidate = directory / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which(name)
    return Path(found) if found else None


def _run_version(binary: Path, args: list[str]) -> str:
    try:
        out = subprocess.run([str(binary), *args], capture_output=True, text=True,
                             timeout=60, cwd=str(binary.parent))
    except (OSError, subprocess.SubprocessError):
        return ""
    return _first_semver((out.stdout or "") + (out.stderr or ""))


def _resolve_shared(tool: str, manifest: dict[str, Any]) -> Optional[Path]:
    """Find a shared tool in the venv of any engine that declares providing it."""
    for provider in manifest.get("engines", {}).values():
        if tool not in (provider.get("provides_shared") or []):
            continue
        venv = VENV_ROOT / str(provider.get("venv") or "")
        candidate = venv / "bin" / tool
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def _probe_engine(name: str, spec: dict[str, Any],
                  manifest: Optional[dict[str, Any]] = None) -> CheckResult:
    """Locate an engine and read its real version."""
    expected = str(spec.get("version") or "")
    result = CheckResult(name=name, kind=str(spec.get("kind") or ""),
                         expected_version=expected)

    binary_name = str(spec.get("binary") or name)
    candidates: list[Path] = []
    if spec.get("kind") == "pip":
        candidates.append(VENV_ROOT / str(spec.get("venv") or name) / "bin" / binary_name)
    candidates.append(BIN_ROOT / binary_name)

    binary: Optional[Path] = None
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            binary = candidate
            break
    if binary is None:
        found = shutil.which(binary_name)
        binary = Path(found) if found else None
    if binary is None:
        result.state = "MISSING"
        result.problems.append(f"{binary_name} is not installed")
        return result

    result.location = str(binary)
    result.actual_version = _run_version(binary, ["--version"])
    if not result.actual_version:
        result.state = "BLOCKED"
        result.problems.append(f"{binary_name} exists but --version produced no version")
        return result
    if expected and result.actual_version != expected:
        result.state = "VERSION_MISMATCH"
        result.problems.append(
            f"installed {result.actual_version}, manifest pins {expected}")
        return result

    # Declared dependencies that must be present for the engine to compile a
    # target. Absence here is a real blocker, not a warning: the engine would
    # exit non-zero and look like a clean scan.
    for tool in spec.get("requires_toolchain") or []:
        if _resolve(str(tool)) is None:
            result.problems.append(f"requires {tool}, which is not resolvable")
    # A shared dependency (crytic-compile, solc-select) is provided by another
    # engine's venv. Declared but unverified would be a claim doctor cannot back.
    for tool in spec.get("requires_shared") or []:
        if _resolve_shared(str(tool), manifest or {}) is None:
            result.problems.append(
                f"requires shared {tool}, which no installed engine provides")
    result.state = "INSTALLED"
    return result


def _probe_toolchain(name: str, spec: dict[str, Any]) -> CheckResult:
    """Verify a compiler/toolchain entry (forge, solc, anvil)."""
    expected = str(spec.get("version") or "")
    result = CheckResult(name=name, kind=str(spec.get("kind") or ""),
                         expected_version=expected)
    install_dir = str(spec.get("install_dir") or "")
    binary_name = str(spec.get("binary") or name)
    binary: Optional[Path] = None
    if spec.get("kind") == "solc-select" and install_dir and expected:
        # Resolve the exact pinned build, not whatever solc-select calls current:
        # a newer `solc` in a shared venv must not read as the pin.
        versioned = (Path(install_dir).expanduser()
                     / f"solc-{expected}" / f"solc-{expected}")
        if versioned.is_file() and os.access(versioned, os.X_OK):
            binary = versioned
    if binary is None:
        binary = _resolve(binary_name, install_dir)
    if binary is None and expected:
        # A bootstrap may install a version-named compiler (solc-0.8.26); the
        # pinned version must resolve to that copy, not a bare name on PATH.
        for candidate in (
            Path(install_dir).expanduser() / f"{binary_name}-{expected}",
            BIN_ROOT / f"{binary_name}-{expected}",
        ):
            if candidate.is_file() and os.access(candidate, os.X_OK):
                binary = candidate
                break
    if binary is None:
        result.state = "MISSING"
        result.problems.append(f"{name} is not installed")
        return result
    result.location = str(binary)
    result.actual_version = _run_version(binary, ["--version"])
    if expected and result.actual_version and result.actual_version != expected:
        result.state = "VERSION_MISMATCH"
        result.problems.append(
            f"installed {result.actual_version}, manifest pins {expected}")
        return result
    result.state = "INSTALLED"
    return result


def doctor(*, only: Optional[str] = None,
           manifest: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Compare what is installed against the pinned manifest.

    Returns a report of ``{"engines": [...], "toolchain": [...], "ok": bool}``.
    ``ok`` is True only when every checked entry is INSTALLED at its pinned
    version. This never claims an engine is *operational*: that requires a real
    execution, which is what the live tests prove.
    """
    data = manifest or load_manifest()
    engines = {**data.get("engines", {}), **(data.get("bytecode_tools") or {})}
    toolchain = data.get("toolchain", {})

    selected = [only] if only else list(data.get("engines", {}))
    unknown = [n for n in selected if n not in engines]
    if unknown:
        raise KeyError(f"unknown engine(s): {', '.join(unknown)}")

    engine_results = [_probe_engine(name, engines[name], data) for name in selected]
    tool_results = [_probe_toolchain(name, spec) for name, spec in toolchain.items()]
    # Bytecode tools are probed with the same machinery as source engines: they
    # differ only in the input they consume, not in how they are verified.
    bytecode_results = [_probe_engine(name, spec, data)
                        for name, spec in (data.get("bytecode_tools") or {}).items()
                        if name not in selected]

    return {
        "host_arch": host_arch(),
        "python": platform.python_version(),
        "manifest": str(MANIFEST_PATH),
        "engines": [r.to_dict() for r in engine_results],
        "bytecode_tools": [r.to_dict() for r in bytecode_results],
        "toolchain": [r.to_dict() for r in tool_results],
        "ok": (all(r.ok for r in engine_results)
               and all(r.ok for r in bytecode_results)
               and all(r.ok for r in tool_results)),
    }


# --------------------------------------------------------------------------- #
# Installation
# --------------------------------------------------------------------------- #

def _ensure_venv(name: str, python: str) -> Path:
    """Create the isolated venv for one Python engine, if absent."""
    venv = VENV_ROOT / name
    python_bin = venv / "bin" / "python"
    if python_bin.is_file():
        return venv
    venv.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([python, "-m", "venv", str(venv)], check=True)
    return venv


def _pip_install(venv: Path, packages: list[str]) -> None:
    """Install pinned packages into a venv, without touching the system one.

    A source build needs the interpreter's own C headers, and a stock image ships
    the runtime without them: ``eth-wake``'s ``abch_tree_sitter`` and
    ``mythril``'s ``pyethash`` both died on a missing ``Python.h`` while ``gcc``,
    ``make`` and ``rustc`` were present. The failure is *named* rather than left
    as a traceback, the headers are installed when the message asks for them, and
    the same command is retried once.
    """
    from ..toolchain.ensure import install_python_headers, missing_python_headers

    python = str(venv / "bin" / "python")
    subprocess.run([python, "-m", "pip", "install", "--upgrade", "pip", "--quiet"],
                   check=True, capture_output=True, text=True)
    command = [python, "-m", "pip", "install", "--quiet", *packages]
    out = subprocess.run(command, capture_output=True, text=True)
    if out.returncode != 0 and missing_python_headers(out.stderr + out.stdout):
        code, detail = install_python_headers()
        if code == 0:
            out = subprocess.run(command, capture_output=True, text=True)
        else:
            raise RuntimeError(
                f"pip install {' '.join(packages)} needs the Python headers and they "
                f"could not be installed: {detail.strip()[:300]}")
    if out.returncode != 0:
        tail = (out.stderr or out.stdout or "").strip().splitlines()[-6:]
        raise RuntimeError(
            f"pip install {' '.join(packages)} failed (exit {out.returncode}): "
            + " | ".join(line.strip() for line in tail))


def release_url(spec: dict[str, Any]) -> str:
    """The exact asset URL for this host.

    ``tag_template`` exists because not every project tags releases ``v<version>``
    and not every project's tag equals the version its binary prints. ``asset_os``
    exists because some assets name the platform as ``linux``/``macos`` rather
    than only the architecture. When a template uses ``{os}`` and no per-arch
    mapping is given, the host OS is used (Linux -> ``linux``, macOS -> ``darwin``).
    """
    repo = str(spec["repo"])
    version = str(spec["version"])
    tag = str(spec.get("tag_template") or "v{version}").format(version=version)
    arch = (spec.get("asset_arch") or {}).get(host_arch(), host_arch())
    os_map = spec.get("asset_os") or {}
    if host_arch() in os_map:
        os_name = os_map[host_arch()]
    else:
        os_name = {"darwin": "darwin"}.get(platform.system().lower(), "linux")
    asset = str(spec["asset_template"]).format(
        version=version, arch=arch, os=os_name, commit=spec.get("commit", ""))
    return f"https://github.com/{repo}/releases/download/{tag}/{asset}"


def pinned_sha256(spec: dict[str, Any], arch: str) -> str:
    """The pinned digest for ``arch``: a direct ``sha256`` or a per-arch map.

    A release may ship one archive per architecture; one hash cannot cover both.
    The map may be keyed by the host architecture (``x86_64``) or by the name the
    asset uses (``amd64``, ``x64``), because both spellings appear upstream. Both
    namespaces are resolved here: keying solc's digest ``x86_64`` while the asset
    is called ``amd64`` used to miss the entry and skip verification silently.

    An absent digest means that architecture is not pinned; the installer refuses
    it rather than pretending it verified.
    """
    direct = str(spec.get("sha256") or "")
    if direct:
        return direct
    by_arch = spec.get("sha256_by_arch") or {}
    for key in arch_keys(spec, arch):
        value = str(by_arch.get(key) or "")
        if value:
            return value
    return ""


def arch_keys(spec: dict[str, Any], arch: str) -> list[str]:
    """Every name ``arch`` may be keyed by in ``sha256_by_arch``.

    ``arch`` is either a host architecture or an asset name. The asset mapping is
    walked in both directions so a pin written in one namespace is found when the
    lookup arrives in the other.
    """
    asset_arch = spec.get("asset_arch") or {}
    keys = [arch]
    if arch in asset_arch:
        keys.append(str(asset_arch[arch]))
    for host, asset in asset_arch.items():
        if asset == arch:
            keys.append(str(host))
    seen: list[str] = []
    for key in keys:
        if key not in seen:
            seen.append(key)
    return seen


def _verify_sha256(path: Path, expected: str, asset: str) -> None:
    """Fail closed when a downloaded asset is unpinned or does not match.

    An absent digest is a refusal, not a pass: an unverified download reported as
    installed is the one outcome this installer must never produce.
    """
    if not expected:
        raise RuntimeError(
            f"{asset} has no pinned sha256 for this host ({host_arch()}); "
            "refusing to install an unverified binary. Pin it in "
            "blackheart/engines/toolchain.json (sha256_by_arch) first.")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise RuntimeError(
            f"{asset} sha256 {actual} does not match the pinned {expected}; "
            "refusing to install an unverified binary")


def _download_release(spec: dict[str, Any], dest_dir: Path) -> Path:
    """Download a GitHub release asset and install it under ``dest_dir``.

    Two asset shapes are supported. An archive (``.tar.gz``) is extracted and the
    named binary copied out; a bare binary (``asset_is_binary``) is the
    executable itself, which is how heimdall ships. In both cases a declared
    ``sha256`` is verified before anything is made executable.
    """
    url = release_url(spec)
    asset = url.rsplit("/", 1)[-1]
    binary_name = str(spec.get("binary") or str(spec["repo"]).split("/")[-1])
    expected_sha = pinned_sha256(spec, host_arch())
    if not expected_sha:
        raise RuntimeError(
            f"{asset} has no pinned sha256 for this host ({host_arch()}); "
            "refusing to download an unverified binary. Pin it in "
            "blackheart/engines/toolchain.json (sha256_by_arch) first.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    provides = [str(name) for name in (spec.get("provides") or [])] or [binary_name]
    with tempfile.TemporaryDirectory() as tmp:
        download = Path(tmp) / asset
        with _fetch(url) as response, \
                open(download, "wb") as handle:
            shutil.copyfileobj(response, handle)

        if spec.get("asset_is_binary"):
            _verify_sha256(download, expected_sha, asset)
            target = dest_dir / binary_name
            shutil.copy2(download, target)
            target.chmod(0o755)
            return target

        _verify_sha256(download, expected_sha, asset)
        with tarfile.open(download) as tar:
            # Only regular files are extracted: a release archive is untrusted
            # input, and a symlink or device node has no business here.
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                member.name = os.path.basename(member.name)
                tar.extract(member, path=tmp)
        installed: Optional[Path] = None
        for name in provides:
            extracted = Path(tmp) / name
            if not extracted.is_file():
                if name == binary_name:
                    raise RuntimeError(f"{asset} did not contain {binary_name}")
                continue
            target = dest_dir / name
            shutil.copy2(extracted, target)
            target.chmod(0o755)
            installed = installed or target
        if installed is None:
            raise RuntimeError(f"{asset} did not contain any of {provides}")
        return installed


def _transient(exc: BaseException) -> bool:
    """Is this transport failure worth another attempt?

    A release host is not ours, and a CI network drops connections. A 4xx is not
    transient -- a withdrawn asset stays withdrawn -- while 429 and 5xx are.
    """
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code == 429 or 500 <= exc.code < 600
    return isinstance(exc, (urllib.error.URLError, OSError))


def _fetch(url: str, timeout: float = 120, *, attempts: int = 3,
           backoff: float = 1.0, sleep: Callable[[float], None] = time.sleep):
    """Open ``url``, retrying a transient failure with a doubling backoff.

    One lost TLS handshake must not cost a pinned tool: the retry is bounded and
    the last error is re-raised as a named failure, so the operator still learns
    exactly which download failed and why.
    """
    last: Optional[BaseException] = None
    for attempt in range(1, attempts + 1):
        try:
            return urllib.request.urlopen(url, timeout=timeout)
        except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
            if not _transient(exc) or attempt == attempts:
                last = exc
                break
            last = exc
            sleep(backoff * (2 ** (attempt - 1)))
    raise RuntimeError(f"could not download {url}: {last}") from last


def _attempt(say: Callable[[str], None], name: str, install: Callable[[], object]) -> None:
    """Run one tool's install; a failed download is reported, not fatal.

    One unreachable release must not cost the other tools in the same run: the
    failure is recorded and ``doctor`` reports that tool missing, which is the
    same honest statement a hard abort made -- without losing the rest.
    """
    try:
        install()
    except (RuntimeError, OSError, subprocess.SubprocessError,
            urllib.error.URLError) as exc:
        # ``SubprocessError`` is named explicitly: a pip install that exited
        # non-zero raised ``CalledProcessError``, which none of the other arms
        # caught -- so one engine's build failure aborted the whole bootstrap
        # (and its message went to stderr, leaving the caller an empty tail)
        # instead of being recorded beside the engines that did install.
        say(f"{name}: install failed ({exc})")


def bootstrap(*, only: Optional[list[str]] = None, python: Optional[str] = None,
              manifest: Optional[dict[str, Any]] = None,
              log=None) -> dict[str, Any]:
    """Install every engine at its pinned version.

    Idempotent: an engine already present at the right version is left alone, so
    re-running bootstrap in a warm sandbox is cheap. Returns the doctor report
    taken after installation, which is the only honest statement of the result.
    """
    data = manifest or load_manifest()
    engines = {**data.get("engines", {}), **(data.get("bytecode_tools") or {})}
    toolchain = data.get("toolchain", {})
    say = log or (lambda _msg: None)
    interpreter = python or sys.executable

    wanted = only or list(engines)
    unknown = [n for n in wanted if n not in engines and n not in toolchain]
    if unknown:
        raise KeyError(f"unknown engine(s): {', '.join(unknown)}")

    BIN_ROOT.mkdir(parents=True, exist_ok=True)

    for name in wanted:
        if name not in engines:
            continue
        spec = engines[name]
        kind = str(spec.get("kind") or "")

        def _install(name: str = name, spec: dict = spec, kind: str = kind) -> None:
            if kind == "pip":
                venv_name = str(spec.get("venv") or name)
                venv = _ensure_venv(venv_name, interpreter)
                packages = [str(spec["package"]),
                            *[str(p) for p in spec.get("extra_packages") or []]]
                say(f"installing {name} {spec['version']} into {venv}")
                _pip_install(venv, packages)
            elif kind == "github-release":
                say(f"downloading {name} {spec['version']} into {BIN_ROOT}")
                _download_release(spec, BIN_ROOT)
            else:
                raise ValueError(f"{name}: unsupported install kind {kind!r}")

        _attempt(say, name, _install)

    # The compilers and the local EVM are pinned the same way as the engines: a
    # floating solc/forge makes a compile unreproducible. A `github-release`
    # toolchain entry is installed here; a legacy `solc-select`/`foundryup` entry
    # is left to that upstream tool and reported by doctor if absent.
    wanted_tc = [n for n in (only or list(toolchain)) if n in toolchain]
    for name in wanted_tc:
        spec = toolchain[name]
        kind = str(spec.get("kind") or "")
        if kind != "github-release":
            say(f"skipping {name}: install kind {kind!r} is managed upstream")
            continue
        install_dir = Path(str(spec.get("install_dir") or BIN_ROOT)).expanduser()
        say(f"downloading {name} {spec.get('version')} into {install_dir}")

        def _install_tool(spec: dict[str, Any] = spec, dest: Path = install_dir) -> None:
            _download_release(spec, dest)

        _attempt(say, name, _install_tool)

    return doctor(manifest=data)


def format_doctor(report: dict[str, Any]) -> str:
    """A compact, honest rendering of a doctor report."""
    lines: list[str] = [
        f"host: {report['host_arch']}  python {report['python']}",
        f"manifest: {report['manifest']}",
        "",
        "engines:",
    ]
    for row in report["engines"]:
        mark = "ok  " if row["ok"] else "FAIL"
        version = row["actual_version"] or "-"
        lines.append(f"  [{mark}] {row['name']:8} {row['state']:16} "
                     f"v{version} (pin {row['expected_version'] or '-'})")
        for problem in row["problems"]:
            lines.append(f"         - {problem}")
    if report.get("bytecode_tools"):
        lines.append("")
        lines.append("bytecode tools:")
        for row in report["bytecode_tools"]:
            mark = "ok  " if row["ok"] else "FAIL"
            version = row["actual_version"] or "-"
            lines.append(f"  [{mark}] {row['name']:8} {row['state']:16} "
                         f"v{version} (pin {row['expected_version'] or '-'})")
            for problem in row["problems"]:
                lines.append(f"         - {problem}")
    if report["toolchain"]:
        lines.append("")
        lines.append("toolchain:")
        for row in report["toolchain"]:
            mark = "ok  " if row["ok"] else "FAIL"
            version = row["actual_version"] or "-"
            lines.append(f"  [{mark}] {row['name']:8} {row['state']:16} "
                         f"v{version} (pin {row['expected_version'] or '-'})")
            for problem in row["problems"]:
                lines.append(f"         - {problem}")
    lines.append("")
    lines.append("result: " + ("all pinned tools present" if report["ok"]
                               else "missing or mismatched tools above"))
    return "\n".join(lines)
