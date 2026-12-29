"""Compile verified source into runtime bytecode, or say why it could not.

This is the compiler half of source binding. It takes the files Sourcify
returned, writes them into a temporary Foundry/solc project, invokes the
installed compiler, and returns the *runtime* bytecode -- the artifact the
chain actually executes. A missing compiler is a named gap, never a clean
build; a compiler that runs but produces nothing is ``INCOMPLETE``.

The default recompiler is deliberately conservative: it compiles every contract
in the bundle and picks the runtime that matches the deployed code (metadata
stripped). When none matches it returns the largest runtime, so
:func:`blackheart.ingest.verified.bind_runtime` reports a real mismatch instead
of hiding it.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - the package requires 3.11
    tomllib = None  # type: ignore[assignment]

from .compile import (
    STANDARD_JSON_OUTPUTS,
    CompiledArtifact,
    compile_standard_json,
    find_compiler,
    parse_forge_artifacts,
)

STATUSES = ("OK", "NO_COMPILER", "INCOMPLETE")


@dataclass
class SourceCompile:
    status: str
    tool: str = ""
    artifacts: dict[str, CompiledArtifact] = field(default_factory=dict)
    reason: str = ""
    output: str = ""
    #: The compiler that actually ran (``0.8.33``), so a record names what built
    #: the bytecode it bound instead of ``unknown``.
    compiler_version: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "OK" and bool(self.artifacts)

    def runtimes(self) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        for name, artifact in self.artifacts.items():
            raw = artifact.runtime_bytecode or artifact.bytecode
            text = raw[2:] if raw.startswith(("0x", "0X")) else raw
            if text:
                try:
                    out[name] = bytes.fromhex(text)
                except ValueError:
                    continue
        return out

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "tool": self.tool,
            "reason": self.reason,
            "artifacts": {k: v.to_dict() for k, v in self.artifacts.items()},
            "runtimes": {k: len(v) for k, v in self.runtimes().items()},
        }


def _clean_key(path: str) -> str:
    clean = path.replace("\\", "/").lstrip("/")
    if ".." in clean.split("/"):
        clean = Path(clean).name
    return clean


def _write_project(
    files: dict[str, str],
    root: Path,
    *,
    subset: Iterable[str] = (),
    remappings: Iterable[str] = (),
    libs: Iterable[str] = (),
) -> Path:
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    chosen = set(subset) or set(files)
    for path in sorted(chosen):
        if path not in files:
            continue
        clean = _clean_key(path)
        target = src / clean
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(files[path], encoding="utf-8")
    lines = [
        "[profile.default]",
        'src = "src"',
        'test = "test"',
        'out = "out"',
        "ast = true",
        "build_info = true",
    ]
    if libs:
        lines.append("libs = [" + ", ".join(json.dumps(str(p)) for p in libs) + "]")
    else:
        lines.append("libs = []")
    if remappings:
        lines.append("remappings = [" +
                     ", ".join(json.dumps(str(r)) for r in remappings) + "]")
    (root / "foundry.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return src


def _strip_metadata(code: bytes) -> bytes:
    if len(code) < 4:
        return code
    length = int.from_bytes(code[-2:], "big")
    start = len(code) - 2 - length
    if 0 < start < len(code) - 2 and code[start] in (0xA1, 0xA2, 0xA3, 0xA4):
        return code[:start]
    return code


def _matches(candidate: bytes, deployed: bytes) -> bool:
    return _strip_metadata(candidate) == _strip_metadata(deployed)


_IMPORT_RE = re.compile(
    r"""import\s+(?:[^;"']*?\s+from\s+)?["']([^"']+)["']""")


def _solc_dirs() -> list[Path]:
    home = Path.home()
    return [
        home / ".local" / "bin",
        home / ".foundry" / "bin",
        home / ".blackheart" / "bin",
        home / ".svm",
        home / ".solc-select" / "artifacts",
        Path("/usr/local/bin"),
    ]


def _solc_version(path: Path) -> tuple[int, int, int]:
    match = re.search(r"solc-v?(\d+)\.(\d+)\.(\d+)", path.name)
    if match:
        return tuple(int(part) for part in match.groups())  # type: ignore[return-value]
    # A bare ``solc`` (a package install) carries no version in its name, so ask
    # the binary; without it the version reads (0,0,0) and the standard-JSON
    # request drops ``storageLayout``, a 0.6.0+ output the model needs.
    try:
        result = subprocess.run(
            [str(path), "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return (0, 0, 0)
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", result.stdout or result.stderr)
    if match:
        return tuple(int(part) for part in match.groups())  # type: ignore[return-value]
    return (0, 0, 0)


def _path_solc() -> Optional[Path]:
    """The ``solc`` the toolchain resolver finds, wherever it is installed.

    A host can carry a package-installed ``solc`` that lives in no versioned
    layout (a distro package, a Foundry bin, a CI image). Scanning only the
    svm/solc-select directories reported ``NO_COMPILER`` on a machine where
    ``solc --version`` worked, which is the worst kind of wrong: it hides a
    model the host could build.
    """
    from ..engines.solidity.base import resolve_tool

    resolved = resolve_tool("solc")
    if resolved is not None and Path(resolved.binary).is_file():
        return Path(resolved.binary)
    return None


def _iter_solc_binaries() -> Iterable[tuple[tuple[int, int, int], Path]]:
    """Every installed versioned solc, including svm/solc-select layouts."""
    seen: set[str] = set()
    candidates: list[Path] = []
    direct = _path_solc()
    if direct is not None:
        candidates.append(direct)
    for directory in _solc_dirs():
        if not directory.is_dir():
            continue
        for pattern in ("solc", "solc-*", "*/solc-*", "*/solc"):
            for path in directory.glob(pattern):
                candidates.append(path)
    for path in candidates:
        if not path.is_file() or not os.access(path, os.X_OK):
            continue
        resolved = str(path.resolve())
        if resolved in seen:
            continue
        version = _solc_version(path)
        if version == (0, 0, 0):
            match = re.search(r"(\d+)\.(\d+)\.(\d+)", str(path.parent))
            if not match:
                continue
            version = tuple(int(part) for part in match.groups())
        seen.add(resolved)
        yield version, path


def _installed_solc_versions() -> list[tuple[tuple[int, int, int], Path]]:
    return sorted(_iter_solc_binaries(), key=lambda item: item[0], reverse=True)


def _versioned_solc(version: str = "") -> Optional[str]:
    """Return an installed versioned solc, newest first unless one is named."""
    wanted = version.lstrip("v").split("+")[0]
    wanted_tuple = (tuple(int(part) for part in wanted.split(".")[:3])
                    if wanted else None)
    for installed, path in _installed_solc_versions():
        if wanted_tuple is None or installed == wanted_tuple:
            return str(path)
    return None


_CLAUSE_RE = re.compile(
    r"^(\^|~|>=|<=|>|<|=)?\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?$")


def _parse_clauses(text: str) -> Optional[list[list[tuple[str, tuple[int, int, int]]]]]:
    """Parse ``^0.4.24`` / ``>=0.4.24 <0.6.0`` into alternatives of clauses."""
    alternatives: list[list[tuple[str, tuple[int, int, int]]]] = []
    for alt in text.split("||"):
        clauses: list[tuple[str, tuple[int, int, int]]] = []
        for token in alt.replace(",", " ").split():
            match = _CLAUSE_RE.match(token.strip())
            if not match:
                return None
            op = match.group(1) or "="
            version = tuple(int(part or 0) for part in match.groups()[1:])
            clauses.append((op, version))
        if clauses:
            alternatives.append(clauses)
    return alternatives or None


def _next_major(version: tuple[int, int, int]) -> tuple[int, int, int]:
    major, minor, patch = version
    if major:
        return (major + 1, 0, 0)
    if minor:
        return (0, minor + 1, 0)
    return (0, 0, patch + 1)


def _satisfies(version: tuple[int, int, int],
               clauses: Iterable[tuple[str, tuple[int, int, int]]]) -> bool:
    for op, bound in clauses:
        if op == "=" and version != bound:
            return False
        if op == "^" and not (version >= bound and version < _next_major(bound)):
            return False
        if op == "~" and not (version >= bound
                              and version < (bound[0], bound[1] + 1, 0)):
            return False
        if op == ">=" and version < bound:
            return False
        if op == ">" and version <= bound:
            return False
        if op == "<=" and version > bound:
            return False
        if op == "<" and version >= bound:
            return False
    return True


def _select_installed(alternatives: list[list[list[tuple[str, tuple[int, int, int]]]]]) -> Optional[str]:
    """Highest installed solc satisfying one alternative per pragma file."""
    installed = _installed_solc_versions()
    if not installed:
        return None
    from itertools import product

    combos = list(product(*alternatives))
    for combo in combos[:64]:
        for version, path in installed:
            if all(_satisfies(version, alt) for alt in combo):
                return str(path)
    return None


def _legacy_constraint(text: str) -> bool:
    return bool(re.search(r"(?<![0-9])0\.[0-7](?![0-9])", text)
                or re.search(r"<\s*0\.8", text))


def _suggest_version(text: str) -> str:
    match = re.search(r"(\d+\.\d+(?:\.\d+)?)", text)
    return match.group(1) if match else "<version>"


_MANIFESTS = (
    ("foundry.toml", "solc"),
    ("hardhat.config.js", "solidity"),
    ("hardhat.config.ts", "solidity"),
    ("buidler.config.js", "solidity"),
    ("truffle-config.js", "solc"),
    ("truffle.js", "solc"),
    ("brownie-config.yaml", "solc"),
    ("brownie-config.yml", "solc"),
    ("embark.json", "solc"),
    ("package.json", "solc"),
)


def discover_declared_compiler(root: str | Path) -> str:
    """Read the compiler a legacy project pins in its own manifest.

    Only a version the project itself declares is returned; a manifest that
    does not name one is silent, never guessed.
    """
    base = Path(root).expanduser().resolve()
    for origin in [base, *list(base.parents)[:3]]:
        for name, key in _MANIFESTS:
            path = origin / name
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            match = None
            if name == "foundry.toml":
                # Foundry is the dominant Solidity framework and its pin is the
                # most authoritative declaration there is. ``[profile.default]``
                # wins; a pin that lives only in a named profile is still better
                # than ignoring the file, and ``auto_detect_solc`` names nothing.
                sections = re.split(r"^\s*\[", text, flags=re.M)
                ordered = [t for t in sections if t.startswith("profile.default")]
                ordered += [t for t in sections if t not in ordered]
                for section in ordered:
                    found = re.search(
                        r"^\s*(?:solc|solc_version)\s*=\s*[\"']([^\"']+)[\"']",
                        section, re.M)
                    if found:
                        match = found
                        break
            elif name == "package.json":
                match = re.search(r'"solc"\s*:\s*"([^"]+)"', text)
            elif key == "solidity":
                match = (re.search(
                    r"solidity\s*:\s*\{[^}]*?version\s*:\s*[\"']([^\"']+)",
                    text, re.S)
                    or re.search(r"solidity\s*:\s*[\"']([^\"']+)", text))
            elif name.startswith("brownie"):
                match = re.search(
                    r"solc\s*:\s*(?:\n[ \t]+.*)*?\n[ \t]+version\s*:\s*[\"']?([0-9][^\"'\s]*)",
                    text)
                if not match:
                    match = re.search(
                        r"version\s*:\s*[\"']?(\d+\.\d+\.\d+)", text)
            elif name == "embark.json":
                match = re.search(r'"solc"\s*:\s*"([^"]+)"', text)
            else:
                match = re.search(
                    r"solc\s*:\s*\{[^}]*?version\s*:\s*[\"']([^\"']+)",
                    text, re.S)
            if match:
                return match.group(1).strip()
    return ""


def discover_compile_settings(root: str | Path) -> dict[str, object]:
    """Read the compiler settings a Foundry project declares.

    ``optimizer``/``optimizer_runs``/``via_ir``/``evm_version`` must match the
    deployment or the recompiled runtime is not byte-identical. Only a key the
    project itself writes is returned; a missing key is left unset, never guessed.
    """
    foundry = Path(root).expanduser().resolve() / "foundry.toml"
    settings: dict[str, object] = {}
    if not foundry.is_file():
        return settings
    try:
        text = foundry.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return settings

    def value(key: str) -> str | None:
        match = re.search(rf"^\s*{key}\s*=\s*(.+?)\s*$", text, re.M)
        return match.group(1).strip().strip('"').strip("'") if match else None

    optimizer = value("optimizer")
    if optimizer is not None:
        settings["optimizer"] = optimizer.lower() == "true"
    runs = value("optimizer_runs")
    if runs is not None:
        try:
            settings["optimizer_runs"] = int(runs)
        except ValueError:
            pass
    via_ir = value("via_ir")
    if via_ir is not None:
        settings["via_ir"] = via_ir.lower() == "true"
    evm = value("evm_version")
    if evm:
        settings["evm_version"] = evm
    cbor = value("cbor_metadata")
    if cbor is not None:
        settings["cbor_metadata"] = cbor.lower() == "true"
    bytecode_hash = value("bytecode_hash")
    if bytecode_hash:
        # "none" leaves only the solc version in the CBOR trailer; reproducing
        # that setting is what makes a recompile byte-identical to the deploy.
        settings["bytecode_hash"] = bytecode_hash
    solc = value("solc")
    if solc:
        settings["solc"] = solc
    return settings


def _pragma_alternatives(
    files: dict[str, str], subset: Iterable[str]
) -> list[list[list[tuple[str, tuple[int, int, int]]]]]:
    alternatives: list[list[list[tuple[str, tuple[int, int, int]]]]] = []
    for path in subset:
        for match in _PRAGMA_RE.finditer(files.get(path, "")):
            parsed = _parse_clauses(match.group(1))
            if parsed:
                alternatives.append(parsed)
    return alternatives


def _constraint_text(files: dict[str, str], subset: Iterable[str]) -> str:
    seen: list[str] = []
    for path in subset:
        for match in _PRAGMA_RE.finditer(files.get(path, "")):
            text = match.group(1).strip()
            if text not in seen:
                seen.append(text)
    return " || ".join(seen)


def _resolve_pragma_compiler(
    files: dict[str, str], subset: Iterable[str]
) -> tuple[Optional[tuple[str, str]], str]:
    """Resolve a compiler from the closure's pragmas, or name the gap.

    When the required version is not installed the official pinned release is
    fetched (:mod:`blackheart.toolchain.solc_install`) unless the operator turned
    that off. The installed binary is re-checked through the same resolver, so a
    download that does not satisfy the pragma is still ``NO_COMPILER``.
    """
    exact = _exact_pragma(files, subset)
    if exact:
        versioned = _versioned_solc(exact)
        if versioned:
            return ("solc", versioned), ""
        compiler = _fallback_compiler(exact)
        if compiler:
            return compiler, ""
        reason = (
            f"the source requires solc {exact}, which is not installed; "
            f"install the matching compiler (for example "
            f"`solc-select install {exact}`) or pass --compiler")
        installed, why = _install_missing(exact)
        if installed:
            return ("solc", installed), ""
        return None, reason + (
            f"; the automatic install also failed: {why}" if why else "")
    alternatives = _pragma_alternatives(files, subset)
    if alternatives:
        selected = _select_installed(alternatives)
        if selected:
            return ("solc", selected), ""
        constraint = _constraint_text(files, subset)
        compiler = _fallback_compiler(constraint)
        if compiler:
            return compiler, ""
        suggest = _suggest_version(constraint)
        reason = (
            f"the source requires {constraint}, which no installed solc "
            f"satisfies; install the matching compiler (for example "
            f"`solc-select install {suggest}`) or pass --compiler")
        installed, why = _install_missing(suggest)
        if installed:
            return ("solc", installed), ""
        return None, reason + (
            f"; the automatic install also failed: {why}" if why else "")
    return find_compiler(), ""


def _install_missing(version: str) -> tuple[str, str]:
    """Fetch a pinned compiler the pragma needs. Returns ``(path, why_not)``.

    The download is the official release, SHA-256 verified against the registry
    manifest, and installed under a versioned name the resolver already scans.
    With ``BLACKHEART_SOLC_INSTALL=off`` nothing is fetched and the caller keeps
    its ``NO_COMPILER`` reason.
    """
    from ..toolchain.solc_install import ensure_solc, install_policy

    if not install_policy():
        return "", ""
    path, why = ensure_solc(version)
    if not path:
        return "", why
    resolved = _versioned_solc(version)
    return resolved or path, ""


def resolve_compiler_for_tree(
    root: str | Path,
    files: dict[str, str],
    subset: Iterable[str] = (),
) -> tuple[Optional[tuple[str, str]], str]:
    """The compiler the tree itself declares, then its pragmas, then the default.

    A project that pins ``solc = "0.8.28"`` in ``foundry.toml`` must be compiled
    with 0.8.28. Compiling it with whatever binary happens to be installed fails
    with a ``ParserError``, the whole tree falls back to the lexer, and every
    construct the AST would have read is counted as a coverage gap. The declared
    version is tried first, then the closure's pragmas, and the default resolver
    is the last resort. A missing pinned release is fetched by
    :mod:`blackheart.toolchain.solc_install` unless the operator disabled it.
    """
    declared = discover_declared_compiler(root).strip()
    exact = declared.lstrip("v=").strip()
    if re.fullmatch(r"\d+\.\d+\.\d+", exact):
        installed = _versioned_solc(exact)
        if installed:
            return ("solc", installed), ""
        fetched, _why = _install_missing(exact)
        if fetched:
            return ("solc", fetched), ""
        # A pragma may still be satisfiable by a different installed release, so
        # the declared pin is a preference here, not a refusal.
    subset = list(subset or files)
    # The pragma decides before the default binary does, and `compile_sources`
    # resolves the same way, because the two are the halves of one evidence
    # chain: `compile_project` builds the runtime, `compile_sources` recompiles
    # to check it, and a resolver that answers differently reports a bytecode
    # mismatch on identical source. Measured on `tests/fixtures/solvency`
    # (pragma ^0.8.20, host has 0.8.26 as the default and 0.8.28 from
    # solc-select): this path took the default 0.8.26 while `compile_sources`
    # took 0.8.28, so the runtimes differed at byte 13 (`5f80fd` vs `5f5ffd`) and
    # in the CBOR trailer (`00081a` vs `00081c`).
    resolved, reason = _resolve_pragma_compiler(files, subset)
    if resolved:
        return resolved, ""
    default = find_compiler()
    if default is not None:
        return default, ""
    return None, reason or (
        "no Solidity compiler is installed on this host; nothing was compiled")


def _fallback_compiler(requested: str) -> Optional[tuple[str, str]]:
    """A PATH/forge compiler only when it can satisfy the requested constraint."""
    compiler = find_compiler()
    if compiler is None:
        return None
    tool, path = compiler
    if tool == "forge":
        return compiler
    version = _solc_version(Path(path).resolve())
    if version == (0, 0, 0):
        return compiler
    alternatives = _parse_clauses(requested)
    if alternatives and any(_satisfies(version, alt) for alt in alternatives):
        return compiler
    return None


def find_solc() -> Optional[str]:
    """Resolve a standalone solc, including ``~/.local/bin/solc-<version>``."""
    from ..engines.solidity.base import resolve_tool

    found = resolve_tool("solc")
    if found is not None:
        return found.binary
    return _versioned_solc()


def _resolve_compiler(requested: str, entry_files: Iterable[str]) -> Optional[tuple[str, str]]:
    requested = requested.strip()
    if requested:
        is_version = bool(requested) and (
            requested[0].isdigit()
            or (requested.startswith("v") and len(requested) > 1 and requested[1].isdigit())
            or "+commit" in requested)
        if is_version:
            versioned = _versioned_solc(requested)
            if versioned:
                return "solc", versioned
            installed, _why = _install_missing(requested)
            if installed:
                return "solc", installed
            # Last resort: another installed compiler. Its own pragma check
            # rejects an incompatible source loudly, and a byte comparison still
            # decides whether the build reproduces the deployment -- a different
            # compiler can never silently turn a mismatch into a binding.
            return find_compiler()
        if any(ch in requested for ch in "^~<>=|"):
            alternatives = _parse_clauses(requested)
            if alternatives is not None:
                selected = _select_installed([alternatives])
                return ("solc", selected) if selected else None
        candidate = Path(requested).expanduser()
        if candidate.exists():
            tool = "forge" if candidate.name == "forge" else "solc"
            return tool, str(candidate)
        if requested == "solc":
            found = find_solc()
            return ("solc", found) if found else None
        from ..engines.solidity.base import resolve_tool
        resolved = resolve_tool(requested)
        if resolved is None:
            return None
        return requested, resolved.binary
    if tuple(entry_files):
        found = find_solc()
        if found:
            return "solc", found
    return find_compiler()


def _npm_packages(node_modules: Path) -> list[str]:
    """Installed package ids under a ``node_modules`` directory.

    A scoped package (``@scope/name``) is one id, so its remapping is a single
    prefix that matches the import the source actually writes.
    """
    packages: list[str] = []
    try:
        entries = sorted(node_modules.iterdir())
    except OSError:
        return packages
    for entry in entries:
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if entry.name.startswith("@"):
            try:
                scoped = sorted(entry.iterdir())
            except OSError:
                continue
            packages.extend(f"{entry.name}/{child.name}" for child in scoped
                            if child.is_dir() and not child.name.startswith("."))
        else:
            packages.append(entry.name)
    return packages


def compiler_for_tree(root: str | Path, *, limit: int = 4000) -> str:
    """The compiler binary a tree's own pragma or manifest requires, or ``""``.

    An external engine handed one pinned compiler mis-compiles every tree written
    for another version -- Compound a3214f67 is solc 0.5.16, and Slither forced
    to 0.8.26 reports ``Invalid solc compilation`` rather than a scan. This reads
    what the tree declares (its manifest pin first, then its pragmas) through the
    same resolver the compile path uses, so the engine runs the compiler the
    source asks for. A tree that declares nothing, or needs a version that cannot
    be resolved, returns ``""``: the caller keeps its configured compiler, and a
    mis-compile stays visible instead of being papered over with a guess.
    """
    base = Path(root).expanduser().resolve()
    declared = discover_declared_compiler(base)
    if declared:
        resolved = _resolve_compiler(declared, ())
        if resolved is not None:
            return resolved[1]
    if not base.is_dir():
        return ""
    files: dict[str, str] = {}
    for path in sorted(base.rglob("*.sol")):
        if len(files) >= limit:
            break
        posix = path.as_posix()
        if any(part in posix for part in
               ("/out/", "/cache/", "/lib/", "/node_modules/", "/.git/")):
            continue
        try:
            files[path.relative_to(base).as_posix()] = path.read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            continue
    if not files:
        return ""
    # Only a compiler that actually satisfies the pragma is returned: a
    # fallback binary would compile the tree under the wrong version and the
    # engine's "invalid compilation" would read as a failed scan.
    exact = _exact_pragma(files, tuple(files))
    if exact:
        return (_versioned_solc(exact) or _install_missing(exact)[0] or "")
    alternatives = _pragma_alternatives(files, tuple(files))
    if alternatives:
        selected = _select_installed(alternatives)
        if selected:
            return selected
        suggestion = _suggest_version(_constraint_text(files, tuple(files)))
        return _install_missing(suggestion)[0] if suggestion else ""
    return ""


def discover_compile_inputs(root: str | Path) -> tuple[list[str], list[str], list[str]]:
    """Find include paths, remappings and libs a real project already declares.

    Foundry's ``foundry.toml`` and ``remappings.txt`` are read when present;
    Hardhat and Foundry both use ``node_modules``, so ancestor directories are
    searched too. Only existing directories are returned. Nothing is guessed:
    a missing dependency directory is absent from the result and the compiler's
    own diagnostic names the import that could not be resolved.
    """
    base = Path(root).expanduser().resolve()
    include: list[str] = []
    remappings: list[str] = []
    libs: list[str] = []

    def add_include(path: str | Path) -> None:
        candidate = Path(path).expanduser()
        if candidate.is_dir():
            text = str(candidate.resolve())
            if text not in include:
                include.append(text)

    def add_remapping(prefix: str, target: str, origin: Path) -> None:
        target_path = Path(target).expanduser()
        trailing = target.endswith(("/", "\\"))
        if not target_path.is_absolute():
            target_path = (origin / target_path).resolve()
        # A remapping whose target does not exist resolves nothing and hides a
        # dependency that is installed elsewhere (a stale ``lib/`` entry
        # shadowing ``node_modules``), so only a real directory is emitted.
        if not target_path.is_dir():
            return
        text = f"{prefix}={target_path}" + ("/" if trailing else "")
        if text not in remappings:
            remappings.append(text)

    # ``ingest.deps`` extracts a Hardhat project's packages under ``vendor/npm``;
    # an include path there makes a bare ``@scope/pkg/...`` import resolvable.
    vendored = base / "vendor" / "npm"
    if vendored.is_dir():
        add_include(vendored)

    config_bases = [base, *list(base.parents)[:3]]
    root_origin: Optional[Path] = None
    root_profile: dict = {}
    for origin in config_bases:
        config = origin / "foundry.toml"
        if not config.is_file() or tomllib is None:
            continue
        try:
            data = tomllib.loads(config.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        profile = (data.get("profile") or {}).get("default")
        if not isinstance(profile, dict):
            profile = data
        for lib in profile.get("libs") or []:
            candidate = Path(str(lib)).expanduser()
            if not candidate.is_absolute():
                candidate = (origin / candidate).resolve()
            if candidate.is_dir():
                add_include(candidate)
                libs.append(str(candidate))
        for path in profile.get("allow_paths") or []:
            candidate = Path(str(path)).expanduser()
            if not candidate.is_absolute():
                candidate = (origin / candidate).resolve()
            add_include(candidate)
        for remap in profile.get("remappings") or []:
            if isinstance(remap, str) and "=" in remap:
                prefix, target = remap.split("=", 1)
                add_remapping(prefix, target, origin)
        root_origin = origin
        root_profile = profile
        break

    for origin in config_bases:
        remap_file = origin / "remappings.txt"
        if not remap_file.is_file():
            continue
        for line in remap_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                prefix, target = line.split("=", 1)
                add_remapping(prefix.strip(), target.strip(), origin)
        break

    # A vendored Foundry tree (``src = "vendor/src"``, ``libs = ["vendor/lib"]``)
    # declares its remappings inside the vendored root -- the parent of ``src`` /
    # ``libs`` -- not beside the outer ``foundry.toml``. Reading only the root and
    # its parents missed them, so every ``@scope/pkg/...`` import in the vendored
    # source stayed unresolved and the tree fell back to the lexer.
    if root_origin is not None:
        nested_roots: list[Path] = []
        for key in ("src", "test", "script"):
            value = root_profile.get(key)
            if isinstance(value, str) and value:
                cand = Path(value).expanduser()
                cand = cand if cand.is_absolute() else (root_origin / cand)
                parent = cand.parent.resolve()
                if parent not in nested_roots:
                    nested_roots.append(parent)
        for value in root_profile.get("libs") or []:
            cand = Path(str(value)).expanduser()
            cand = cand if cand.is_absolute() else (root_origin / cand)
            parent = cand.parent.resolve()
            if parent not in nested_roots:
                nested_roots.append(parent)
        for nroot in nested_roots:
            if not nroot.is_dir() or nroot in config_bases or nroot == base:
                continue
            remap_file = nroot / "remappings.txt"
            if remap_file.is_file():
                for line in remap_file.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        prefix, target = line.split("=", 1)
                        add_remapping(prefix.strip(), target.strip(), nroot)
            cfg = nroot / "foundry.toml"
            if cfg.is_file() and tomllib is not None:
                try:
                    data = tomllib.loads(cfg.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    data = {}
                nested_profile = (data.get("profile") or {}).get("default")
                if not isinstance(nested_profile, dict):
                    nested_profile = data
                for remap in nested_profile.get("remappings") or []:
                    if isinstance(remap, str) and "=" in remap:
                        prefix, target = remap.split("=", 1)
                        add_remapping(prefix, target, nroot)


    for origin in [base, *base.parents]:
        add_include(origin / "node_modules")
        add_include(origin / "lib")

    # An npm dependency lives under ``node_modules`` and is imported by its
    # package specifier (``@openzeppelin/contracts-upgradeable/...``). Without a
    # remapping the compiler looks for a literal ``@openzeppelin`` directory and
    # the import is unresolved, which put every Hardhat/npm project on the lexer.
    # A remapping the project declares itself wins.
    declared = {r.split("=", 1)[0] for r in remappings if "=" in r}
    for entry in list(include):
        node_modules = Path(entry)
        if node_modules.name != "node_modules":
            continue
        for package in _npm_packages(node_modules):
            prefix = package + "/"
            if prefix in declared:
                continue
            add_remapping(prefix, str(node_modules / package) + "/", node_modules)
            declared.add(prefix)
    return include, remappings, libs


def _dependency_closure(
    files: dict[str, str],
    entry_files: Iterable[str],
    remappings: Iterable[str],
    project_root: Optional[Path],
    include_paths: Iterable[str] = (),
    with_locations: bool = False,
) -> tuple[list[str], list]:
    """Return the entry files' internal import closure and unresolved imports."""
    entries = [_clean_key(path) for path in entry_files]
    normalised: list[str] = []
    for entry in entries:
        if entry in files:
            normalised.append(entry)
            continue
        match = next((key for key in files
                      if key == entry or key.endswith("/" + entry)), None)
        if match:
            normalised.append(match)
    if not normalised:
        return [], []

    remap_pairs: list[tuple[str, str]] = []
    for remap in remappings:
        if "=" not in remap:
            continue
        prefix, target = remap.split("=", 1)
        target = target.replace("\\", "/")
        # A remapping is ``prefix/=target/`` by convention, and the separator is
        # what joins the prefix remainder to the target: dropping it turns
        # ``ethereum-vault-connector/utils/X.sol`` into ``.../srcutils/X.sol``.
        trailing = target.endswith("/")
        if project_root is not None:
            try:
                target = Path(target).resolve().relative_to(
                    project_root.resolve()).as_posix()
            except (OSError, ValueError):
                pass
        if trailing and not target.endswith("/"):
            target += "/"
        remap_pairs.append((prefix, target))

    def resolve(spec: str, current: str) -> Optional[str]:
        if spec.startswith("."):
            candidate = posixpath.normpath(
                posixpath.join(posixpath.dirname(current), spec))
        else:
            candidate = spec
            for prefix, target in remap_pairs:
                if spec.startswith(prefix):
                    candidate = target + spec[len(prefix):]
                    break
        candidate = candidate.replace("\\", "/").lstrip("/")
        if candidate in files:
            return candidate
        for key in files:
            if key == candidate or key.endswith("/" + candidate):
                return key
        return None

    seen: set[str] = set()
    queue = list(normalised)
    unresolved: list[str] = []
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        source = files.get(current, "")
        for match in _IMPORT_RE.finditer(source):
            spec = match.group(1)
            found = resolve(spec, current)
            if found is not None:
                if found not in seen:
                    queue.append(found)
            elif not _external_import_exists(spec, remap_pairs, include_paths):
                if with_locations:
                    if not any(u["spec"] == spec and u["path"] == current
                               for u in unresolved):
                        unresolved.append({
                            "spec": spec,
                            "path": current,
                            "line": source.count("\n", 0, match.start()) + 1,
                        })
                elif spec not in unresolved:
                    unresolved.append(spec)
    return sorted(seen), unresolved


def _resolve_spec_path(
    spec: str,
    current: Optional[str],
    remappings: Iterable[str],
    project_root: Optional[Path],
    include_paths: Iterable[str],
) -> Optional[Path]:
    candidates: list[Path] = []
    if spec.startswith("."):
        if project_root is not None and current:
            base = (project_root / current).parent
        elif current:
            base = Path(current).parent
        else:
            base = project_root or Path.cwd()
        candidates.append(base / spec)
    else:
        for remap in remappings:
            if "=" not in remap:
                continue
            prefix, target = remap.split("=", 1)
            if spec.startswith(prefix):
                candidates.append(Path(target.rstrip("/\\")) / spec[len(prefix):])
                break
        if project_root is not None:
            candidates.append(project_root / spec)
    for include in include_paths:
        candidates.append(Path(include) / spec)
    for candidate in candidates:
        try:
            resolved = candidate.expanduser().resolve()
        except OSError:
            continue
        if resolved.is_file():
            return resolved
    return None


def import_closure_with_dependencies(
    files: dict[str, str],
    entry_files: Iterable[str],
    remappings: Iterable[str],
    project_root: Optional[Path],
    include_paths: Iterable[str] = (),
    *,
    max_files: int = 500,
) -> tuple[list[str], list, dict[str, str]]:
    """Close the import graph, reading dependency files on demand.

    ``files`` holds the project's own source. An import that resolves into a
    dependency tree is read one file at a time -- only what the entry imports,
    never the whole tree -- and the closure is re-run until it stops growing.
    A file budget leaves the rest unresolved rather than reading unbounded.
    """
    root = Path(project_root).expanduser().resolve() if project_root else None
    loaded = dict(files)
    closure, unresolved = _dependency_closure(
        loaded, entry_files, remappings, root, include_paths, with_locations=True)
    while len(loaded) < max_files:
        progressed = False
        for rel in list(closure):
            source = loaded.get(rel, "")
            for match in _IMPORT_RE.finditer(source):
                spec = match.group(1)
                path = _resolve_spec_path(spec, rel, remappings, root, include_paths)
                if path is None:
                    continue
                if root is not None:
                    key = Path(os.path.relpath(path, root)).as_posix()
                else:
                    key = str(path)
                if key in loaded:
                    continue
                try:
                    loaded[key] = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                progressed = True
        closure, unresolved = _dependency_closure(
            loaded, entry_files, remappings, root, include_paths, with_locations=True)
        if not progressed:
            break
    return closure, unresolved, loaded


def _external_import_exists(
    spec: str,
    remappings: Iterable[tuple[str, str]],
    include_paths: Iterable[str],
) -> bool:
    candidate = spec
    for prefix, target in remappings:
        if spec.startswith(prefix):
            candidate = target + spec[len(prefix):]
            break
    path = Path(candidate).expanduser()
    if path.is_file():
        return True
    for include in include_paths:
        if (Path(include) / candidate).is_file():
            return True
    return False


def _compiler_diagnostic(payload: object, output: str) -> str:
    if isinstance(payload, dict):
        for error in payload.get("errors") or []:
            if isinstance(error, dict) and error.get("severity") == "error":
                text = str(error.get("formattedMessage") or error.get("message") or "")
                if text:
                    return text.strip().splitlines()[0][:500]
    for line in (output or "").splitlines():
        if line.startswith("Error:") or "not found" in line.lower():
            return line.strip()[:500]
    return ""


_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")


def _exact_pragma(files: dict[str, str], subset: Iterable[str]) -> str:
    """Return the one exact solc version a target's closure requires, if any."""
    exact: set[str] = set()
    for path in subset:
        for constraint in _PRAGMA_RE.findall(files.get(path, "")):
            for token in constraint.replace("||", " ").split():
                token = token.strip()
                if token.startswith("="):
                    token = token[1:]
                if re.fullmatch(r"\d+\.\d+\.\d+", token):
                    exact.add(token)
    return exact.pop() if len(exact) == 1 else ""


def _covered_by_include(prefix: str, include_paths: Iterable[str]) -> bool:
    for include in include_paths:
        if (Path(include) / prefix.rstrip("/")).exists():
            return True
    return False


def _solc_remappings(
    remappings: Iterable[str],
    project_root: Optional[Path],
    include_paths: Iterable[str],
) -> list[str]:
    """Keep only remappings the compiler still needs and can resolve.

    A dependency already reachable through an include path is left to that path;
    a remapping whose target does not exist is dropped, because it can only
    shadow a dependency that does. An absolute target is kept absolute: the
    compiler resolves it against the tree that was written.
    """
    out: list[str] = []
    for remap in remappings:
        if "=" not in remap:
            continue
        prefix, target = remap.split("=", 1)
        if _covered_by_include(prefix, include_paths):
            continue
        trailing = target.endswith("/")
        path = Path(target).expanduser()
        if path.is_absolute():
            # The target must name the dependency tree that actually exists, so
            # it stays absolute. Rewriting it under ``src/`` made solc look for
            # ``src/lib/...`` while the dependency was copied to ``lib/...``, so
            # every project that declared a remapping failed to compile and fell
            # back to the lexer.
            if not path.exists():
                continue
            target = str(path.resolve())
        out.append(f"{prefix}={target}"
                   + ("/" if trailing and not target.endswith("/") else ""))
    return out


_IMPORT_SPEC_RE = re.compile(r"""import\s+(?:[^;'"]*?\bfrom\s+)?["']([^"']+)["']""")


def _inline_dependency_sources(
    sources: dict[str, str],
    *,
    remap_pairs: Iterable[str],
    roots: Iterable[str],
    origins: dict[str, Path] | None = None,
) -> tuple[dict[str, str], int]:
    """Inline every imported file under the spec that names it.

    solc's standard-JSON reader resolves a remapped import from disk only when
    the target sits under an allowed path, which failed for the ordinary Foundry
    ``lib/`` and npm ``node_modules`` layout: the compile reported the
    dependency "not found" though it was present, and every real project fell
    back to the lexer. Inlining makes resolution exact -- the compiler finds
    ``sources[spec]`` before it searches a path, so no remapping is needed and
    none can shadow a dependency.

    A relative import is resolved against the file the importer was read from,
    not against the name it was given: an inlined ``@scope/pkg/A.sol`` importing
    ``./B.sol`` must find the ``B.sol`` next to the dependency on disk.
    """
    pairs: list[tuple[str, str]] = []
    for raw in remap_pairs:
        if "=" in str(raw):
            prefix, target = str(raw).split("=", 1)
            pairs.append((prefix, target))
    search = [str(Path(r)) for r in roots]
    locations = dict(origins or {})

    def lookup(spec: str, importer: str) -> Optional[Path]:
        if spec.startswith("."):
            base = locations.get(importer)
            if base is not None:
                candidate = (base.parent / spec)
                if candidate.is_file():
                    return candidate
            name = posixpath.normpath(
                posixpath.join(posixpath.dirname(importer), spec))
            for root in search:
                candidate = Path(root) / name
                if candidate.is_file():
                    return candidate
            return None
        for prefix, target in pairs:
            if spec.startswith(prefix):
                candidate = Path(target + spec[len(prefix):])
                if candidate.is_file():
                    return candidate
        for root in search:
            candidate = Path(root) / spec
            if candidate.is_file():
                return candidate
        return None

    pending: list[tuple[str, str]] = []
    for name, text in list(sources.items()):
        for spec in _IMPORT_SPEC_RE.findall(text):
            pending.append((name, spec))
    inlined = 0
    while pending:
        importer, spec = pending.pop()
        name = (posixpath.normpath(
            posixpath.join(posixpath.dirname(importer), spec))
            if spec.startswith(".") else spec)
        if name in sources:
            continue
        path = lookup(spec, importer)
        if path is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        sources[name] = text
        locations[name] = path
        inlined += 1
        for nested in _IMPORT_SPEC_RE.findall(text):
            pending.append((name, nested))
    return sources, inlined


#: Build output and vendored caches are not sources to compile.
_SOURCE_SKIP = frozenset({"out", "cache", "artifacts", "broadcast", "typechain-types",
                          ".git"})


def project_source_map(
    root: str | Path, *, limit: int = 4000
) -> tuple[Path, dict[str, str]]:
    """Every ``.sol`` file under the tree's own project, keyed from its root.

    A vendored tree's ``--source`` is often a *subdirectory* of its project
    (``vendor/src`` under ``vendor/remappings.txt``). The compiler resolves an
    import only from the input map, so the ``lib/`` sources the tree imports
    must be in it, keyed the way the remappings name them.
    """
    project = Path(root).expanduser().resolve()
    sources: dict[str, str] = {}
    for path in sorted(project.rglob("*.sol")):
        if len(sources) >= limit:
            break
        try:
            parts = path.relative_to(project).parts
        except ValueError:
            continue
        if any(part in _SOURCE_SKIP for part in parts[:-1]):
            continue
        try:
            sources["/".join(parts)] = path.read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            continue
    return project, sources


def _entries_in_project(entries: Iterable[str], sources: dict[str, str]) -> list[str]:
    """Map caller-relative entry paths onto the project-wide keys."""
    out: list[str] = []
    for entry in entries:
        name = str(entry).replace("\\", "/").lstrip("./")
        match = next((key for key in sources
                      if key == name or key.endswith("/" + name)), "")
        if match and match not in out:
            out.append(match)
    return out


def compile_sources(
    files: dict[str, str],
    *,
    compiler: str = "",
    timeout: int = 180,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    entry_files: Iterable[str] = (),
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    project_root: str | Path | None = None,
    optimizer: Optional[bool] = None,
    optimizer_runs: Optional[int] = None,
    via_ir: Optional[bool] = None,
    evm_version: str = "",
    bytecode_hash: str = "",
    cbor_metadata: Optional[bool] = None,
    revert_strings: str = "",
) -> SourceCompile:
    """Compile ``files`` and return runtime bytecode per contract.

    ``entry_files`` narrows a large repository to the target's import closure,
    so an unrelated broken contract cannot fail the build. ``project_root``
    discovers Foundry/Hardhat include paths and remappings from the tree the
    operator already has. A missing import is named from the compiler's own
    diagnostic; a failed build is never reported as clean.
    """
    if not files:
        return SourceCompile("INCOMPLETE", reason="no Solidity files to compile")

    project = Path(project_root).expanduser().resolve() if project_root else None
    discovered_include, discovered_remaps, discovered_libs = (
        discover_compile_inputs(project) if project else ([], [], []))
    caller_keys = list(files)
    inside_project = False
    if project is not None:
        # The project's own sources must be in the input map: a vendored ``src/``
        # imports ``lib/...`` files that are not under it, and a compile that
        # cannot see them is a ParserError, not a coverage gap.
        _project, project_sources = project_source_map(project)
        if project_sources:
            def in_project(key: str) -> bool:
                return any(found == key or found.endswith("/" + key)
                           for found in project_sources)

            inside_project = all(in_project(key) for key in caller_keys)
            # A caller key that the project map already carries under a longer
            # name is the same file; keeping both is the same declaration twice.
            files = {key: text for key, text in files.items()
                     if not in_project(key)}
            files = {**project_sources, **files}
            entries = _entries_in_project(entry_files, project_sources)
            entry_files = entries or tuple(
                key for key in entry_files if key in files)

    def normalise_paths(paths: Iterable[str]) -> list[str]:
        out: list[str] = []
        for raw in paths:
            candidate = Path(str(raw)).expanduser()
            if not candidate.is_absolute() and project is not None:
                candidate = project / candidate
            if candidate.exists():
                text = str(candidate.resolve())
                if text not in out:
                    out.append(text)
        return out

    includes = normalise_paths([*include_paths, *discovered_include])

    def normalise_remaps(items: Iterable[str]) -> list[str]:
        out: list[str] = []
        for raw in items:
            if "=" not in str(raw):
                continue
            prefix, target = str(raw).split("=", 1)
            candidate = Path(target).expanduser()
            trailing = target.endswith(("/", "\\"))
            if not candidate.is_absolute():
                candidate = (project or Path.cwd()) / candidate
            text = f"{prefix}={candidate.resolve()}" + ("/" if trailing else "")
            if text not in out:
                out.append(text)
        return out

    remaps = normalise_remaps([*remappings, *discovered_remaps])
    subset, unresolved = _dependency_closure(
        files, entry_files, remaps, project, includes)
    # Only the caller's own tree is written to the scratch project. A dependency
    # is inlined under the name its import writes; writing it under its
    # project-relative name as well puts the same declaration in the compile
    # twice, which is a ``DeclarationError``, not a coverage gap.
    # Every import was resolved from the project map, so the compile can be
    # keyed canonically: each file once, under its project-relative name, with
    # the remappings pointing at those same names. Inlining instead would add a
    # second copy of a file reachable through two prefixes, which is a
    # ``DeclarationError``.
    canonical = inside_project and not unresolved
    canonical_remaps: list[str] = []
    if canonical and project is not None:
        for remap in remaps:
            if "=" not in remap:
                continue
            prefix, target = remap.split("=", 1)
            trailing = target.endswith("/")
            try:
                rel = Path(target).resolve().relative_to(project.resolve()).as_posix()
            except (OSError, ValueError):
                continue
            canonical_remaps.append(
                f"{prefix}=src/{rel}" + ("/" if trailing else ""))
    written = subset if canonical else (
        [key for key in subset
         if any(key == caller or key.endswith("/" + caller)
                for caller in caller_keys)] or subset)

    requested = compiler.strip()
    # A bare tool name (``solc``) names the *tool*, not the binary: the version
    # comes from the project pin, then the pragma, then the newest installed --
    # exactly as an empty request does. Resolving ``solc`` to whatever
    # ``resolve_tool`` happens to return let one evidence chain compile the same
    # source with two different versions (the compile that produced the runtime
    # and the recompile that checks it), which reads as a bytecode mismatch.
    bare_tool = requested in ("", "solc")
    declared = ""
    if bare_tool and project is not None:
        declared = discover_declared_compiler(project)
    if bare_tool and declared:
        resolved = _resolve_compiler(declared, entry_files)
        if resolved is None:
            resolved = _fallback_compiler(declared)
            if resolved is None:
                return SourceCompile(
                    "NO_COMPILER",
                    reason=(f"the project declares solc {declared!r}, which is "
                            f"not installed; install the matching compiler or "
                            f"pass --compiler"))
    elif bare_tool and (subset or files):
        # With no entry_files the import closure is empty; resolve the compiler
        # from every file's pragma rather than falling through to the newest
        # installed compiler (which silently picks the wrong version).
        resolved, reason = _resolve_pragma_compiler(files, subset or list(files))
        if resolved is None:
            return SourceCompile("NO_COMPILER", reason=reason)
    else:
        resolved = _resolve_compiler(requested, entry_files)
    if resolved is None:
        return SourceCompile("NO_COMPILER", reason=(
            f"the requested compiler {compiler!r} could not be resolved"
            if compiler else "no Solidity compiler (forge/solc) is installed"))
    if requested == "solc" and resolved[0] != "solc":
        # ``solc`` was named, so a fallback that reached for forge is not the
        # tool that was asked for: use the installed solc, or say there is none.
        found = find_solc()
        if found is None:
            return SourceCompile(
                "NO_COMPILER",
                reason="solc was requested but no solc binary is installed")
        resolved = ("solc", found)
    tool, path = resolved

    root = Path(tempfile.mkdtemp(prefix="blackheart-solc-"))
    try:
        src = _write_project(files, root, subset=written,
                             remappings=canonical_remaps or remaps,
                             libs=discovered_libs)
        invoke = runner or subprocess.run
        if tool == "forge":
            # Foundry 1.10 no longer includes the AST unless asked; without
            # --ast the source binding silently falls back to the lexer.
            cmd = [path, "build", "--json", "--ast"]
            try:
                proc = invoke(cmd, cwd=str(root), capture_output=True, text=True,
                              timeout=timeout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return SourceCompile("INCOMPLETE", tool=tool,
                                     reason=f"compiler failed: {exc}")
            payload = None
            try:
                payload = json.loads(proc.stdout or "")
            except (ValueError, TypeError):
                pass
            artifacts = parse_forge_artifacts(payload)
            diagnostic = _compiler_diagnostic(payload, (proc.stdout or proc.stderr or ""))
            if not artifacts or getattr(proc, "returncode", 0) != 0:
                reason = ("the compiler produced no parseable artifacts "
                          "(a build failure is not a clean build)")
                if diagnostic:
                    reason += f": {diagnostic}"
                if unresolved:
                    reason += "; unresolved imports: " + ", ".join(unresolved[:5])
                return SourceCompile(
                    "INCOMPLETE", tool=tool, reason=reason,
                    output=(proc.stdout or proc.stderr or "")[:2000],
                )
            return SourceCompile("OK", tool=tool, artifacts=artifacts,
                                 reason=f"compiled {len(artifacts)} contract(s) with {tool}")
        else:
            version = _solc_version(Path(path).resolve())
            version_text = ".".join(str(part) for part in version) if version != (0, 0, 0) else ""
            unknown = version == (0, 0, 0)
            # solc option eras: --base-path arrived in 0.6.0 and --include-path
            # in 0.8.8; 0.4/0.5 reject both, so passing them is a build failure,
            # not a warning.
            base_path = unknown or version >= (0, 6, 0)
            include_path = unknown or version >= (0, 8, 8)
            solc_remaps = _solc_remappings(remaps, project, includes)
            allowed = [str(root), *includes]
            for include in includes:
                real = os.path.realpath(include)
                if real not in allowed:
                    allowed.append(real)
            for remap in [*remaps, *solc_remaps]:
                target = remap.split("=", 1)[1].rstrip("/")
                for candidate in (target, os.path.realpath(target)):
                    if candidate and candidate not in allowed:
                        allowed.append(candidate)
            sources: dict[str, str] = {}
            origins: dict[str, Path] = {}
            # ``_write_project`` writes the whole caller tree when the import
            # closure is empty, so the compile reads the same set. Keyed by the
            # caller's own name, not the staged ``src/`` path: solc folds every
            # source *name* into the ``ipfs`` metadata hash, so a prefix makes an
            # otherwise identical build differ by the 13-byte trailer and reads as
            # METADATA_ONLY instead of EXACT (measured on Across's build input).
            # Canonical mode keeps the staged key, because its remappings point
            # at ``src/...``.
            for key in (list(written) or list(files)):
                staged_path = src / _clean_key(key)
                if key not in files or not staged_path.is_file():
                    continue
                name = (str(staged_path.relative_to(root)) if canonical else key)
                sources[name] = files[key]
                origins[name] = staged_path
            # The import closure is inlined under the name each import writes,
            # so the compiler resolves every dependency by source name instead of
            # searching a path -- the search failed for a standard Foundry ``lib``
            # or npm ``node_modules`` layout even when the file was present.
            if not canonical:
                sources, _inlined = _inline_dependency_sources(
                    sources,
                    remap_pairs=[*remaps, *solc_remaps],
                    roots=[str(project) if project else str(root),
                           *includes, str(root),
                           # ``_write_project`` nests every source under
                           # ``<root>/src``, so a bare import (``@openzeppelin/...``,
                           # ``src/...``) has to be looked up there too: without it
                           # the file is on disk and the compile still says "not
                           # found" (measured on Across's own build input).
                           str(root / "src")],
                    origins=origins,
                )
            # storageLayout is a 0.6.0+ output; asking an older compiler for it
            # is a warning at best, so the request follows the same era rules.
            outputs = STANDARD_JSON_OUTPUTS if version >= (0, 6, 0) else (
                "abi", "evm.bytecode.object", "evm.deployedBytecode.object")
            outcome = compile_standard_json(
                sources, path, cwd=root,
                base_path=str(root) if base_path else "",
                include_paths=includes if include_path else [],
                allow_paths=allowed,
                # Canonical mode points each prefix at the source the compiler
                # already has; inlining mode has no remapping left to apply.
                remappings=canonical_remaps if canonical else [],
                optimizer=optimizer, optimizer_runs=optimizer_runs,
                via_ir=via_ir,
                evm_version=evm_version, outputs=outputs,
                bytecode_hash=bytecode_hash, cbor_metadata=cbor_metadata,
                revert_strings=revert_strings,
                timeout=timeout, runner=runner,
            )
            if outcome.status != "OK":
                reason = outcome.reason
                if unresolved:
                    reason += "; unresolved imports: " + ", ".join(unresolved[:5])
                return SourceCompile("INCOMPLETE", tool=tool, reason=reason,
                                     artifacts=outcome.artifacts,
                                     output=outcome.output)
            return SourceCompile("OK", tool=tool, artifacts=outcome.artifacts,
                                 reason=f"compiled {len(outcome.artifacts)} contract(s) with {tool}",
                                 compiler_version=version_text)
    finally:
        shutil.rmtree(root, ignore_errors=True)

def recompile_runtime(
    files: dict[str, str],
    compiler: str,
    deployed_runtime: bytes,
    *,
    timeout: int = 180,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    optimizer: Optional[bool] = None,
    optimizer_runs: Optional[int] = None,
    evm_version: str = "",
) -> bytes:
    """Compile and return the runtime that best matches ``deployed_runtime``.

    Raises ``RuntimeError`` with the compiler's own reason when no artifact was
    produced. A mismatch is returned (the largest runtime) so the caller's
    comparison can report it rather than treating the build as clean.
    """
    outcome = compile_sources(files, compiler=compiler, timeout=timeout, runner=runner,
                              include_paths=include_paths, remappings=remappings,
                              optimizer=optimizer, optimizer_runs=optimizer_runs,
                              evm_version=evm_version)
    if not outcome.ok:
        raise RuntimeError(outcome.reason or outcome.status)
    runtimes = outcome.runtimes()
    if not runtimes:
        raise RuntimeError("the compiler produced no runtime bytecode")
    for code in runtimes.values():
        if _matches(code, deployed_runtime):
            return code
    return max(runtimes.values(), key=len)


def default_recompiler(
    deployed_runtime: bytes,
    *,
    timeout: int = 180,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    optimizer: Optional[bool] = None,
    optimizer_runs: Optional[int] = None,
    evm_version: str = "",
) -> Callable[[dict[str, str], str], bytes]:
    """A recompiler callable suitable for ``build_verified_model``.

    ``include_paths``/``remappings`` let a verified bundle whose imports live
    outside its own files (OpenZeppelin, LayerZero) resolve them; ``optimizer``/
    ``optimizer_runs``/``evm_version`` reproduce the settings the deployment was
    built with, so an optimized deployment is not compared against an
    unoptimized build.
    """
    include_paths = tuple(include_paths)
    remappings = tuple(remappings)

    def _recompile(files: dict[str, str], compiler: str) -> bytes:
        return recompile_runtime(files, compiler, deployed_runtime,
                                 timeout=timeout, runner=runner,
                                 include_paths=include_paths, remappings=remappings,
                                 optimizer=optimizer, optimizer_runs=optimizer_runs,
                                 evm_version=evm_version)
    return _recompile
