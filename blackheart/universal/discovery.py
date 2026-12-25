"""Technology discovery: what a target actually is, before any engine runs.

The doctrine forbids guessing the stack from a README or a file extension. This
module answers the operational question a mission starts with -- *what am I about
to research, and what does that require?* -- from four independent kinds of
evidence, each reported with where it came from:

* **source extensions and production files** (from
  :func:`blackheart.toolchain.detect.detect_stack`, which already refuses to call
  an extension-only language confirmed),
* **build manifests** (``foundry.toml``, ``Cargo.toml``, ``Move.toml``,
  ``Scarb.toml``, ``go.mod``, ``package.json`` ...) -- the evidence that turns a
  guess into a fact,
* **content signals** in production source (an Anchor ``#[program]``, a Cosmos
  ``MsgServer``, a Starknet ``#[starknet::contract]``), and
* **the ecosystem descriptors** (:mod:`blackheart.universal.ecosystems`), which
  supply the VM, storage model, account model, crypto, proxy shapes and the local
  runtimes that can execute the environment for real.

The output is a :class:`TechnologyReport` that names, explicitly:

* what is **known** (with evidence),
* what is **unconfirmed** (extension-only),
* what is **unknown** (an unplaced extension, or an ecosystem no descriptor
  claims) -- never coerced into the nearest familiar environment, and
* the **tool requirements** the environment implies, each checked against the
  host so a later stage can provision exactly the missing ones.

It does not run a compiler, install anything, or decide a finding. It is the map;
:mod:`blackheart.universal.toolchain` and :mod:`blackheart.universal.adapters`
act on it.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from ..toolchain.detect import StackReport, detect_stack
from .ecosystems import EcosystemMatch, EcosystemRegistry, default_registry

__all__ = ["TechnologyReport", "ToolRequirement", "discover_technology"]

_SKIP_DIRS = frozenset({
    "node_modules", ".git", "target", "build", "dist", "out", "cache", "vendor",
    "dependencies", "lib", "test", "tests", "script", "scripts", "mock", "mocks",
    "snapshots", "dev", "__pycache__", ".venv", "venv", "corpus",
})
_MAX_MANIFEST_BYTES = 400_000

#: Manifest -> (build system, compiler/runtime the manifest implies). This is a
#: *dictionary of file names*, not a list of supported ecosystems: an unknown
#: manifest simply yields no build system and is reported as such.
_BUILD_SYSTEMS: dict[str, tuple[str, str]] = {
    "foundry.toml": ("Foundry", "forge / solc"),
    "hardhat.config.ts": ("Hardhat", "solc"),
    "hardhat.config.js": ("Hardhat", "solc"),
    "truffle-config.js": ("Truffle", "solc"),
    "brownie-config.yaml": ("Brownie", "solc / vyper"),
    "ape-config.yaml": ("Ape", "solc / vyper"),
    "vyproject.toml": ("Vyper project", "vyper"),
    "Anchor.toml": ("Anchor", "cargo / rustc"),
    "Cargo.toml": ("Cargo", "cargo / rustc"),
    "Move.toml": ("Move", "aptos / move-cli"),
    "Scarb.toml": ("Scarb", "scarb"),
    "go.mod": ("Go modules", "go"),
    "package.json": ("npm", "node / npm"),
    "pyproject.toml": ("Python (PEP 517)", "python3"),
    "CMakeLists.txt": ("CMake", "cc / c++"),
    "pom.xml": ("Maven", "javac"),
    "build.gradle": ("Gradle", "javac"),
}

#: A dependency name (as it appears in a manifest) -> the security-relevant
#: capability it implies. Used to *report* dependencies, never to assume them.
_CRYPTO_HINTS: dict[str, str] = {
    "secp256k1": "secp256k1 ECDSA", "ecdsa": "ECDSA",
    "ed25519": "ed25519", "curve25519-dalek": "curve25519",
    "sha2": "sha256", "sha3": "keccak/sha3", "keccak": "keccak256",
    "blake2": "blake2", "poseidon": "poseidon", "pedersen": "pedersen",
    "starknet-crypto": "stark curve", "ark-bn254": "bn254 pairing",
    "solana-program": "solana runtime", "anchor-lang": "anchor framework",
    "cosmwasm-std": "cosmwasm", "near-sdk": "near sdk",
    "soroban-sdk": "soroban", "sp-core": "substrate primitives",
    "frame-support": "substrate frame", "ethers": "ethereum js",
    "viem": "ethereum js", "wagmi": "ethereum react",
}

#: Import/library names that indicate an external protocol the target composes.
_PROTOCOL_HINTS: dict[str, str] = {
    "openzeppelin": "OpenZeppelin contracts",
    "solmate": "Solmate", "solady": "Solady",
    "uniswap": "Uniswap", "aave": "Aave", "compound": "Compound",
    "chainlink": "Chainlink oracles", "wormhole": "Wormhole",
    "layerzero": "LayerZero", "axelar": "Axelar",
    "hyperlane": "Hyperlane", "stargate": "Stargate",
    "safe": "Safe (Gnosis) multisig", "erc4626": "ERC-4626 vault",
}

_PROXY_SIGNALS: tuple[tuple[str, str], ...] = (
    (r"org\.zeppelinos\.proxy\.implementation", "ZeppelinOS legacy proxy"),
    (r"0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
     "EIP-1967 implementation slot"),
    (r"0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
     "EIP-1967 admin slot"),
    (r"upgradeToAndCall|_authorizeUpgrade", "UUPS upgrade"),
    (r"delegatecall\s*\(", "delegatecall-based proxy"),
    (r"set_code|apply_authorized_upgrade", "runtime upgrade"),
    (r"replace_class|library_call", "Cairo class replacement"),
    (r"update_current_contract_wasm", "Soroban wasm upgrade"),
)


@dataclass(frozen=True)
class ToolRequirement:
    """One capability the environment implies, and whether the host has it."""

    name: str
    purpose: str
    kind: str            # local-env | analyser | compiler | runtime | sdk
    available: bool = False
    path: str = ""
    source: str = ""     # toolchain-resolver | ecosystem-descriptor | build-manifest
    #: A runtime the environment cannot execute without, versus a recommended
    #: analyser. Only a required tool makes the environment non-executable.
    required: bool = True

    def to_dict(self) -> dict:
        return {"name": self.name, "purpose": self.purpose, "kind": self.kind,
                "available": self.available, "path": self.path, "source": self.source,
                "required": self.required}


@dataclass
class TechnologyReport:
    root: str
    ecosystem: str = "unknown"
    ecosystem_label: str = ""
    ecosystem_confirmed: bool = False
    kind: str = ""
    vm: str = ""
    languages: list[str] = field(default_factory=list)
    confirmed: list[str] = field(default_factory=list)
    unconfirmed: list[str] = field(default_factory=list)
    production_files: dict[str, int] = field(default_factory=dict)
    build_systems: list[str] = field(default_factory=list)
    compilers: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    runtime_model: str = ""
    storage_model: str = ""
    account_model: str = ""
    crypto: list[str] = field(default_factory=list)
    cross_chain: list[str] = field(default_factory=list)
    proxies: list[str] = field(default_factory=list)
    external_protocols: list[str] = field(default_factory=list)
    requirements: list[ToolRequirement] = field(default_factory=list)
    #: The tools the matched descriptor itself names (its local runtimes and its
    #: recommended analysers). A registry tool outside this set is reported but
    #: not required, so an Aptos tree is not gated on the Sui CLI.
    ecosystem_tools: list[str] = field(default_factory=list)
    matches: list[dict] = field(default_factory=list)
    unplaced_extensions: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    uncertainties: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ #

    @property
    def missing_requirements(self) -> list[ToolRequirement]:
        return [r for r in self.requirements if not r.available]

    @property
    def known(self) -> bool:
        """A named ecosystem with evidence stronger than a file extension."""
        return self.ecosystem != "unknown" and self.ecosystem_confirmed

    def to_dict(self) -> dict:
        return {
            "root": self.root, "ecosystem": self.ecosystem,
            "ecosystem_label": self.ecosystem_label, "kind": self.kind,
            "ecosystem_confirmed": self.ecosystem_confirmed,
            "vm": self.vm, "languages": list(self.languages),
            "confirmed": list(self.confirmed), "unconfirmed": list(self.unconfirmed),
            "production_files": dict(self.production_files),
            "build_systems": list(self.build_systems),
            "compilers": list(self.compilers), "frameworks": list(self.frameworks),
            "runtime_model": self.runtime_model, "storage_model": self.storage_model,
            "account_model": self.account_model, "crypto": list(self.crypto),
            "cross_chain": list(self.cross_chain), "proxies": list(self.proxies),
            "external_protocols": list(self.external_protocols),
            "requirements": [r.to_dict() for r in self.requirements],
            "ecosystem_tools": list(self.ecosystem_tools),
            "missing_requirements": [r.name for r in self.missing_requirements],
            "matches": list(self.matches),
            "unplaced_extensions": list(self.unplaced_extensions),
            "known": self.known,
            "limitations": list(self.limitations),
            "uncertainties": list(self.uncertainties),
        }

    def render(self) -> str:
        lines = [
            f"technology: {self.ecosystem_label or 'UNKNOWN'} ({self.ecosystem})"
            + ("" if self.ecosystem_confirmed else " [unconfirmed]"),
            f"  vm: {self.vm or 'unknown'}",
            f"  languages: {', '.join(self.confirmed) or 'none confirmed'}"
            + (f" | unconfirmed: {', '.join(self.unconfirmed)}" if self.unconfirmed else ""),
            f"  build: {', '.join(self.build_systems) or 'none detected'}"
            f"  compilers: {', '.join(self.compilers) or 'none'}",
            f"  storage: {self.storage_model or 'unknown'}",
            f"  accounts: {self.account_model or 'unknown'}",
        ]
        if self.crypto:
            lines.append(f"  crypto: {', '.join(self.crypto)}")
        if self.proxies:
            lines.append(f"  proxy: {', '.join(self.proxies)}")
        if self.external_protocols:
            lines.append(f"  protocols: {', '.join(self.external_protocols)}")
        present = [r.name for r in self.requirements if r.available]
        missing = [r.name for r in self.requirements if not r.available]
        lines.append(f"  tools present: {', '.join(present) or 'none'}")
        lines.append(f"  tools missing: {', '.join(missing) or 'none'}")
        if self.unplaced_extensions:
            lines.append("  unplaced extensions: " + ", ".join(self.unplaced_extensions))
        for note in self.uncertainties:
            lines.append(f"  uncertainty: {note}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #

def _tool_available(name: str) -> tuple[bool, str]:
    from ..engines.solidity.base import resolve_tool
    found = resolve_tool(name)
    if found is None:
        return False, ""
    return True, str(found)


def _manifest_texts(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            if name not in _BUILD_SYSTEMS and not name.endswith(".lock"):
                continue
            path = Path(dirpath) / name
            try:
                out[str(path.relative_to(root))] = path.read_text(
                    encoding="utf-8", errors="replace")[:_MAX_MANIFEST_BYTES]
            except OSError:
                continue
    return out


def _source_imports(root: Path, extensions: Iterable[str]) -> list[str]:
    exts = set(extensions)
    found: list[str] = []
    seen: set[str] = set()
    import_re = re.compile(
        r"""(?:import\s+(?:[^;]*?\bfrom\s+)?["']([^"']+)["']"""
        r"""|^\s*use\s+([\w:]+)"""
        r"""|^\s*#include\s*[<"]([^>"]+)[>"])""",
        re.MULTILINE,
    )
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            if Path(name).suffix.lower() not in exts:
                continue
            path = Path(dirpath) / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")[:200_000]
            except OSError:
                continue
            for m in import_re.finditer(text):
                token = next((g for g in m.groups() if g), "")
                low = token.lower()
                for key, label in _PROTOCOL_HINTS.items():
                    if key in low and label not in seen:
                        seen.add(label)
                        found.append(label)
    return found


def _scan_proxies(root: Path, extensions: Iterable[str]) -> list[str]:
    exts = set(extensions)
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            if Path(name).suffix.lower() not in exts:
                continue
            try:
                text = (Path(dirpath) / name).read_text(encoding="utf-8", errors="replace")[:200_000]
            except OSError:
                continue
            for pattern, label in _PROXY_SIGNALS:
                if label not in found and re.search(pattern, text):
                    found.append(label)
    return found


def _dedupe(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        key = v.lower()
        if v and key not in seen:
            seen.add(key)
            out.append(v)
    return out


def discover_technology(root: str | os.PathLike[str], *,
                        registry: Optional[EcosystemRegistry] = None,
                        stack: Optional[StackReport] = None) -> TechnologyReport:
    """Build the technology report for one tree. Never guesses; names gaps."""
    root_path = Path(root).expanduser()
    reg = registry or default_registry()
    stack = stack or detect_stack(root_path)
    matches: list[EcosystemMatch] = reg.detect(root_path)

    report = TechnologyReport(root=str(root_path))

    # --- stack (languages, confirmation, production census) ------------ #
    report.languages = [e.language for e in stack.languages]
    report.confirmed = stack.confirmed_languages
    report.unconfirmed = stack.unconfirmed_languages
    report.production_files = {e.language: e.production_files
                               for e in stack.languages if e.production_files}
    report.limitations.extend(stack.limitations())

    # --- ecosystem ----------------------------------------------------- #
    claimed: set[str] = set()
    for m in matches:
        claimed.update(m.descriptor.extensions)
    from .ecosystems import _walk as _eco_walk
    files, _ = _eco_walk(root_path)
    report.unplaced_extensions = sorted(
        {p.suffix.lower() for p in files if p.suffix} - claimed)
    matches.sort(key=lambda m: (not m.strong, -m.score, m.descriptor.name))
    report.matches = [m.to_dict() for m in matches]

    if matches:
        primary = matches[0]
        d = primary.descriptor
        report.ecosystem, report.ecosystem_label = d.name, d.label
        report.ecosystem_confirmed = bool(primary.strong or report.confirmed)
        report.kind, report.vm = d.kind, d.vm
        report.runtime_model = d.vm
        report.storage_model, report.account_model = d.storage_model, d.account_model
        report.crypto = list(d.crypto)
        report.cross_chain = list(d.cross_chain)
        report.proxies = list(d.proxy)
        report.limitations.extend(d.limitations)
        report.ecosystem_tools = sorted({t.casefold()
                                         for t in list(d.local_env) + list(d.tools)})
        if d.origin != "package":
            report.uncertainties.append(
                f"ecosystem '{d.name}' comes from an operator descriptor "
                f"({d.origin}); its claims are not part of the shipped registry")
        if not report.ecosystem_confirmed:
            report.uncertainties.append(
                f"ecosystem '{d.name}' matched only by file extension; no build "
                f"manifest or content signal confirms it, so it is a hypothesis")
        if len(matches) > 1 and matches[0].score == matches[1].score:
            report.uncertainties.append(
                "two ecosystems scored equally ("
                + ", ".join(m.descriptor.name for m in matches[:2])
                + "); the primary is chosen by name, and the surface is read "
                  "generically")
    else:
        report.uncertainties.append(
            "no ecosystem descriptor matched this tree; it is UNKNOWN, and only "
            "the generic scanner and language readers can act on it")
        report.limitations.append(
            "an unknown ecosystem cannot be executed or modelled by a verified "
            "engine; acquisition must start from a descriptor an operator or a "
            "documented interface supplies")

    # --- build systems and compilers ----------------------------------- #
    manifests = _manifest_texts(root_path)
    names = {Path(p).name for p in manifests}
    for manifest, (system, compiler) in _BUILD_SYSTEMS.items():
        if manifest in names:
            report.build_systems.append(system)
            report.compilers.append(compiler)
    report.build_systems = _dedupe(report.build_systems)
    report.compilers = _dedupe(report.compilers)
    if not report.build_systems and report.confirmed:
        report.uncertainties.append(
            "no recognised build manifest; the language is confirmed only by "
            "extension and dependency declarations")

    # --- frameworks and crypto/protocol dependencies ------------------- #
    dep_text = "\n".join(manifests.values()).lower()
    for token, label in _CRYPTO_HINTS.items():
        if token in dep_text:
            report.crypto.append(label)
            report.frameworks.append(label)
    for token, label in _PROTOCOL_HINTS.items():
        if token in dep_text:
            report.external_protocols.append(label)
    source_exts = {e for d in (m.descriptor for m in matches) for e in d.extensions}
    if source_exts:
        report.external_protocols.extend(_source_imports(root_path, source_exts))
        report.proxies.extend(_scan_proxies(root_path, source_exts))
    report.crypto = _dedupe(report.crypto)
    report.frameworks = _dedupe(report.frameworks)
    report.external_protocols = _dedupe(report.external_protocols)
    report.proxies = _dedupe(report.proxies)
    if not report.crypto:
        report.uncertainties.append("no cryptographic dependency was identified from manifests")

    # --- local runtimes and tools (checked on this host) --------------- #
    reqs: list[ToolRequirement] = []
    # Only the ecosystems this tree actually *is* contribute requirements. A
    # sibling variant of the same kind (Sui Move beside Aptos Move) must not
    # make an Aptos tree require the Sui CLI, so a secondary match counts only
    # when its *kind* differs -- a contract tree beside a web frontend, say.
    primary_match = matches[0] if matches else None
    req_matches: list = []
    if primary_match is not None:
        req_matches = [primary_match] + [
            m for m in matches
            if m is not primary_match and m.strong
            and m.descriptor.kind != primary_match.descriptor.kind]
    for match in req_matches:
        for tool in match.descriptor.local_env:
            ok, path = _tool_available(tool)
            reqs.append(ToolRequirement(tool, "local execution environment",
                                        "local-env", ok, path,
                                        "ecosystem-descriptor", required=True))
        for tool in match.descriptor.tools:
            ok, path = _tool_available(tool)
            reqs.append(ToolRequirement(tool, "environment analysis tool",
                                        "analyser", ok, path,
                                        "ecosystem-descriptor", required=False))
    for manifest, (system, compiler) in _BUILD_SYSTEMS.items():
        if manifest in names:
            for tool in re.split(r"\s*/\s*", compiler):
                if not tool:
                    continue
                ok, path = _tool_available(tool)
                reqs.append(ToolRequirement(tool, f"compiler for {system}", "compiler",
                                            ok, path, "build-manifest"))
    # Deduplicate by name, keeping the first (a tool may be both env and analyser).
    by_name: dict[str, ToolRequirement] = {}
    for r in reqs:
        cur = by_name.get(r.name)
        if cur is None:
            by_name[r.name] = r
        elif r.available and not cur.available:
            by_name[r.name] = r
    report.requirements = list(by_name.values())

    # A language with no verified toolchain is a named limitation, not silence.
    if report.confirmed and report.ecosystem != "unknown" and not any(
            r.available for r in report.requirements):
        report.limitations.append(
            "none of the environment's tools is present on this host; the run "
            "can read and model the source but cannot execute it until the "
            "toolchain is provisioned")
    return report
