"""The contract a tree's own deployment configuration actually deploys.

Nothing in the Solidity source says which contract a program deployed: a
protocol ships a base class, a library, a mock and the real entry point, and a
model spent on the wrong one is spent for nothing. The deployment configuration
*does* say -- a Foundry broadcast record, a Foundry script's ``new X(...)``, a
Hardhat ignition module's ``m.contract("X")`` or a ``deployments/`` directory --
so it is read here and reported with the file and line it came from.

A name found this way is a **lead about which contract to model**, never a
finding, and it never overrides ``--contract``. An unreadable configuration is
an empty list with the reason, never a guess: a tree with no deployment
configuration says so instead of inventing a target.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

#: Where a name was read from, in confidence order. A broadcast record is what
#: actually ran; a script is what would run; a ``deployments/`` file is a record
#: of a past run whose content is the name itself.
SOURCES = ("broadcast", "foundry-script", "hardhat-ignition", "hardhat-script",
           "hardhat-deploy")

_FOUNDRY_NEW = re.compile(r"\bnew\s+([A-Z][A-Za-z0-9_]*)\s*\(")
_FOUNDRY_DEPLOY_CODE = re.compile(r"\bdeployCode\s*\(\s*[\"']([A-Za-z0-9_]+)")
_FOUNDRY_DEPLOY_LABEL = re.compile(
    r"\bdeploy\s*\(\s*[\"'][^\"']*[\"']\s*,\s*type\s*\(\s*([A-Z][A-Za-z0-9_]*)\s*\)")
_IGNITION_CONTRACT = re.compile(
    r"\b(?:m|module)\s*\.\s*(?:contract|contractAt)\s*\(\s*[\"']([A-Za-z0-9_]+)")
_HARDHAT_FACTORY = re.compile(
    r"\bgetContractFactory\s*\(\s*[\"']([A-Za-z0-9_]+)[\"']")
#: A proxy deployment names the implementation in its constructor argument, and
#: the implementation is the contract to model, not the proxy.
_PROXY_NAMES = frozenset({"ERC1967Proxy", "TransparentUpgradeableProxy",
                          "UUPSProxy", "ProxyAdmin", "BeaconProxy"})


@dataclass(frozen=True)
class DeployedName:
    """One contract name the tree's configuration deploys."""

    name: str
    source: str
    path: str
    line: int = 0
    #: The proxy a name was deployed behind, when the configuration says so.
    proxy: str = ""

    def to_dict(self) -> dict:
        out = {"name": self.name, "source": self.source, "path": self.path,
               "line": self.line}
        if self.proxy:
            out["proxy"] = self.proxy
        return out


@dataclass
class DeploymentConfig:
    """What the tree says it deploys, and what it could not be read."""

    names: list[DeployedName] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return bool(self.names)

    def ranked(self) -> list[str]:
        """The names, most-authoritative source first, de-duplicated."""
        seen: dict[str, DeployedName] = {}
        for entry in self.names:
            if entry.name in _PROXY_NAMES:
                continue
            if entry.name not in seen:
                seen[entry.name] = entry
        return [entry.name for entry in
                sorted(seen.values(), key=lambda e: SOURCES.index(e.source))]

    def to_dict(self) -> dict:
        return {"names": [n.to_dict() for n in self.names],
                "gaps": list(self.gaps), "found": self.found,
                "ranked": self.ranked()}


def _iter_files(root: Path, suffixes: tuple[str, ...],
                limit: int) -> Iterable[Path]:
    """Every file under ``root`` with one of ``suffixes``, bounded and pruned."""
    skip = {"node_modules", "out", "cache", "artifacts", ".git", "lib",
            "vendor", "build", "typechain-types"}
    count = 0
    for path in sorted(root.rglob("*")):
        if count >= limit:
            return
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if any(part in skip for part in path.relative_to(root).parts[:-1]):
            continue
        count += 1
        yield path


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _from_broadcast(root: Path, config: DeploymentConfig) -> None:
    """Foundry's own record of what it deployed, per script and chain."""
    for path in _iter_files(root, (".json",), 400):
        if "broadcast" not in path.relative_to(root).parts:
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8",
                                                errors="replace"))
        except (OSError, ValueError) as exc:
            config.gaps.append(f"{path.relative_to(root)}: {exc}")
            continue
        rel = path.relative_to(root).as_posix()
        for tx in payload.get("transactions") or ():
            if not isinstance(tx, dict):
                continue
            name = str(tx.get("contractName") or "")
            if not name or tx.get("transactionType", "CREATE") != "CREATE":
                continue
            config.names.append(DeployedName(name, "broadcast", rel))


def _from_solidity_scripts(root: Path, config: DeploymentConfig) -> None:
    for path in _iter_files(root, (".sol",), 600):
        rel = path.relative_to(root).as_posix()
        if not rel.startswith(("script/", "scripts/")) and "/script/" not in rel:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            config.gaps.append(f"{rel}: {exc}")
            continue
        proxies = {m.group(1) for m in _FOUNDRY_NEW.finditer(text)
                   if m.group(1) in _PROXY_NAMES}
        for pattern in (_FOUNDRY_NEW, _FOUNDRY_DEPLOY_CODE,
                        _FOUNDRY_DEPLOY_LABEL):
            for match in pattern.finditer(text):
                name = match.group(1)
                if name in _PROXY_NAMES:
                    continue
                config.names.append(DeployedName(
                    name, "foundry-script", rel, _line_of(text, match.start()),
                    proxy=next(iter(sorted(proxies)), "")))


def _from_hardhat(root: Path, config: DeploymentConfig) -> None:
    for path in _iter_files(root, (".ts", ".js", ".mjs", ".cjs"), 600):
        rel = path.relative_to(root).as_posix()
        parts = rel.split("/")
        ignition = "ignition" in parts
        deploy_script = (any(part in {"scripts", "deploy", "deployments"}
                             for part in parts[:-1])
                         and path.stem.lower().startswith(("deploy", "ignition")))
        if not (ignition or deploy_script):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            config.gaps.append(f"{rel}: {exc}")
            continue
        if ignition:
            for match in _IGNITION_CONTRACT.finditer(text):
                config.names.append(DeployedName(
                    match.group(1), "hardhat-ignition", rel,
                    _line_of(text, match.start())))
        for match in _HARDHAT_FACTORY.finditer(text):
            config.names.append(DeployedName(
                match.group(1), "hardhat-script", rel,
                _line_of(text, match.start())))


def _from_deployments_dir(root: Path, config: DeploymentConfig) -> None:
    """``hardhat-deploy`` keeps one JSON per deployed contract, named for it."""
    for path in _iter_files(root, (".json",), 400):
        parts = path.relative_to(root).parts
        if "deployments" not in parts:
            continue
        stem = path.stem
        if not stem or stem.startswith((".", "solc-")) or stem == "solcInputs":
            continue
        if not re.fullmatch(r"[A-Z][A-Za-z0-9_]*", stem):
            continue
        config.names.append(DeployedName(
            stem, "hardhat-deploy", path.relative_to(root).as_posix()))


def read_deployment_config(root: str | Path) -> DeploymentConfig:
    """Every contract name the tree's deployment configuration deploys."""
    base = Path(root).expanduser().resolve()
    config = DeploymentConfig()
    if not base.is_dir():
        config.gaps.append(f"{base}: not a directory")
        return config
    _from_broadcast(base, config)
    _from_solidity_scripts(base, config)
    _from_hardhat(base, config)
    _from_deployments_dir(base, config)
    if not config.names:
        config.gaps.append(
            "no deployment configuration found (broadcast/, script/, "
            "ignition/, a deploy script, or deployments/); the target contract "
            "is the operator's `--contract`")
    return config


def selection_hint(root: str | Path, candidates: Iterable[str]) -> dict[str, Any]:
    """Which of ``candidates`` the configuration deploys, and which it does not.

    ``chosen`` is the first ranked name that is also a recovered contract, so a
    base class the tree declares is never chosen over the implementation the
    configuration deploys. An empty configuration returns ``found: False`` with
    the gap -- never a guess.
    """
    config = read_deployment_config(root)
    available = set(candidates)
    ranked = config.ranked()
    chosen = next((name for name in ranked if name in available), "")
    return {
        "found": config.found,
        "chosen": chosen,
        "deployed": [name for name in ranked if name in available],
        "undeclared": [name for name in ranked if name not in available],
        "evidence": [n.to_dict() for n in config.names if n.name == chosen][:3],
        "gaps": list(config.gaps),
    }
