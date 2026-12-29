"""A contract's own solc standard-JSON build input, compiled verbatim.

A Hardhat project publishes, beside each deployment artifact, the exact input
the deployment was built from (``solcInputs/<solcInputHash>.json``): every source
the build read, at the path its own imports name, plus the settings that change
bytecode. That is the strongest binding evidence there is -- stronger than a
verified-source bundle, which records the source but often not the settings, and
stronger than a project checkout, which may have moved since.

Measured on Across's Optimism SpokePool (2026-12-29): the shipped input
recompiles to the deployed runtime **byte-for-byte** (21,708 bytes, identical
SHA-256) in nine seconds, while ``deployment check`` reported ``STALE_SOURCE``
because it recompiled the Sourcify bundle with guessed settings. This module is
the reader that turns that input into the sources and settings the existing
binding path already knows how to use; it adds no compile of its own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

__all__ = ["SolcInput", "SolcInputError", "find_solc_input", "load_solc_input"]


class SolcInputError(ValueError):
    """The file is not a usable solc standard-JSON input."""


def _sources(payload: dict[str, Any]) -> dict[str, str]:
    raw = payload.get("sources")
    if not isinstance(raw, dict) or not raw:
        raise SolcInputError("the input names no sources")
    out: dict[str, str] = {}
    for path, body in raw.items():
        if not isinstance(body, dict):
            raise SolcInputError(f"source {path!r} is not an object")
        content = body.get("content")
        if not isinstance(content, str):
            # A ``urls`` source is fetched by the compiler, which is a network
            # read this path does not perform; refusing is the honest answer.
            raise SolcInputError(
                f"source {path!r} carries no inline content (urls are not read)")
        out[str(path)] = content
    return out


@dataclass(frozen=True)
class SolcInput:
    """One contract's build input, as published beside its artifact."""

    path: str
    sources: dict[str, str]
    settings: dict[str, Any]
    compiler_version: str = ""
    address: str = ""
    component: str = ""

    @property
    def language(self) -> str:
        return "Solidity"

    @property
    def remappings(self) -> tuple[str, ...]:
        return tuple(str(r) for r in (self.settings.get("remappings") or ()))

    def compile_settings(self) -> dict[str, Any]:
        """The settings the binding path takes (``optimizer``, ``via_ir``, ...)."""
        settings = dict(self.settings or {})
        out: dict[str, Any] = {}
        optimizer = settings.get("optimizer")
        if isinstance(optimizer, dict):
            if "enabled" in optimizer:
                out["optimizer"] = bool(optimizer["enabled"])
            if "runs" in optimizer:
                out["optimizer_runs"] = int(optimizer["runs"])
        elif isinstance(optimizer, bool):
            out["optimizer"] = optimizer
        if "viaIR" in settings:
            out["via_ir"] = bool(settings["viaIR"])
        if settings.get("evmVersion"):
            out["evm_version"] = str(settings["evmVersion"])
        debug = settings.get("debug")
        if isinstance(debug, dict) and debug.get("revertStrings"):
            out["revert_strings"] = str(debug["revertStrings"])
        metadata = settings.get("metadata")
        if isinstance(metadata, dict):
            # solc spells it ``appendCBOR``; foundry calls it ``cbor_metadata``.
            if "appendCBOR" in metadata:
                out["cbor_metadata"] = bool(metadata["appendCBOR"])
            if metadata.get("bytecodeHash"):
                out["bytecode_hash"] = str(metadata["bytecodeHash"])
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sources": len(self.sources),
            "compiler_version": self.compiler_version,
            "address": self.address,
            "component": self.component,
            "settings": self.compile_settings(),
            "remappings": list(self.remappings),
        }


def load_solc_input(path: str | Path, *, compiler_version: str = "",
                    address: str = "", component: str = "") -> SolcInput:
    """Read a solc standard-JSON input, refusing anything it cannot compile.

    ``compiler_version`` is not part of the input (solc is chosen by the
    caller); a caller that read it from the artifact's metadata passes it here so
    the recompile uses the build's own compiler.
    """
    source = Path(path).expanduser()
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SolcInputError(f"cannot read {source}: {exc}") from exc
    except ValueError as exc:
        raise SolcInputError(f"{source} is not JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise SolcInputError(f"{source} is not a JSON object")
    if str(payload.get("language") or "Solidity") != "Solidity":
        raise SolcInputError(
            f"{source} is a {payload.get('language')} input, not Solidity")
    settings = payload.get("settings")
    if not isinstance(settings, dict):
        raise SolcInputError(f"{source} carries no settings block")
    return SolcInput(
        path=str(source.resolve()),
        sources=_sources(payload),
        settings=settings,
        compiler_version=compiler_version,
        address=address,
        component=component,
    )


def _artifact_version(artifact: dict[str, Any]) -> str:
    metadata = artifact.get("metadata")
    if isinstance(metadata, str):
        try:
            metadata = json.loads(metadata)
        except ValueError:
            metadata = {}
    if not isinstance(metadata, dict):
        return ""
    compiler = metadata.get("compiler")
    if isinstance(compiler, dict):
        return str(compiler.get("version") or "")
    return ""


def find_solc_input(root: str | Path, *, component: str = "",
                    address: str = "") -> tuple[Optional[SolcInput], str]:
    """Find the build input published beside a deployment artifact.

    ``component`` matches the artifact's file stem or its ``contractName``;
    ``address`` matches the artifact's ``address``. With neither, a tree that
    publishes exactly one input answers; several is ambiguous and refused, never
    guessed.
    """
    base = Path(root).expanduser()
    if not base.is_dir():
        return None, f"{base} is not a directory"
    artifacts: list[Path] = []
    for deployments in sorted(base.glob("deployments")):
        artifacts.extend(sorted(deployments.glob("*/*.json")))
    artifacts.extend(sorted(base.glob("artifacts/**/*.json")))
    if address:
        wanted = address.lower()
    else:
        wanted = ""
    found: list[SolcInput] = []
    for artifact_path in artifacts:
        if artifact_path.name.startswith("."):
            continue
        try:
            artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(artifact, dict):
            continue
        digest = str(artifact.get("solcInputHash") or "")
        if not digest:
            continue
        candidate = artifact_path.parent / "solcInputs" / f"{digest}.json"
        if not candidate.is_file():
            continue
        name = str(artifact.get("contractName") or artifact_path.stem)
        if component and name != component and artifact_path.stem != component:
            continue
        if wanted and str(artifact.get("address") or "").lower() != wanted:
            continue
        try:
            loaded = load_solc_input(
                candidate, compiler_version=_artifact_version(artifact),
                address=str(artifact.get("address") or ""), component=name)
        except SolcInputError:
            continue
        found.append(loaded)
    if len(found) == 1:
        return found[0], ""
    if not found:
        return None, ("no deployments/*/<artifact>.json with a resolvable "
                      "solcInputHash was found")
    return None, (f"{len(found)} build inputs match; name --component or "
                  "--address to choose one")
