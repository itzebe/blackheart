"""Which chain runtimes this host can actually execute, and what it would take.

The universal layer can model ten ecosystems, and a *model* is not an execution.
This module is the honest middle: for every chain it knows, it states the runtime
BLACKHEART would execute in a control replay, whether that runtime is present and
**answers as a non-interactive program** (a CLI that prompts for input hangs an
unattended run, and `pip install toncli` did exactly that), and the exact command
that would install it.

Three rules keep it truthful:

* a runtime is ``READY`` only when its probe exits 0 within the timeout; a binary
  on ``PATH`` that prompts, crashes, or times out is ``UNUSABLE`` with the reason;
* installation goes through the repository's own pinned recipes
  (``toolchain.ensure``) or the operator's accepted overlay -- never a shell pipe
  invented here;
* a chain with no replay implementation says so by name (``NO_REPLAY``), so an
  absent runtime is never mistaken for a passing control.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..models import utcnow

__all__ = ["RUNTIMES", "RuntimeStatus", "runtime_status", "install_runtime",
           "replay_support"]


@dataclass(frozen=True)
class RuntimeSpec:
    """One chain's local execution runtime."""

    chain: str
    tool: str
    probe: tuple[str, ...]
    #: The module that replays a witness on this chain, when one exists.
    replay: str = ""
    #: Documentation for the runtime, so an operator is never guessing.
    docs: str = ""
    note: str = ""


#: The runtimes the layer would use, per chain. The probe is what decides use.
RUNTIMES: dict[str, RuntimeSpec] = {
    "evm": RuntimeSpec(
        chain="evm", tool="forge", probe=("forge", "--version"),
        replay="blackheart.pocgen / blackheart.repro (forge test)",
        docs="https://book.getfoundry.sh/",
        note="Foundry: source-level PoC and fork execution"),
    "move-aptos": RuntimeSpec(
        chain="move-aptos", tool="aptos", probe=("aptos", "--version"),
        replay="blackheart.repro.move (aptos move test)",
        docs="https://aptos.dev/tools/aptos-cli/",
        note="Aptos CLI: compiles and runs a Move package's tests"),
    "move-sui": RuntimeSpec(
        chain="move-sui", tool="sui", probe=("sui", "--version"),
        replay="blackheart.repro.move (sui move test)",
        docs="https://docs.sui.io/guides/developer/getting-started/sui-install"),
    "starknet-cairo": RuntimeSpec(
        chain="starknet-cairo", tool="scarb", probe=("scarb", "--version"),
        replay="blackheart.repro.cairo (scarb cairo-test)",
        docs="https://docs.swmansion.com/scarb/",
        note="Scarb: compiles and runs a Cairo package's tests"),
    "solana": RuntimeSpec(
        chain="solana", tool="solana-test-validator",
        probe=("solana-test-validator", "--version"),
        docs="https://solana.com/docs/intro/installation",
        note="no witness replay is implemented for Solana: the model certifies, "
             "the runtime is absent, so a Solana control replay is UNSUPPORTED"),
    "stellar": RuntimeSpec(
        chain="stellar", tool="stellar", probe=("stellar", "--version"),
        docs="https://developers.stellar.org/docs/tools/developer-tools",
        note="no witness replay is implemented for Soroban"),
    "ton": RuntimeSpec(
        chain="ton", tool="toncli", probe=("toncli", "run_tests"),
        docs="https://github.com/disintar/toncli",
        note="toncli's own CLI prompts for a path when it cannot find func, so "
             "the probe is a run command, not --version"),
    "substrate": RuntimeSpec(
        chain="substrate", tool="substrate-contracts-node",
        probe=("substrate-contracts-node", "--version"),
        docs="https://github.com/paritytech/substrate-contracts-node",
        note="no witness replay is implemented for Substrate; the pallet model "
             "renders a cargo test harness instead (repro/pallet_cargo.py)"),
}


@dataclass
class RuntimeStatus:
    chain: str
    tool: str
    status: str            # READY | UNUSABLE | ABSENT
    binary: str = ""
    version: str = ""
    reason: str = ""
    replay: str = ""
    docs: str = ""
    checked_at: str = field(default_factory=utcnow)

    @property
    def ready(self) -> bool:
        return self.status == "READY"

    def to_dict(self) -> dict:
        return {"chain": self.chain, "tool": self.tool, "status": self.status,
                "binary": self.binary, "version": self.version,
                "reason": self.reason, "replay": self.replay, "docs": self.docs,
                "checked_at": self.checked_at}

    def render(self) -> str:
        detail = self.version or self.reason
        return (f"{self.chain:14} {self.tool:24} {self.status:9} {detail}"
                + (f"  replay: {self.replay}" if self.replay else ""))


def _probe(argv: tuple[str, ...], *, timeout: int = 20,
           runner: Optional[Callable[..., Any]] = None) -> tuple[int, str, bool]:
    if runner is not None:
        code, out = runner(list(argv))
        return code, out, False
    try:
        proc = subprocess.run(list(argv), capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, f"no answer within {timeout}s (an interactive prompt?)", True
    except (OSError, ValueError) as exc:
        return 127, f"{type(exc).__name__}: {exc}", False
    return proc.returncode, ((proc.stdout or "") + (proc.stderr or "")), False


def runtime_status(chain: str = "", *, timeout: int = 20,
                   resolver: Optional[Callable[..., Any]] = None,
                   runner: Optional[Callable[..., Any]] = None) -> list[RuntimeStatus]:
    """Probe every runtime (or one chain's), and say what each one really is."""
    from ..engines.solidity.base import resolve_tool

    resolve = resolver or resolve_tool
    chains = [chain] if chain else list(RUNTIMES)
    out: list[RuntimeStatus] = []
    for key in chains:
        spec = RUNTIMES.get(key)
        if spec is None:
            out.append(RuntimeStatus(chain=key, tool="", status="ABSENT",
                                     reason=f"no runtime is registered for {key}"))
            continue
        resolved = resolve(spec.tool)
        binary = str(resolved) if resolved else ""
        status = RuntimeStatus(chain=spec.chain, tool=spec.tool, status="ABSENT",
                               replay=spec.replay, docs=spec.docs,
                               reason=f"{spec.tool} is not installed")
        if binary:
            # Probe the *resolved* binary: a tool found only through
            # ``~/.blackheart/bin`` is not on a bare PATH, and running the bare
            # name would report an installed tool as missing.
            probe = (str(binary), *spec.probe[1:])
            code, output, timed_out = _probe(probe, timeout=timeout, runner=runner)
            first = next((line.strip() for line in output.splitlines() if line.strip()), "")
            status.binary = binary
            if code == 0:
                status.status = "READY"
                status.version = first[:120]
                status.reason = ""
            else:
                status.status = "UNUSABLE"
                status.reason = (f"exit {code}: {first[:160]}" if not timed_out
                                 else first[:160])
        out.append(status)
    return out


def install_runtime(chain: str, *, install: Optional[bool] = None,
                    bin_root=None) -> dict:
    """Install a chain runtime through the repository's own pinned recipe."""
    from ..toolchain.ensure import ensure_tool

    spec = RUNTIMES.get(chain)
    if spec is None:
        return {"chain": chain, "installed": False,
                "reason": f"no runtime is registered for {chain}", "command": ""}
    if spec.tool not in {"forge", "aptos", "sui", "scarb", "toncli"}:
        # A tool with no pinned recipe would need a remote installer or a manual
        # step; `ensure_tool` reports that rather than guessing a URL here.
        return {"chain": chain, "installed": False, "tool": spec.tool,
                "command": "", "docs": spec.docs,
                "reason": (f"{spec.tool} has no pinned recipe in this repository; "
                           f"install it from {spec.docs}")}
    result = ensure_tool(spec.tool, install=install)
    # `installed` on the toolchain result means "this call installed it"; the
    # question here is availability, so an already-present tool is a success with
    # its own reason.
    present = bool(result.get("installed")) or bool(result.get("present"))
    return {"chain": chain, "tool": spec.tool, "installed": present,
            "installed_now": bool(result.get("installed")),
            "command": result.get("command", ""),
            "reason": result.get("reason", ""), "attempts": result.get("attempts", [])}


def replay_support() -> dict[str, str]:
    """Which chains can replay a witness on a real runtime, and which cannot."""
    return {chain: (spec.replay or "NO_REPLAY") for chain, spec in RUNTIMES.items()}
