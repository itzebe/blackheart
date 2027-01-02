"""Run the metamorphic relations against a real deployed contract on an EVM fork.

The source-derived model can leave an operation's body unmodelled, so a relation
reads a silent no-op as equivalent. A fork has no such gap: the contract is the
deployed runtime, the state is the chain's, and a call that changes nothing
really changed nothing. This module adapts a fork to the same ``Target`` protocol
the engine already runs, so the relations are unchanged -- only the executor is.

The fork is a local ``anvil`` (Foundry) node forked from an RPC at a pinned
block. Actors are impersonated and funded; a spec declares the setup, the
operations and the value readers. It adds no engine and no new relation: it is
the concrete executor for a target that has no source model.

A ``NO_DIVERGENCE`` here is still bounded by the relation set -- it is not a proof
of safety -- but it is a result on real bytecode, not on an unmodelled body.
"""

from __future__ import annotations

import json
import socket
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional

from ..deployed import keccak256
from ..invariants.engine import OpSpec

_UINT256 = (1 << 256) - 1


# --------------------------------------------------------------------------- #
# ABI encoding (the subset a value-moving call needs)
# --------------------------------------------------------------------------- #

def _selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode("utf-8")).hex()[:8]


def _enc_word(value: Any, abi_type: str) -> str:
    t = abi_type.strip().lower()
    if t.startswith("uint") or t.startswith("int"):
        return f"{int(value) & _UINT256:064x}"
    if t == "address":
        return f"{int(str(value), 16):064x}"
    if t == "bool":
        return f"{1 if value else 0:064x}"
    if t.startswith("bytes32"):
        h = str(value)
        return h[2:].rjust(64, "0") if h.startswith("0x") else h.rjust(64, "0")
    raise ValueError(f"unsupported ABI type {abi_type!r}")


def encode_call(signature: str, args: list[tuple[str, Any]]) -> str:
    """Selector + head words for static types. Enough for an ERC20/vault call."""
    return _selector(signature) + "".join(_enc_word(v, t) for t, v in args)


def mapping_slot(account: str, slot: int) -> str:
    """The storage key of ``mapping(address => ...)`` at ``slot`` for ``account``."""
    data = bytes.fromhex(f"{int(account, 16):064x}" + f"{int(slot):064x}")
    return "0x" + keccak256(data).hex()


# --------------------------------------------------------------------------- #
# anvil
# --------------------------------------------------------------------------- #

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def resolve_anvil() -> Optional[str]:
    """The engine resolver first, so a tool the repository installed is found.

    ``~/.blackheart/bin`` is where ``blackheart engines bootstrap`` puts Foundry
    and it is not on ``PATH``; a ``which``-only lookup reported "anvil is not
    installed" on a host where it had just been installed.
    """
    from ..engines.solidity.base import resolve_tool
    from ..toolchain.ensure import ensure_tool

    found = resolve_tool("anvil")
    if found is None and ensure_tool("anvil")["present"]:
        found = resolve_tool("anvil")
    for candidate in ((found.binary if found is not None else None),
                      str(__import__("pathlib").Path.home() / ".blackheart" / "bin" / "anvil"),
                      str(__import__("pathlib").Path.home() / ".foundry" / "bin" / "anvil")):
        if candidate and __import__("os").path.exists(candidate):
            return candidate
    return None


class AnvilFork:
    """A local ``anvil`` node forked from ``rpc`` at ``block``."""

    def __init__(self, rpc: str, block: Optional[int] = None, port: Optional[int] = None,
                 anvil_bin: Optional[str] = None) -> None:
        self.rpc_url = rpc
        self.block = block
        self.port = port or _free_port()
        self.anvil_bin = anvil_bin or resolve_anvil()
        self.proc: Optional[subprocess.Popen] = None
        self._stderr: Optional[Any] = None
        self._id = 0

    def __enter__(self) -> "AnvilFork":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def start(self) -> None:
        if not self.anvil_bin:
            raise RuntimeError("anvil is not installed (Foundry); the fork cannot start")
        cmd = [self.anvil_bin, "--port", str(self.port), "--silent"]
        if self.rpc_url:
            # No upstream means a plain local node, which is what a bundle
            # simulation against a contract deployed here needs.
            cmd += ["--fork-url", self.rpc_url]
            if self.block:
                cmd += ["--fork-block-number", str(self.block)]
        # anvil's stderr is the only thing that explains a refused fork (a
        # provider that will not serve archive state, a bad block, a port in
        # use), so it is kept and reported instead of discarded.
        self._stderr = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=self._stderr)
        for _ in range(150):
            try:
                self.rpc("eth_chainId", [])
                return
            except Exception:  # noqa: BLE001 -- not up yet
                if self.proc.poll() is not None:
                    break
                time.sleep(0.2)
        detail = self._start_failure_detail()
        self.stop()
        raise RuntimeError(f"anvil did not become ready{detail}")

    def _start_failure_detail(self) -> str:
        """anvil's own last words, so a refused fork is not a mystery."""
        stream = getattr(self, "_stderr", None)
        if stream is None:
            return ""
        try:
            stream.seek(0)
            text = stream.read().decode("utf-8", "replace").strip()
        except Exception:  # noqa: BLE001 -- a detail, never the failure
            return ""
        finally:
            try:
                stream.close()
            except Exception:  # noqa: BLE001
                pass
            self._stderr = None
        if not text:
            return ""
        tail = "\n".join(text.splitlines()[-6:])
        return f":\n{tail}"

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                self.proc.kill()
            self.proc = None
        if self._stderr is not None:
            try:
                self._stderr.close()
            except Exception:  # noqa: BLE001
                pass
            self._stderr = None

    def rpc(self, method: str, params: list) -> Any:
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method,
                           "params": params}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as response:
            payload = json.loads(response.read())
        if "error" in payload:
            raise RuntimeError(f"{method}: {payload['error'].get('message')}")
        return payload["result"]

    def snapshot(self) -> str:
        return self.rpc("evm_snapshot", [])

    def revert(self, snapshot_id: str) -> None:
        self.rpc("evm_revert", [snapshot_id])

    def set_balance(self, address: str, wei: int) -> None:
        self.rpc("anvil_setBalance", [address, hex(wei)])

    def set_storage(self, address: str, key: str, value: int) -> None:
        self.rpc("anvil_setStorageAt", [address, key, f"0x{int(value) & _UINT256:064x}"])

    def impersonate(self, address: str) -> None:
        self.rpc("anvil_impersonateAccount", [address])

    def send(self, sender: str, to: str, data: str, value: int = 0) -> str:
        tx = {"from": sender, "to": to, "data": data, "value": hex(value),
              "gas": hex(30_000_000),
              # A fork inherits the real block's base fee; a default gas price
              # sits below it and the tx never mines.
              "maxFeePerGas": hex(200 * 10**9), "maxPriorityFeePerGas": "0x0"}
        tx_hash = self.rpc("eth_sendTransaction", [tx])
        receipt = None
        for _ in range(100):
            receipt = self.rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt is not None:
                break
            time.sleep(0.1)
        if receipt is None or int(receipt.get("status", "0x0"), 16) != 1:
            raise RuntimeError(f"transaction reverted: {tx_hash}")
        return tx_hash

    def call(self, to: str, data: str) -> str:
        return self.rpc("eth_call", [{"to": to, "data": data}, "latest"])

    def get_storage(self, address: str, key: str) -> str:
        return self.rpc("eth_getStorageAt", [address, key, "latest"])


# --------------------------------------------------------------------------- #
# The Target adapter
# --------------------------------------------------------------------------- #

@dataclass
class ForkOp:
    name: str
    signature: str
    params: list[tuple[str, str]]
    amount_param: str
    values: list[int]


@dataclass
class ForkReader:
    name: str
    signature: str
    arg: str  # "actor" or a literal address
    token: str = ""  # contract to call; defaults to the target


class ForkTarget:
    """A deployed contract on a fork, exposed as a ``Target``."""

    def __init__(self, fork: AnvilFork, address: str, actors: dict[str, str],
                 ops: list[ForkOp], readers: list[ForkReader],
                 setup: list[dict], name: str = "",
                 freeze_time: bool = False) -> None:
        self.fork = fork
        self.address = address
        self.actors = {k: v for k, v in actors.items()}
        self._ops = ops
        self.readers = readers
        self.setup = setup
        self.name = name or f"fork:{address}"
        self.freeze_time = freeze_time
        # The fork runs the deployed runtime, not a model: there is no unmodelled
        # body. The relation set is still bounded, and the verdict says so.
        self.model_coverage = {"available": True, "complete": True,
                               "summary": {"executor": "fork", "address": address}}
        self._ready: Optional[str] = None

    # -- setup -------------------------------------------------------------
    def prepare(self) -> None:
        for name, addr in self.actors.items():
            self.fork.impersonate(addr)
            self.fork.set_balance(addr, 100 * 10**18)
        for action in self.setup:
            self._apply(action)
        if self.freeze_time:
            # Freeze block time so two variants of a relation span the same
            # duration; otherwise a time-dependent contract (a revenue stream, a
            # reward index) diverges for a reason unrelated to its logic.
            self.fork.rpc("anvil_setBlockTimestampInterval", [0])

    def _addr(self, value: str) -> str:
        return self.actors.get(value, value)

    def _apply(self, action: dict) -> None:
        kind = action.get("type")
        if kind == "set_balance":
            self.fork.set_balance(self._addr(action["account"]), int(action["amount"]))
        elif kind == "set_storage":
            key = mapping_slot(self._addr(action["account"]), int(action["slot"]))
            self.fork.set_storage(action["token"], key, int(action["amount"]))
        elif kind == "call":
            args = [(t, self._addr(str(v)) if t == "address" else v)
                    for t, v in action["args"]]
            data = encode_call(action["signature"], args)
            self.fork.send(self._addr(action["from"]), action["to"], data,
                           int(action.get("value", 0)))
        else:
            raise ValueError(f"unknown setup action {kind!r}")

    # -- Target protocol ---------------------------------------------------
    def reset(self) -> dict:
        if self._ready is not None:
            self.fork.revert(self._ready)
        self._ready = self.fork.snapshot()
        return {}

    def ops(self) -> list[OpSpec]:
        result = []
        for op in self._ops:
            domain: dict[str, list[Any]] = {}
            for pname, ptype in op.params:
                if pname == op.amount_param:
                    domain[pname] = list(op.values)
                elif ptype == "address":
                    domain[pname] = list(self.actors)
                else:
                    domain[pname] = [0]
            result.append(OpSpec(op.name, list(self.actors), domain, weight=1,
                                 description=f"fork call {op.signature}"))
        return result

    def step(self, state: Any, action: str, actor: str, params: dict[str, Any]) -> None:
        op = next((o for o in self._ops if o.name == action), None)
        if op is None:
            raise ValueError(f"unknown operation {action!r}")
        args: list[tuple[str, Any]] = []
        for pname, ptype in op.params:
            value = params.get(pname)
            if ptype == "address":
                value = self._addr(str(value))
            args.append((ptype, value))
        data = encode_call(op.signature, args)
        self.fork.send(self._addr(actor), self.address, data)

    def _read(self, reader: ForkReader, actor: str) -> int:
        arg = self._addr(actor) if reader.arg == "actor" else reader.arg
        target = reader.token or self.address
        raw = self.fork.call(target, encode_call(reader.signature, [("address", arg)]))
        return int(raw, 16) if raw and raw != "0x" else 0

    def snapshot(self, state: Any) -> dict:
        return {r.name: {a: self._read(r, a) for a in self.actors} for r in self.readers}

    def value_snapshot(self, state: Any) -> dict:
        return self.snapshot(state)

    def invariants(self) -> list:
        return []


# --------------------------------------------------------------------------- #
# Spec loading and execution
# --------------------------------------------------------------------------- #

def _resolve_rpc(explicit: Optional[str], block: Optional[int] = None) -> str:
    if explicit:
        return explicit
    import os
    if os.environ.get("BLACKHEART_ETH_RPC"):
        return os.environ["BLACKHEART_ETH_RPC"]
    from ..rpc import resolve_rpc
    # A pinned fork reads *archive* state, so the endpoint must serve the block,
    # not only the head. Without this, a free provider that refuses history is
    # chosen and anvil fails with "did not become ready" for no visible reason.
    resolved = resolve_rpc("mainnet", expect_chain_id=1, at_block=block)
    url = getattr(resolved, "url", "") or ""
    if not url:
        raise RuntimeError(
            "no RPC endpoint for the fork"
            + (f" that serves archive state at block {block}" if block else "")
            + ": set --rpc or $BLACKHEART_ETH_RPC"
            + (f" (tried: {resolved.error})" if getattr(resolved, "error", "") else ""))
    return url


def load_spec(path: str, fork: AnvilFork) -> ForkTarget:
    with open(path, "r", encoding="utf-8") as handle:
        spec = json.load(handle)
    ops = [ForkOp(name=o["name"], signature=o["signature"],
                  params=[tuple(p) for p in o["params"]],
                  amount_param=o["amount"], values=[int(v) for v in o["values"]])
           for o in spec["ops"]]
    readers = [ForkReader(name=r["name"], signature=r["signature"],
                          arg=str(r.get("arg", "actor")), token=str(r.get("token", "")))
               for r in spec["readers"]]
    return ForkTarget(fork=fork, address=spec["address"], actors=spec["actors"],
                      ops=ops, readers=readers, setup=spec.get("setup") or [],
                      name=spec.get("name", ""),
                      # Time must be frozen by default: a vault accrues yield
                      # between two mined blocks, so a round trip would read as a
                      # gain for a reason unrelated to its logic. A spec that
                      # deliberately exercises time sets "freeze_time": false.
                      freeze_time=bool(spec.get("freeze_time", True)))


def run_fork_spec(path: str, cfg: Any, rpc: Optional[str] = None,
                  block: Optional[int] = None) -> Any:
    """Load a spec, start a fork, run the metamorphic relations, stop the fork."""
    spec_block = None
    with open(path, "r", encoding="utf-8") as handle:
        spec_block = json.load(handle).get("block")
    fork_block = block or spec_block
    fork = AnvilFork(_resolve_rpc(rpc, fork_block), block=fork_block)
    fork.start()
    try:
        target = load_spec(path, fork)
        target.prepare()
        from ..ingest.source_model import source_authority
        from .engine import run_metamorphic

        # A fork spec is an operator declaration of a local, read-only target --
        # the same category as a local source tree. anvil reads the RPC and never
        # writes to it; no transaction leaves this host.
        with source_authority():
            return run_metamorphic(target, cfg)
    finally:
        fork.stop()


__all__ = ["AnvilFork", "ForkTarget", "ForkOp", "ForkReader", "encode_call",
           "mapping_slot", "load_spec", "run_fork_spec", "resolve_anvil"]
