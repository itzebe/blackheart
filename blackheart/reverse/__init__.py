"""Reverse engineering a closed component from its runtime bytecode.

A deployed contract with no verified source is a wall to every source engine.
The tools that make this tractable -- evmole, Heimdall, surya, Panoramix -- each
answer part of the question, and their common core is the same: recover the
control-flow graph, segment it into functions, and summarise what each function
*does* with the storage, the value and the call surface.

This package is that core, natively and deterministically (stdlib only, no RPC
required). It does not decompile to source and never claims to:

  * :mod:`blackheart.reverse.disasm` -- instructions, basic blocks, CFG, jump
    tables, and a reachability that is explicit about what it could not resolve;
  * :mod:`blackheart.reverse.behaviour` -- per-function storage reads/writes,
    external calls, value, selfdestruct, caller checks and logs;
  * :mod:`blackheart.reverse.proxy` -- EIP-1967 / EIP-1822 / ZeppelinOS /
    EIP-1167 proxies, from the bytecode constants, not from storage;
  * :mod:`blackheart.reverse.abi` -- selector-to-signature resolution from a
    built-in table of standard interfaces, and the honest ``UNRESOLVED``;
  * :mod:`blackheart.reverse.findings` -- the leads a summary supports, each
    with its offset and its limit.

Every output is a **lead**, never a finding. A body recovered this way is
``UNMODELLED``: the report says so on every function it summarises.
"""

from .abi import SIGNATURES, lookup_signature_openchain, resolve_signature
from .behaviour import ExternalCall, FunctionBehaviour, summarise
from .disasm import BasicBlock, ControlFlowGraph, Instruction, build_cfg
from .findings import ReverseFinding, ReverseReport, reverse_report
from .proxy import ProxyFacts, detect_proxy

__all__ = [
    "SIGNATURES",
    "BasicBlock",
    "ControlFlowGraph",
    "ExternalCall",
    "FunctionBehaviour",
    "Instruction",
    "ProxyFacts",
    "ReverseFinding",
    "ReverseReport",
    "build_cfg",
    "detect_proxy",
    "lookup_signature_openchain",
    "resolve_signature",
    "reverse_report",
    "summarise",
]
