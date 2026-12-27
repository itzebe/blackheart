"""What the agent loop may select, and how each tool is classified.

The classification is the loop's first safety boundary, so it fails closed in
two ways:

* a name that is not in the registry cannot be selected at all -- there is no
  "shell" action and no pass-through to arbitrary code;
* a command whose *purpose* is an external asset is ``Access.TARGET`` whatever
  its arguments say, and a local analysis command becomes a target action when
  its own arguments name a network asset. So ``hunt --source ./src`` is local,
  while ``hunt --rpc https://node`` is not.

The registry is derived from :data:`blackheart.product.COMMAND_GROUPS` -- the
same map ``blackheart guide`` renders -- so a new command appears here without a
second list to maintain, and the guide test already proves the two agree.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any


class Access(str, Enum):
    """Where a tool acts."""

    LOCAL = "local"          # the workspace and the project's own stores
    TARGET = "target"        # an external asset, so authorization is required


class Effect(str, Enum):
    """Whether a tool may change the thing it reaches."""

    READ = "read"
    WRITE = "write"


@dataclass(frozen=True)
class ToolSpec:
    """One selectable action, with the facts the guard needs to judge it."""

    name: str
    group: str
    access: Access
    effect: Effect
    summary: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "group": self.group,
            "access": self.access.value,
            "effect": self.effect.value,
            "summary": self.summary,
        }


#: Commands whose purpose is an external asset. Always ``TARGET``: a local path
#: passed to one of these does not make it safe to send traffic.
NETWORK_ONLY: frozenset[str] = frozenset(
    {
        "web-probe", "web-crawl", "web-scan", "web-congruence", "web-setup", "oob",
        "svm", "mcp", "rpc", "chain", "watch", "monitor", "intel", "mail",
        "threatintel", "cloud", "recruit", "live-state", "deployed", "deployment",
        "select-contract", "verified-model", "search", "dedupe", "preflight",
        "tactics", "lessons", "improve", "selfimprove", "tools", "engines",
        "external", "arsenal", "models", "trigger", "ingress", "queue", "schedule",
        "research", "continuous", "fork", "fork-repro", "fork-harness", "dvdf",
        "debug", "probe", "evm-exec",
    }
)

#: Commands that change state on the asset they reach, rather than only reading
#: it. A target *write* needs the operator's explicit opt-in in addition to a
#: valid authorization record, because active testing and active mutation are
#: different permissions.
TARGET_WRITE: frozenset[str] = frozenset(
    {
        "web-probe", "web-crawl", "web-scan", "web-congruence", "web-setup", "svm",
        "mcp", "trigger", "ingress", "queue", "schedule", "continuous", "recruit",
        "tools", "engines", "external", "selfimprove", "fork-repro", "dvdf", "poc",
        "deployment",
    }
)

#: Argument keys that name an external asset when their value is one.
NETWORK_ARG_KEYS: tuple[str, ...] = (
    "url", "base_url", "target_url", "scope_url", "rpc", "endpoint", "host",
    "address", "chain_id", "asset",
)


def looks_like_asset(value: Any) -> bool:
    """Whether a value names a network asset rather than a local path.

    A URL, a 0x-address, or a bare dotted host counts. An existing local path
    never does, even when it contains dots (``fixtures/v1.2``).
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    if "://" in text:
        return True
    if text.startswith("0x") and len(text) >= 42:
        return True
    if Path(text).exists():
        return False
    return "." in text and "/" not in text and " " not in text


def registry() -> dict[str, ToolSpec]:
    """Every command, classified. Derived from the guide's own command map."""
    from ..product import COMMAND_GROUPS

    out: dict[str, ToolSpec] = {}
    for group, names in COMMAND_GROUPS.items():
        for name in names:
            access = Access.TARGET if name in NETWORK_ONLY else Access.LOCAL
            effect = Effect.WRITE if name in TARGET_WRITE else Effect.READ
            out[name] = ToolSpec(name=name, group=group, access=access, effect=effect)
    return out


def effective_access(spec: ToolSpec, args: dict[str, Any]) -> Access:
    """The access a *call* has: a target command, or local args naming an asset."""
    if spec.access is Access.TARGET:
        return Access.TARGET
    for key in NETWORK_ARG_KEYS:
        if key in args and looks_like_asset(args[key]):
            return Access.TARGET
    return Access.LOCAL


def named_asset(args: dict[str, Any]) -> str:
    """The first asset-valued argument, or an empty string."""
    for key in NETWORK_ARG_KEYS:
        value = args.get(key)
        if looks_like_asset(value):
            return str(value).strip()
    return ""


__all__ = [
    "Access",
    "Effect",
    "NETWORK_ONLY",
    "NETWORK_ARG_KEYS",
    "TARGET_WRITE",
    "ToolSpec",
    "effective_access",
    "looks_like_asset",
    "named_asset",
    "registry",
]
