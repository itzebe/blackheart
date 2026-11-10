"""Registry of executable invariant-engine targets.

Central place that maps a target name to its implementing class and groups the
*vulnerable* / *guarded* variants into differential pairs. Keeping the registry in
one module means the CLI, the tests, and any future campaign all agree on what is
executable, and adding a target is a single edit here.

Target kinds:
  * ``erc4626``  -- share accounting (``reference_targets``)
  * ``wrapper``  -- wrapper-share over a rebasing aToken (``wrapper_targets``)
  * ``oracle``   -- lending priced by a manipulable spot oracle (``attack_targets``)
  * ``permit``   -- single-use signed authorization (``attack_targets``)
  * ``proxy``    -- upgradeable initializer (``attack_targets``)

Each pair is (vulnerable, guarded): the engine must find an attacker-reachable
invariant violation in the first and none in the second. That contrast is the
non-vacuity control; ``differential`` runs it in one shot.
"""

from __future__ import annotations

from dataclasses import dataclass

from .attack_targets import (
    GuardedLendingPool,
    GuardedProxyVault,
    LendingPool,
    PermitToken,
    ProxyVault,
    SafePermitToken,
)
from .class_targets import (
    AccessRegistry,
    CallbackVault,
    GuardedAccessRegistry,
    GuardedCallbackVault,
)
from .reference_targets import SafeVault, VulnerableVault
from .wrapper_targets import GuardedWrapper, WrapperTarget


@dataclass(frozen=True)
class TargetSpec:
    name: str
    kind: str
    cls: type
    guarded: bool = False


# Ordered so a differential pair's two members are adjacent.
TARGET_SPECS: list[TargetSpec] = [
    TargetSpec("vulnerable", "erc4626", VulnerableVault),
    TargetSpec("safe", "erc4626", SafeVault, guarded=True),
    TargetSpec("wrapper", "wrapper", WrapperTarget),
    TargetSpec("wrapper-guarded", "wrapper", GuardedWrapper, guarded=True),
    TargetSpec("lending-oracle", "oracle", LendingPool),
    TargetSpec("lending-oracle-guarded", "oracle", GuardedLendingPool, guarded=True),
    TargetSpec("permit-replay", "permit", PermitToken),
    TargetSpec("permit-guarded", "permit", SafePermitToken, guarded=True),
    TargetSpec("proxy-initializer", "proxy", ProxyVault),
    TargetSpec("proxy-guarded", "proxy", GuardedProxyVault, guarded=True),
    TargetSpec("callback-reentrancy", "reentrancy", CallbackVault),
    TargetSpec("callback-guarded", "reentrancy", GuardedCallbackVault, guarded=True),
    TargetSpec("access-control", "access-control", AccessRegistry),
    TargetSpec("access-guarded", "access-control", GuardedAccessRegistry, guarded=True),
]

# (vulnerable, guarded, hypothesis) -- what each pair is meant to demonstrate.
DIFFERENTIAL_PAIRS: list[tuple[str, str, str]] = [
    ("vulnerable", "safe",
     "ERC4626 share inflation: first-depositor donation steals a later deposit"),
    ("wrapper", "wrapper-guarded",
     "wrapper-share / aToken accounting divergence under rebase and donation"),
    ("lending-oracle", "lending-oracle-guarded",
     "borrow against a manipulable spot-price oracle"),
    ("permit-replay", "permit-guarded",
     "replay of a signed authorization with no single-use binding"),
    ("proxy-initializer", "proxy-guarded",
     "re-callable initializer hands the owner role to an attacker"),
    ("callback-reentrancy", "callback-guarded",
     "reentrant withdrawal drains the vault before state is updated"),
    ("access-control", "access-guarded",
     "ungated privileged setter lets a non-owner overwrite protected state"),
]

_BY_NAME = {spec.name: spec for spec in TARGET_SPECS}


def available_targets() -> list[str]:
    return [spec.name for spec in TARGET_SPECS]


def get_spec(name: str) -> TargetSpec:
    if name not in _BY_NAME:
        raise KeyError(f"unknown target: {name} (known: {', '.join(available_targets())})")
    return _BY_NAME[name]


def make_target(name: str):
    """Instantiate a target by name."""
    return get_spec(name).cls()


def registry_name_of(target) -> str:
    """The registry name for a target *instance* (or its class).

    The fuzzer only sees an instance, but a reproduction command must name the
    target the way the CLI does. Matching by class keeps the two in sync without
    every target having to carry a registry field.
    """
    cls = target if isinstance(target, type) else type(target)
    for spec in TARGET_SPECS:
        if spec.cls is cls:
            return spec.name
    raise KeyError(
        f"target class {cls.__name__} is not registered "
        f"(known: {', '.join(available_targets())})"
    )
