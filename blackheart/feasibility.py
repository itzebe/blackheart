"""Live feasibility: is a certified witness worth chasing on a real deployment?

A model-level witness proves a state transition is reachable *in the model*. It
does not prove the deployed contract still contains that code path, that it is
bound to the audited source, or that it holds anything worth taking. This module
answers that second question at one **pinned block**, and it answers it honestly:

* ``FEASIBLE`` -- code is present at the pinned block, the vulnerable selector is
  in the runtime, the source is bound (when required), and the target holds a
  non-zero balance of every declared asset.
* ``INFEASIBLE`` -- a precondition provably fails (no code, missing selector, a
  zero balance, a different chain).
* ``UNKNOWN`` -- a required read could not be made (no RPC, an unverified source,
  no asset declared). ``UNKNOWN`` is never read as ``FEASIBLE``.

Value at risk is the target's live balance of each declared asset, in raw units,
read at the pinned block. No price oracle is consulted and no USD figure is
invented. Every path is read-only; nothing here sends a transaction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .deployed import ChainClient, function_selector

FEASIBLE = "FEASIBLE"
INFEASIBLE = "INFEASIBLE"
UNKNOWN = "UNKNOWN"

PASS = "PASS"
FAIL = "FAIL"

#: ``balanceOf(address)`` -- the ERC20 getter the value read uses.
_BALANCE_OF = "0x70a08231"


@dataclass
class Check:
    """One precondition, with the evidence that settled it."""

    name: str
    status: str  # PASS | FAIL | UNKNOWN
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail,
                "evidence": dict(self.evidence)}


@dataclass
class AssetAtRisk:
    """The target's live balance of one declared asset, at the pinned block."""

    name: str
    address: str
    amount: int
    at_block: int

    def to_dict(self) -> dict:
        return {"name": self.name, "address": self.address,
                "amount": str(self.amount), "at_block": self.at_block}


@dataclass
class FeasibilitySpec:
    """What to check, and where. ``assets`` are ``(name, address)`` pairs."""

    chain: str
    at_block: int
    target_name: str
    target_address: str
    chain_id: Optional[int] = None
    assets: tuple[tuple[str, str], ...] = ()
    required_selectors: tuple[str, ...] = ()
    require_verified_source: bool = True

    def to_dict(self) -> dict:
        return {
            "chain": self.chain, "chain_id": self.chain_id,
            "at_block": self.at_block, "target_name": self.target_name,
            "target_address": self.target_address,
            "assets": [{"name": n, "address": a} for n, a in self.assets],
            "required_selectors": list(self.required_selectors),
            "require_verified_source": self.require_verified_source,
        }


@dataclass
class FeasibilityReport:
    status: str
    spec: FeasibilitySpec
    checks: list[Check] = field(default_factory=list)
    value_at_risk: list[AssetAtRisk] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def feasible(self) -> bool:
        return self.status == FEASIBLE

    def value_by_asset(self) -> dict[str, int]:
        return {asset.name: asset.amount for asset in self.value_at_risk}

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "spec": self.spec.to_dict(),
            "checks": [c.to_dict() for c in self.checks],
            "value_at_risk": [a.to_dict() for a in self.value_at_risk],
            "value_by_asset": self.value_by_asset(),
            "reasons": list(self.reasons),
        }


def _as_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not a number")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    raise ValueError(f"cannot read {value!r} as an integer")


def _pad_address(address: str) -> str:
    return address.lower().removeprefix("0x").rjust(64, "0")


def balance_of_data(holder: str) -> str:
    return _BALANCE_OF + _pad_address(holder)


def _block_tag(at_block: int) -> str:
    return hex(at_block)


def _code_at(client: Any, address: str, at_block: int) -> str:
    return client.call("eth_getCode", [address, _block_tag(at_block)]) or ""


def _balance_of(client: Any, token: str, holder: str, at_block: int) -> int:
    result = client.call("eth_call", [{"to": token, "data": balance_of_data(holder)},
                                      _block_tag(at_block)])
    if not result or result in ("0x", "0x0"):
        return 0
    return _as_int(result)


def _decide(checks: list[Check]) -> tuple[str, list[str]]:
    failed = [c for c in checks if c.status == FAIL]
    if failed:
        return INFEASIBLE, [f"{c.name}: {c.detail}" for c in failed]
    unknown = [c for c in checks if c.status == UNKNOWN]
    if unknown:
        return UNKNOWN, [f"{c.name}: {c.detail}" for c in unknown]
    return FEASIBLE, []


def assess(spec: FeasibilitySpec, *, client: Any = None,
           source_client: Any = None, rpc_url: Optional[str] = None) -> FeasibilityReport:
    """Read the deployment at the pinned block and settle feasibility."""
    checks: list[Check] = []

    if spec.at_block <= 0:
        checks.append(Check("pinned_block", UNKNOWN,
                            "a pinned block is required; 'latest' can change"))
        return FeasibilityReport(UNKNOWN, spec, checks, [],
                                 ["pinned_block: a pinned block is required"])

    if client is None:
        from .rpc import resolve_rpc

        resolution = resolve_rpc(spec.chain, explicit=rpc_url)
        if not resolution.ok:
            checks.append(Check("rpc", UNKNOWN,
                                resolution.error or "no RPC endpoint answered"))
            return FeasibilityReport(UNKNOWN, spec, checks, [],
                                     [f"rpc: {resolution.error or 'unavailable'}"])
        client = ChainClient(resolution.url)

    try:
        observed_chain = _as_int(client.call("eth_chainId", []))
    except Exception as exc:  # noqa: BLE001 - an injected client may raise anything
        checks.append(Check("rpc", UNKNOWN, f"eth_chainId failed: {exc}"))
        return FeasibilityReport(UNKNOWN, spec, checks, [], [f"rpc: {exc}"])

    if spec.chain_id is not None and observed_chain != spec.chain_id:
        checks.append(Check("chain", FAIL,
                            f"deployment is on chain {observed_chain}, "
                            f"not {spec.chain_id}",
                            {"observed": observed_chain, "expected": spec.chain_id}))
    else:
        checks.append(Check("chain", PASS, f"chain {observed_chain}",
                            {"chain_id": observed_chain}))

    try:
        code = _code_at(client, spec.target_address, spec.at_block)
    except Exception as exc:  # noqa: BLE001
        checks.append(Check("code", UNKNOWN, f"eth_getCode failed: {exc}"))
        return FeasibilityReport(UNKNOWN, spec, checks, [], [f"code: {exc}"])

    if code in ("0x", "0x0", ""):
        checks.append(Check("code", FAIL,
                            f"no code at {spec.target_address} at block {spec.at_block}",
                            {"address": spec.target_address, "at_block": spec.at_block}))
    else:
        checks.append(Check("code", PASS, f"{len(code)} hex chars of runtime code",
                            {"address": spec.target_address, "at_block": spec.at_block}))

    if spec.required_selectors:
        reachable: set[str] = set()
        ambiguous: set[str] = set()
        incomplete = True
        if code:
            try:
                from .deployed_selectors import analyse_selectors

                dispatch = analyse_selectors(code)
                reachable = {s.selector.lower() for s in dispatch.reachable}
                ambiguous = {s.selector.lower() for s in dispatch.ambiguous}
                incomplete = bool(dispatch.incomplete_reason)
            except Exception as exc:  # noqa: BLE001
                checks.append(Check("selector_walk", UNKNOWN,
                                    f"selector analysis failed: {exc}"))
        for selector in spec.required_selectors:
            resolved = selector if selector.startswith("0x") and len(selector) == 10 \
                else function_selector(selector)
            key = resolved.removeprefix("0x").lower()
            if key in reachable:
                checks.append(Check(
                    f"selector:{selector}", PASS,
                    "PUSH4 compared and guarding a JUMPI to a real JUMPDEST",
                    {"selector": resolved}))
            elif key in ambiguous:
                checks.append(Check(
                    f"selector:{selector}", UNKNOWN,
                    "dispatcher shape unresolved; reachability not settled",
                    {"selector": resolved}))
            elif incomplete:
                checks.append(Check(
                    f"selector:{selector}", UNKNOWN,
                    "bytecode walk was incomplete; absence not proven",
                    {"selector": resolved}))
            else:
                checks.append(Check(
                    f"selector:{selector}", FAIL,
                    "no dispatch-reachable PUSH4 for this selector",
                    {"selector": resolved}))

    if spec.require_verified_source:
        try:
            from .verified_source import attest

            attestation = attest(observed_chain, spec.target_address,
                                 client=source_client)
            if attestation.verified:
                checks.append(Check("verified_source", PASS,
                                    f"verified source: {', '.join(attestation.files[:3])}",
                                    attestation.to_dict()))
            else:
                checks.append(Check("verified_source", UNKNOWN,
                                    f"source not verified: {attestation.reason or attestation.status}",
                                    attestation.to_dict()))
        except Exception as exc:  # noqa: BLE001
            checks.append(Check("verified_source", UNKNOWN, f"source attestation failed: {exc}"))

    if not spec.assets:
        checks.append(Check("value_at_risk", UNKNOWN,
                            "no asset declared; value at risk not measured"))
    at_risk: list[AssetAtRisk] = []
    for name, address in spec.assets:
        try:
            asset_code = _code_at(client, address, spec.at_block)
        except Exception as exc:  # noqa: BLE001
            checks.append(Check(f"asset:{name}", UNKNOWN, f"eth_getCode failed: {exc}"))
            continue
        if asset_code in ("0x", "0x0", ""):
            checks.append(Check(f"asset:{name}", FAIL,
                                f"asset {address} has no code at block {spec.at_block}"))
            continue
        try:
            amount = _balance_of(client, address, spec.target_address, spec.at_block)
        except Exception as exc:  # noqa: BLE001
            checks.append(Check(f"asset:{name}", UNKNOWN, f"balanceOf failed: {exc}"))
            continue
        at_risk.append(AssetAtRisk(name, address, amount, spec.at_block))
        if amount <= 0:
            checks.append(Check(f"asset:{name}", FAIL,
                                f"target holds 0 {name} at block {spec.at_block}",
                                {"amount": str(amount)}))
        else:
            checks.append(Check(f"asset:{name}", PASS,
                                f"target holds {amount} {name} at block {spec.at_block}",
                                {"amount": str(amount)}))

    status, reasons = _decide(checks)
    return FeasibilityReport(status, spec, checks, at_risk, reasons)


def witness_contracts(witness: dict) -> list[str]:
    """The model contract names a witness touches, derived from its step ops."""
    steps = (witness.get("minimal_sequence") or witness.get("sequence")
             or witness.get("steps") or [])
    names: set[str] = set()
    for step in steps:
        op = step.get("op") or step.get("action") or ""
        if "." in op:
            names.add(op.split(".", 1)[0])
    return sorted(names)


def spec_from_witness(witness: dict, *, chain: str, at_block: int, target: str,
                      bindings: dict[str, str], chain_id: Optional[int] = None,
                      assets: tuple[tuple[str, str], ...] = (),
                      required_selectors: tuple[str, ...] = (),
                      require_verified_source: bool = True) -> FeasibilitySpec:
    """Build a spec for the witness's target from operator-supplied addresses.

    The witness names model contracts; only the operator knows where they are
    deployed. A missing binding is refused rather than guessed.
    """
    if target not in bindings:
        raise ValueError(f"no address bound for witness target {target!r}")
    return FeasibilitySpec(
        chain=chain, at_block=at_block, target_name=target,
        target_address=bindings[target], chain_id=chain_id, assets=assets,
        required_selectors=required_selectors,
        require_verified_source=require_verified_source)
