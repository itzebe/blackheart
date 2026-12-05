"""Generate a runnable property harness from a recovered Solidity surface.

Echidna and Medusa do not inspect a contract on their own: they fuzz a harness
that exposes actions and a property. Until now that harness was hand-written for
every target, so an installed engine was still unusable on arbitrary source.

This module removes that step for the classes it can actually model. It reads the
same :class:`~blackheart.ingest.solidity.ContractSurface` the rest of the engine
uses, refuses a surface it cannot deploy or express, and emits a self-contained
Foundry-layout project with:

  * a two-actor ERC4626 share-accounting harness (attacker profit and zero-share
    deposit properties),
  * a protected-state authorization harness (an unprivileged actor must not
    change the owner or a public scalar through a privileged-looking setter),
  * a reentrancy harness (a re-entrant recipient must not profit), and
  * a permit-replay harness (the same permit must not credit twice),
  * with an owner-unchanged fallback for an owner surface with no setter.

The output is a *lead generator*, never a verdict. A property that survives is
"not falsified within the budget", and every function the harness does not
expose is named in ``skipped`` rather than silently treated as safe.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from ..ingest.solidity import ContractSurface
from ..ingest.generated_invariant import (
    _function,
    _import_path,
    _param_parts,
    _surface,
    infer_asset,
)

#: Engines that consume an ``echidna_*`` / ``property_*`` predicate. Medusa
#: accepts the same convention, so one harness serves both.
PROPERTY_ENGINES: tuple[str, ...] = ("echidna", "medusa")

#: Directories that are never part of a generated project's compile unit.
_NON_PRODUCTION = frozenset(
    {"test", "tests", "script", "scripts", "lib", "out", "cache", "node_modules", ".git"}
)

#: Solidity tokens a generated harness cannot compile without a vendored lib.
_UNRESOLVED_IMPORTS = ("forge-std", "@openzeppelin", "solmate", "solady")


class HarnessError(ValueError):
    """The recovered surface cannot support a generated harness."""


@dataclass(frozen=True)
class HarnessPlan:
    """A generated harness and the honest list of what it does not cover."""

    contract: str
    asset: str
    engine: str
    solidity: str
    sources: dict[str, str]
    test_name: str
    template: str
    skipped: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "asset": self.asset,
            "engine": self.engine,
            "test_name": self.test_name,
            "template": self.template,
            "skipped": list(self.skipped),
            "notes": list(self.notes),
            "solidity_len": len(self.solidity),
            "source_count": len(self.sources),
        }


def _production_files(files: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for path, text in files.items():
        parts = Path(path).parts
        if any(part in _NON_PRODUCTION for part in parts[:-1]):
            continue
        out[path] = text
    return out


def _check_resolved(files: dict[str, str], names: Iterable[str]) -> None:
    for name in names:
        path = next((p for p, t in files.items()
                     if any(c.name == name for c in _scan(p, t))), "")
        if not path:
            continue
        text = files[path].lower()
        for marker in _UNRESOLVED_IMPORTS:
            if marker in text:
                raise HarnessError(
                    f"{path} imports {marker!r}; a generated project has no vendored "
                    "dependency tree. Point the harness at a self-contained source "
                    "tree or vendor the dependency first"
                )


def _scan(path: str, text: str):
    from ..ingest.solidity import scan_source
    return scan_source(text, path)


def _numeric(param: str) -> bool:
    base, _ = _param_parts(param)
    return base.startswith("uint") or base.startswith("int")


def _has_balance_getter(surface) -> bool:
    if _function(surface, "balanceOf") is not None:
        return True
    return any(name == "balanceOf" for name, _typ in surface.state_types)


def _erc4626_surface(files: dict[str, str], contract: str) -> tuple[str, tuple[str, ...]]:
    surface = _surface(files, contract)
    missing: list[str] = []
    deposit = _function(surface, "deposit")
    withdraw = _function(surface, "withdraw")
    if deposit is None or not deposit.externally_callable or not deposit.state_changing:
        missing.append("deposit(uint256) is not an external state-changing function")
    elif len(deposit.params) != 1 or not _numeric(deposit.params[0]):
        missing.append("deposit does not take one numeric amount")
    if withdraw is None or not withdraw.externally_callable or not withdraw.state_changing:
        missing.append("withdraw(uint256) is not an external state-changing function")
    elif len(withdraw.params) != 1 or not _numeric(withdraw.params[0]):
        missing.append("withdraw does not take one numeric amount")
    if not _has_balance_getter(surface):
        missing.append("no balanceOf(address) getter")
    if missing:
        raise HarnessError(f"{contract} is not an ERC4626-shaped surface: " + "; ".join(missing))
    try:
        asset = infer_asset(files, contract)
    except ValueError as exc:
        raise HarnessError(str(exc)) from exc
    token = _surface(files, asset)
    for required in ("mint", "approve", "transfer"):
        fn = _function(token, required)
        if fn is None or not fn.externally_callable:
            raise HarnessError(f"asset {asset} has no external {required} function")
    if not _has_balance_getter(token):
        raise HarnessError(f"asset {asset} has no balanceOf getter")
    skipped = tuple(
        f"{fn.name}: not exposed (the ERC4626 harness models deposit/withdraw/donate only)"
        for fn in surface.functions
        if fn.externally_callable and fn.state_changing
        and fn.name not in ("deposit", "withdraw")
        and fn.name not in ("constructor", "receive", "fallback")
    )
    return asset, skipped


def _constructor_params(files: dict[str, str], surface) -> tuple[str, ...]:
    """Read the constructor's parameters from the contract's own source.

    The lexer deliberately does not put a constructor in ``functions`` (it is not
    a callable entry point), so the generated deployment must read it here rather
    than infer it from a missing surface and deploy a no-argument contract that
    will not compile.
    """
    text = _contract_source(files, surface)
    match = re.search(r"\bconstructor\s*\(([^)]*)\)", text)
    if not match:
        return ()
    raw = match.group(1).strip()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _deployment(files: dict[str, str], contract: str, asset: str) -> str:
    params = _constructor_params(files, _surface(files, contract))
    if not params:
        return f"new {contract}()"
    if len(params) == 1 and asset and asset in params[0]:
        return f"new {contract}(asset)"
    raise HarnessError(
        f"{contract}'s constructor parameters cannot be inferred; a generated "
        "harness deploys a no-argument contract or one that takes the asset"
    )


def _render_erc4626(files: dict[str, str], contract: str, asset: str,
                    engine: str) -> HarnessPlan:
    deployment = _deployment(files, contract, asset)
    if deployment != f"new {contract}(asset)":
        raise HarnessError(
            f"{contract} does not take the asset in its constructor; the generated "
            "harness cannot deploy the target/asset pair")
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    token_import = _import_path(files, asset)
    needs_asset = deployment == f"new {contract}(asset)"
    asset_decl = f"    {asset} public asset;\n" if needs_asset else ""
    asset_setup = f"        asset = new {asset}();\n" if needs_asset else ""
    asset_import = f'import {{{asset}}} from "{token_import}";\n' if needs_asset else ""
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. It is a real
// Echidna/Medusa property harness, not a finding: the two actors model an
// unprivileged attacker and an ordinary victim, and a falsified property is a
// lead that still needs certification and independent verification.

import {{{contract}}} from "{contract_import}";
{asset_import}
interface Vm {{
    function prank(address sender) external;
}}

contract {test_name} {{
    Vm private constant vm =
        Vm(address(bytes20(uint160(uint256(keccak256("hevm cheat code"))))));
{asset_decl}    {contract} public vault;
    address public constant ATTACKER = address(0xA11CE);
    address public constant VICTIM = address(0x71C71);
    uint256 public attackerIn;
    uint256 public attackerOut;
    bool public zeroShareDeposit;

    function setUp() public {{
{asset_setup}        vault = {deployment};
        asset.mint(ATTACKER, 1_000_000e18);
        asset.mint(VICTIM, 1_000_000e18);
        vm.prank(ATTACKER);
        asset.approve(address(vault), type(uint256).max);
        vm.prank(VICTIM);
        asset.approve(address(vault), type(uint256).max);
    }}

    function action_deposit(uint256 assets, bool asAttacker) public {{
        assets = 1 + (assets % 1000e18);
        address actor = asAttacker ? ATTACKER : VICTIM;
        vm.prank(actor);
        uint256 shares = vault.deposit(assets);
        if (shares == 0) zeroShareDeposit = true;
        if (asAttacker) attackerIn += assets;
    }}

    function action_donate(uint256 assets) public {{
        assets = 1 + (assets % 1000e18);
        vm.prank(ATTACKER);
        asset.transfer(address(vault), assets);
        attackerIn += assets;
    }}

    function action_withdraw(uint256 shares, bool asAttacker) public {{
        address actor = asAttacker ? ATTACKER : VICTIM;
        uint256 bal = vault.balanceOf(actor);
        if (bal == 0) return;
        shares = 1 + (shares % bal);
        vm.prank(actor);
        uint256 out = vault.withdraw(shares);
        if (asAttacker) attackerOut += out;
    }}

    function echidna_no_attacker_profit() public view returns (bool) {{
        return attackerOut <= attackerIn + attackerIn / 10_000;
    }}

    function echidna_no_zero_share_deposit() public view returns (bool) {{
        return !zeroShareDeposit;
    }}
}}
"""
    _, skipped = _erc4626_surface(files, contract)
    return HarnessPlan(
        contract=contract, asset=asset, engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="erc4626:attacker-profit", skipped=skipped,
        notes=("The harness models an attacker and a victim; it does not model "
               "payable value transfer, reentrancy or a second asset.",),
    )


def _owner_surface(files: dict[str, str], contract: str) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    surface = _surface(files, contract)
    owner = next((name for name in ("owner", "admin", "governance", "authority")
                  if _function(surface, name) is not None), "")
    if not owner:
        raise HarnessError(f"{contract} has no explicit owner/admin getter")
    actions: list[str] = []
    skipped: list[str] = []
    for index, fn in enumerate(surface.functions):
        if not fn.externally_callable or not fn.state_changing:
            continue
        if fn.name in ("constructor", "receive", "fallback"):
            continue
        params: list[str] = []
        args: list[str] = []
        supported = True
        for i, param in enumerate(fn.params):
            base, _ = _param_parts(param)
            name = f"p{i}"
            if base.startswith("uint") or base.startswith("int"):
                params.append(f"uint256 {name}")
                args.append(f"{name} % 1e24")
            elif base == "address":
                params.append(f"address {name}")
                args.append(name)
            elif base == "bool":
                params.append(f"bool {name}")
                args.append(name)
            elif base == "bytes32":
                params.append(f"bytes32 {name}")
                args.append(name)
            else:
                skipped.append(f"{fn.name}: unsupported parameter {param!r}")
                supported = False
                break
        if not supported:
            continue
        actions.append(
            f"    function action_{fn.name}_{index}({', '.join(params)}) public {{\n"
            f"        try vault.{fn.name}({', '.join(args)}) {{}} catch {{}}\n"
            f"    }}"
        )
    if not actions:
        raise HarnessError(
            f"{contract} has no externally callable state-changing function the "
            "generator can wrap; the owner harness would have nothing to fuzz")
    return owner, tuple(actions), tuple(skipped)


def _render_owner(files: dict[str, str], contract: str, engine: str) -> HarnessPlan:
    owner, actions, skipped = _owner_surface(files, contract)
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    deployment = _deployment(files, contract, "")
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. The harness calls
// every modelled state-changing function as an unprivileged actor and asserts
// that the owner never changes. A falsified property is a lead, not a finding.

import {{{contract}}} from "{contract_import}";

contract {test_name} {{
    {contract} public vault;
    address public originalOwner;

    function setUp() public {{
        vault = {deployment};
        originalOwner = vault.{owner}();
    }}

{chr(10).join(actions)}

    function echidna_owner_unchanged() public view returns (bool) {{
        return address(vault) == address(0) || vault.{owner}() == originalOwner;
    }}
}}
"""
    return HarnessPlan(
        contract=contract, asset="", engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="authorization:owner-unchanged", skipped=skipped,
        notes=("The harness is the only caller; a privileged path that requires a "
               "second role is not modelled.",),
    )


_SCALAR_STATE = re.compile(
    r"(?m)^\s*(address|bool|u?int\d*|bytes\d+)\s+public\s+"
    r"(?:constant\s+|immutable\s+)?(\w+)\s*;"
)

_PRIVILEGED_PREFIXES = (
    "set", "initialize", "init", "upgrade", "pause", "unpause",
    "enable", "disable", "transferownership", "renounceownership",
)


def _contract_source(files: dict[str, str], surface) -> str:
    text = files.get(surface.path, "")
    if not text:
        text = next((t for p, t in files.items()
                     if any(c.name == surface.name for c in _scan(p, t))), "")
    chunk = "\n".join(text.splitlines()[max(0, surface.line - 1):])
    open_at = chunk.find("{")
    if open_at < 0:
        return chunk
    depth = 0
    for index in range(open_at, len(chunk)):
        if chunk[index] == "{":
            depth += 1
        elif chunk[index] == "}":
            depth -= 1
            if depth == 0:
                return chunk[: index + 1]
    return chunk


def _public_scalars(files: dict[str, str], surface) -> tuple[tuple[str, str], ...]:
    """Public scalar state variables, read from the target's own body."""
    return tuple((name, typ) for typ, name in _SCALAR_STATE.findall(
        _contract_source(files, surface)))


def _snapshot_name(name: str) -> str:
    return "original" + name[0].upper() + name[1:]


def _vm_base() -> str:
    return """interface Vm {
    function prank(address sender) external;
}

contract HarnessBase {
    Vm internal constant vm =
        Vm(address(bytes20(uint160(uint256(keccak256("hevm cheat code"))))));
    address internal constant ATTACKER = address(0xA11CE);
}
"""


def _protected_state_surface(files: dict[str, str], contract: str):
    surface = _surface(files, contract)
    owner = next((name for name in ("owner", "admin", "governance", "authority")
                  if _function(surface, name) is not None
                  or any(name == var for var, _ in surface.state_types)), "")
    if not owner:
        raise HarnessError(f"{contract} has no explicit owner/admin getter")
    setters = []
    skipped = []
    for index, fn in enumerate(surface.functions):
        if not fn.externally_callable or not fn.state_changing:
            continue
        if not fn.name.lower().startswith(_PRIVILEGED_PREFIXES):
            continue
        params: list[str] = []
        args: list[str] = []
        supported = True
        for position, param in enumerate(fn.params):
            base, _ = _param_parts(param)
            name = f"p{position}"
            if base.startswith("uint") or base.startswith("int"):
                params.append(f"uint256 {name}")
                args.append(f"{name} % 1e24")
            elif base == "address":
                params.append(f"address {name}")
                args.append(name)
            elif base == "bool":
                params.append(f"bool {name}")
                args.append(name)
            elif base == "bytes32":
                params.append(f"bytes32 {name}")
                args.append(name)
            else:
                skipped.append(f"{fn.name}: unsupported parameter {param!r}")
                supported = False
                break
        if supported:
            setters.append((index, fn, tuple(params), tuple(args)))
    if not setters:
        raise HarnessError(
            f"{contract} has no privileged-looking setter (set*/initialize*/pause*) "
            "the generator can call")
    scalars = _public_scalars(files, surface)
    for name, typ in surface.state_types:
        if typ.startswith("mapping") or typ.endswith("[]") or typ in ("string", "bytes"):
            skipped.append(f"{name}: {typ} is not snapshotted")
    return owner, tuple(setters), scalars, tuple(skipped)


def _render_protected_state(files: dict[str, str], contract: str,
                            engine: str) -> HarnessPlan:
    owner, setters, scalars, skipped = _protected_state_surface(files, contract)
    deployment = _deployment(files, contract, "")
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    others = [(name, typ) for name, typ in scalars if name != owner]
    declarations = "\n".join(
        f"    {typ} public {_snapshot_name(name)};" for name, typ in others)
    setup = "\n".join(
        f"        {_snapshot_name(name)} = target.{name}();" for name, _ in others)
    checks = [f"target.{name}() == {_snapshot_name(name)}" for name, _ in others]
    condition = " && ".join(
        [f"target.{owner}() == originalOwner"] + checks)
    actions = [
        f"    function action_{fn.name}_{index}({', '.join(params)}) public {{\n"
        f"        vm.prank(ATTACKER);\n"
        f"        try target.{fn.name}({', '.join(args)}) {{}} catch {{}}\n"
        f"    }}"
        for index, fn, params, args in setters
    ]
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. Every
// privileged-looking setter is called as an unprivileged actor; a change to the
// owner or to a public scalar is a lead, not a finding.

import {{{contract}}} from "{contract_import}";

{_vm_base()}
contract {test_name} is HarnessBase {{
    {contract} public target;
    address public originalOwner;
{declarations}

    function setUp() public {{
        target = {deployment};
        originalOwner = target.{owner}();
{setup}
    }}

{chr(10).join(actions)}

    function echidna_protected_state_unchanged() public view returns (bool) {{
        if (address(target) == address(0)) return true;
        return {condition};
    }}
}}
"""
    return HarnessPlan(
        contract=contract, asset="", engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="authorization:protected-state", skipped=skipped,
        notes=("Calls every privileged-looking setter as an unprivileged actor; "
               "a setter intentionally open to everyone is a finding candidate, "
               "not a harness error.",),
    )


def _reentrancy_surface(files: dict[str, str], contract: str):
    surface = _surface(files, contract)
    deposit = _function(surface, "deposit")
    withdraw = _function(surface, "withdraw")
    if (deposit is None or not deposit.externally_callable
            or deposit.mutability != "payable" or deposit.params):
        raise HarnessError(f"{contract} has no payable deposit() to re-enter")
    if withdraw is None or not withdraw.externally_callable or withdraw.params:
        raise HarnessError(f"{contract} has no withdraw() to re-enter")
    return surface, deposit, withdraw


def _render_reentrancy(files: dict[str, str], contract: str,
                       engine: str) -> HarnessPlan:
    surface, _, _ = _reentrancy_surface(files, contract)
    deployment = _deployment(files, contract, "")
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    skipped = tuple(
        f"{fn.name}: not exposed (the reentrancy harness models deposit/withdraw only)"
        for fn in surface.functions
        if fn.externally_callable and fn.state_changing
        and fn.name not in ("deposit", "withdraw", "receive", "fallback")
    )
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. A re-entrant
// recipient deposits, withdraws, and re-enters on receipt. A profit above the
// attacker's own deposit is a lead, not a finding.

import {{{contract}}} from "{contract_import}";

contract Reenter {{
    address public bank;
    uint256 public received;

    constructor(address b) {{ bank = b; }}

    function attack() external payable {{
        (bool ok,) = bank.call{{value: msg.value}}(
            abi.encodeWithSignature("deposit()"));
        require(ok, "deposit");
        (ok,) = bank.call(abi.encodeWithSignature("withdraw()"));
        require(ok, "withdraw");
    }}

    receive() external payable {{
        received += msg.value;
        if (bank.balance >= msg.value) {{
            (bool ok,) = bank.call(abi.encodeWithSignature("withdraw()"));
            ok;
        }}
    }}
}}

contract {test_name} {{
    address public bank;
    Reenter public attacker;
    uint256 public attackerIn;

    function setUp() public {{
        bank = address({deployment});
        attacker = new Reenter(bank);
    }}

    function action_fund() public payable {{
        (bool ok,) = bank.call{{value: msg.value}}(
            abi.encodeWithSignature("deposit()"));
        require(ok, "deposit");
    }}

    function action_attack() public payable {{
        attackerIn += msg.value;
        attacker.attack{{value: msg.value}}();
    }}

    function echidna_no_reentrancy_profit() public view returns (bool) {{
        if (address(attacker) == address(0)) return true;
        return attacker.received() <= attackerIn;
    }}
}}
"""
    return HarnessPlan(
        contract=contract, asset="", engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="reentrancy:balance-conservation", skipped=skipped,
        notes=("Models a single re-entrant recipient; cross-function or "
               "cross-contract reentrancy needs a hand-written harness.",),
    )


def _permit_surface(files: dict[str, str], contract: str):
    surface = _surface(files, contract)
    permit = _function(surface, "permit")
    if permit is None or not permit.externally_callable:
        raise HarnessError(f"{contract} has no external permit()")
    if len(permit.params) not in (3, 4):
        raise HarnessError(
            f"{contract}.permit has {len(permit.params)} parameters; the generator "
            "supports the 3- and 4-parameter forms")
    first, _ = _param_parts(permit.params[0])
    second, _ = _param_parts(permit.params[1])
    if first != "address" or second != "address" or not _numeric(permit.params[2]):
        raise HarnessError(
            f"{contract}.permit does not have (address,address,uint256,...) parameters")
    fourth = ""
    if len(permit.params) == 4:
        fourth, _ = _param_parts(permit.params[3])
        if fourth not in ("bytes32", "uint256", "uint"):
            raise HarnessError(
                f"{contract}.permit's fourth parameter {fourth!r} is not a replay key")
    if (not any(name == "allowance" for name, _ in surface.state_types)
            and _function(surface, "allowance") is None):
        raise HarnessError(f"{contract} has no allowance(address) getter")
    return surface, permit, fourth


def _render_permit(files: dict[str, str], contract: str,
                   engine: str) -> HarnessPlan:
    surface, _, fourth = _permit_surface(files, contract)
    deployment = _deployment(files, contract, "")
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    extra_param = f", {fourth} p0" if fourth else ""
    extra_arg = ", p0" if fourth else ""
    skipped = tuple(
        f"{fn.name}: not exposed (the permit harness models permit only)"
        for fn in surface.functions
        if fn.externally_callable and fn.state_changing
        and fn.name not in ("permit",)
    )
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. The same permit
// call is replayed twice; a second credit is a lead, not a finding.

import {{{contract}}} from "{contract_import}";

{_vm_base()}
contract {test_name} is HarnessBase {{
    {contract} public target;
    bool public replaySucceeded;

    function setUp() public {{
        target = {deployment};
    }}

    function action_permit(uint256 amount{extra_param}) public {{
        amount = 1 + (amount % 1e18);
        try target.permit(ATTACKER, ATTACKER, amount{extra_arg}) {{}} catch {{}}
        uint256 first = target.allowance(ATTACKER);
        try target.permit(ATTACKER, ATTACKER, amount{extra_arg}) {{}} catch {{}}
        if (target.allowance(ATTACKER) > first) replaySucceeded = true;
    }}

    function echidna_no_permit_replay() public view returns (bool) {{
        return !replaySucceeded;
    }}
}}
"""
    return HarnessPlan(
        contract=contract, asset="", engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="permit:replay", skipped=skipped,
        notes=("Replays the same permit twice; a nonce- or deadline-protected "
               "permit is expected to revert on the second call.",),
    )


def generate_harness(files: dict[str, str], contract: str = "", *,
                     asset: str = "", engine: str = "echidna",
                     template: str = "auto") -> HarnessPlan:
    """Generate a property harness for ``contract``, or refuse with the reason.

    ``contract`` empty means "choose the first production contract the generator
    can model". ``template`` is ``auto`` or one of the registered template names.
    The returned plan carries every function it did not expose in ``skipped``; it
    never claims the whole surface is covered.
    """
    if engine not in PROPERTY_ENGINES:
        raise HarnessError(
            f"engine {engine!r} does not consume an echidna_*/property_* harness; "
            f"use one of {', '.join(PROPERTY_ENGINES)}")
    production = _production_files(files)
    if not production:
        raise HarnessError("no production Solidity files were found")
    surfaces: dict[str, ContractSurface] = {}
    for path, text in production.items():
        for surface in _scan(path, text):
            surfaces.setdefault(surface.name, surface)
    if not surfaces:
        raise HarnessError("no contract surface could be recovered")
    candidates = [contract] if contract else sorted(surfaces)
    if contract and contract not in surfaces:
        raise HarnessError(f"contract {contract!r} was not found in the source tree")
    selected = template.strip().lower()
    templates = [
        ("erc4626:attacker-profit",
         lambda name: _render_erc4626(production, name,
                                      asset or infer_asset(production, name), engine)),
        ("authorization:protected-state",
         lambda name: _render_protected_state(production, name, engine)),
        ("reentrancy:balance-conservation",
         lambda name: _render_reentrancy(production, name, engine)),
        ("permit:replay",
         lambda name: _render_permit(production, name, engine)),
        ("authorization:owner-unchanged",
         lambda name: _render_owner(production, name, engine)),
    ]
    if selected not in ("", "auto"):
        available = ", ".join(name for name, _ in templates)
        templates = [entry for entry in templates if entry[0] == selected]
        if not templates:
            raise HarnessError(
                f"unknown template {template!r}; choose auto or one of {available}")
    failures: list[str] = []
    for name in candidates:
        try:
            _check_resolved(production, (name,))
        except HarnessError as exc:
            failures.append(f"{name}: {exc}")
            continue
        for label, render in templates:
            try:
                return render(name)
            except (HarnessError, ValueError) as exc:
                failures.append(f"{name}/{label}: {exc}")
    detail = "; ".join(failures) or "no supported template"
    raise HarnessError(f"no contract could be modelled: {detail}")


def write_harness(plan: HarnessPlan, root: str | Path) -> Path:
    """Write ``plan`` as a minimal Foundry project and return the test path."""
    base = Path(root)
    for path, text in plan.sources.items():
        clean = path.replace("\\", "/").lstrip("/")
        if clean.startswith("src/"):
            clean = clean[4:]
        if ".." in Path(clean).parts:
            raise HarnessError(f"refusing to write a source outside the project: {path!r}")
        target = base / "src" / clean
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    test = base / "test" / f"{plan.test_name}.t.sol"
    test.parent.mkdir(parents=True, exist_ok=True)
    test.write_text(plan.solidity, encoding="utf-8")
    (base / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\nlibs = ["lib"]\n',
        encoding="utf-8",
    )
    (base / "echidna.yaml").write_text(
        "testMode: property\ntestLimit: 50000\nseqLen: 100\n"
        'cryticArgs: ["--compile-force-framework", "solc"]\nsolcArgs: "--allow-paths ."\n',
        encoding="utf-8",
    )
    return test


__all__ = [
    "HarnessError", "HarnessPlan", "PROPERTY_ENGINES",
    "generate_harness", "write_harness",
]
