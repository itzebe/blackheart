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
  * a donation-triggered flash-loan DoS harness (a donation must not make a
    core flash loan revert), and
  * an owner-unchanged fallback for an owner surface with no setter;
  * a differential oracle-manipulation pair (target/control + two oracles);
  * the real Aave stata wrapper behind a UUPS proxy with constructor mocks;
  * a solvency pair (a bank that pays without decrementing the balance);
  * a governance pair (a vote that reads the current balance, not the snapshot).

It resolves a project's ``remappings.txt`` and copies its ``lib``/``node_modules``
when given the project root, and it initializes a no-argument upgradeable target
through its ``initialize(...)``.

The output is a *lead generator*, never a verdict. A property that survives is
"not falsified within the budget", and every function the harness does not
expose is named in ``skipped`` rather than silently treated as safe.
"""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from ..ingest.solidity import ContractSurface
from ..ingest.ast_property import derive_properties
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


def _remapping_covers(project_root: str | Path, marker: str) -> bool:
    base = Path(project_root)
    remap = base / "remappings.txt"
    if remap.is_file():
        for line in remap.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            prefix, target = line.split("=", 1)
            if marker in prefix or prefix in marker:
                if (base / target).exists():
                    return True
    for dep in ("lib", "node_modules"):
        if (base / dep / marker.strip("/")).exists():
            return True
    return False


def _check_resolved(files: dict[str, str], names: Iterable[str],
                    project_root: str | Path = "") -> None:
    for name in names:
        path = next((p for p, t in files.items()
                     if any(c.name == name for c in _scan(p, t))), "")
        if not path:
            continue
        text = files[path].lower()
        for marker in _UNRESOLVED_IMPORTS:
            if marker in text:
                if project_root and _remapping_covers(project_root, marker):
                    continue
                raise HarnessError(
                    f"{path} imports {marker!r}; a generated project has no vendored "
                    "dependency tree. Point the harness at a self-contained source "
                    "tree, or pass the project root so its remappings.txt and lib/ "
                    "are copied"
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


def _amount_and_receiver(fn) -> Optional[bool]:
    """``False`` for ``fn(uint256)``, ``True`` for ``fn(uint256,address)``."""
    if not fn.params or not _numeric(fn.params[0]):
        return None
    if len(fn.params) == 1:
        return False
    if len(fn.params) == 2:
        base, _ = _param_parts(fn.params[1])
        if base == "address":
            return True
    return None


def _erc4626_surface(files: dict[str, str], contract: str
                     ) -> tuple[str, tuple[str, ...], bool, bool]:
    surface = _surface(files, contract)
    missing: list[str] = []
    deposit = _function(surface, "deposit")
    withdraw = _function(surface, "withdraw")
    deposit_receiver = _amount_and_receiver(deposit) if deposit else None
    withdraw_receiver = _amount_and_receiver(withdraw) if withdraw else None
    if deposit is None or not deposit.externally_callable or not deposit.state_changing:
        missing.append("deposit(uint256[,address]) is not an external state-changing function")
    elif deposit_receiver is None:
        missing.append("deposit does not take a numeric amount (and optional receiver)")
    if deposit is not None and not deposit.returns:
        missing.append("deposit does not return shares")
    if withdraw is None or not withdraw.externally_callable or not withdraw.state_changing:
        missing.append("withdraw(uint256[,address]) is not an external state-changing function")
    elif withdraw_receiver is None:
        missing.append("withdraw does not take a numeric amount (and optional receiver)")
    if withdraw is not None and not withdraw.returns:
        missing.append("withdraw does not return assets")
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
    return asset, skipped, bool(deposit_receiver), bool(withdraw_receiver)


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
    if not asset:
        raise HarnessError(
            f"{contract}'s constructor takes arguments but no asset was inferred")
    args: list[str] = []
    seen_asset = False
    for param in params:
        base, _ = _param_parts(param)
        if base == asset or asset in param:
            args.append("asset")
            seen_asset = True
        elif base == "address":
            args.append("address(this)")
        else:
            raise HarnessError(
                f"{contract}'s constructor parameter {param!r} cannot be inferred; "
                "a generated harness deploys a no-argument contract, one that takes "
                "the asset, or the asset plus address arguments")
    if not seen_asset:
        raise HarnessError(
            f"{contract}'s constructor does not take the inferred asset {asset}")
    return f"new {contract}({', '.join(args)})"


def _initializer(files: dict[str, str], contract: str, asset: str) -> str:
    surface = _surface(files, contract)
    init = _function(surface, "initialize")
    if init is None or not init.externally_callable:
        return ""
    args: list[str] = []
    for position, param in enumerate(init.params):
        base, _ = _param_parts(param)
        if asset and (base == asset or asset in param):
            args.append("asset")
        elif base == "address":
            args.append("address(this)")
        elif base == "string":
            args.append('"Blackheart Harness"' if position else '"BLACKHEART"')
        elif base == "bool":
            args.append("false")
        elif base.startswith("uint") or base.startswith("int"):
            args.append("0")
        else:
            raise HarnessError(
                f"{contract}.initialize parameter {param!r} cannot be inferred")
    return f"vault.initialize({', '.join(args)});"


def _render_erc4626(files: dict[str, str], contract: str, asset: str,
                    engine: str) -> HarnessPlan:
    _, _, deposit_receiver, withdraw_receiver = _erc4626_surface(files, contract)
    deployment = _deployment(files, contract, asset)
    initializer = _initializer(files, contract, asset)
    if "asset" not in deployment and not initializer:
        raise HarnessError(
            f"{contract} does not take the asset in its constructor; the generated "
            "harness cannot deploy the target/asset pair")
    initializer_line = f"        {initializer}\n" if initializer else ""
    deposit_args = "assets" + (", actor" if deposit_receiver else "")
    withdraw_args = "shares" + (", actor" if withdraw_receiver else "")
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    token_import = _import_path(files, asset)
    asset_decl = f"    {asset} public asset;\n"
    asset_setup = f"        asset = new {asset}();\n"
    asset_import = f'import {{{asset}}} from "{token_import}";\n' 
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
{initializer_line}        asset.mint(ATTACKER, 1_000_000e18);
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
        uint256 shares = vault.deposit({deposit_args});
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
        uint256 out = vault.withdraw({withdraw_args});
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
    _, skipped, _, _ = _erc4626_surface(files, contract)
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
                  if _public_getter(surface, name)), "")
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



def _public_getter(surface, name: str, *, mapping: bool = False) -> bool:
    """True when ``name`` is an explicit getter or a public state-variable getter."""
    if _function(surface, name) is not None:
        return True
    for var, typ in surface.state_types:
        if var != name:
            continue
        compact = "".join(typ.split())
        if mapping:
            return compact.startswith("mapping(address=>")
        return compact.startswith(("uint", "int", "address", "bool"))
    return False


def _render_token_conservation(files: dict[str, str], contract: str,
                               engine: str, ast: dict | None = None) -> HarnessPlan:
    """Template-free token harness: an unprivileged caller must not change supply."""
    surface = _surface(files, contract)
    if surface.kind != "contract":
        raise HarnessError(
            f"{contract} is a {surface.kind}, not a deployable contract")
    props = derive_properties(ast, contract) if ast else []
    supply_prop = next((p for p in props if p.kind == "supply-conservation"), None)
    owner_prop = next((p for p in props if p.kind == "owner-unchanged"), None)
    if not (supply_prop or _public_getter(surface, "totalSupply")):
        raise HarnessError(
            f"{contract} has no explicit totalSupply()/balanceOf() surface")
    if not (_public_getter(surface, "balanceOf", mapping=True) or supply_prop):
        raise HarnessError(
            f"{contract} has no explicit totalSupply()/balanceOf() surface")
    supply_getter = supply_prop.getter if supply_prop else "totalSupply"
    deployment = _deployment(files, contract, "")
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    actions: list[str] = []
    skipped: list[str] = []
    for fn in surface.functions:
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
        arg_suffix = f", {', '.join(args)}" if args else ""
        actions.append(
            f"    function action_{fn.name}_{len(actions)}({', '.join(params)}) public {{\n"
            f"        caller.call(address(token), abi.encodeWithSelector(\n"
            f"            token.{fn.name}.selector{arg_suffix}));\n"
            f"    }}")
    if not actions:
        raise HarnessError(
            f"{contract} has no externally callable state-changing function the "
            "generator can wrap")
    owner = (owner_prop.getter if owner_prop else
             next((name for name in ("owner", "admin", "governance", "authority")
                   if _public_getter(surface, name)), ""))
    owner_state = "    address public initialOwner;\n" if owner else ""
    owner_setup = f"        initialOwner = token.{owner}();\n" if owner else ""
    owner_property = (
        f"\n    function echidna_owner_unchanged() public view returns (bool) {{\n"
        f"        return address(token) == address(0) || token.{owner}() == initialOwner;\n"
        f"    }}\n" if owner else "")
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. Template-free token
// harness: every state-changing function is called by an unprivileged caller and
// the property asserts that totalSupply never changes. A falsified property is a
// lead, not a finding.

import {{{contract}}} from "{contract_import}";

contract TokenCaller {{
    function call(address target, bytes calldata data) external returns (bool) {{
        (bool ok,) = target.call(data);
        return ok;
    }}
}}

contract {test_name} {{
    {contract} public token;
    TokenCaller public caller;
    uint256 public initialSupply;
{owner_state}
    function setUp() public {{
        token = {deployment};
        caller = new TokenCaller();
        initialSupply = token.{supply_getter}();
{owner_setup}    }}

{chr(10).join(actions)}

    function echidna_total_supply_unchanged() public view returns (bool) {{
        return address(token) == address(0) || token.{supply_getter}() == initialSupply;
    }}
{owner_property}}}
"""
    return HarnessPlan(
        contract=contract, asset="", engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="generic:token-conservation", skipped=tuple(skipped),
        notes=("The harness is the only caller; a mint or owner change restricted "
               "to a role the unprivileged caller does not hold is not modelled as "
               "a finding. The owner getter, when present, is also asserted "
               "unchanged.",),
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


def _donation_dos_surface(files: dict[str, str], contract: str):
    surface = _surface(files, contract)
    flash = _function(surface, "flashLoan")
    deposit = _function(surface, "deposit")
    if flash is None or not flash.externally_callable:
        raise HarnessError(f"{contract} has no external flashLoan()")
    if len(flash.params) != 4:
        raise HarnessError(
            f"{contract}.flashLoan has {len(flash.params)} parameters; the "
            "generator supports flashLoan(address,address,uint256,bytes)")
    first, _ = _param_parts(flash.params[0])
    second, _ = _param_parts(flash.params[1])
    fourth, _ = _param_parts(flash.params[3])
    if (first != "address" or second != "address"
            or not _numeric(flash.params[2])
            or fourth not in ("bytes", "bytes32")):
        raise HarnessError(
            f"{contract}.flashLoan does not have "
            "(address,address,uint256,bytes) parameters")
    if (deposit is None or not deposit.externally_callable
            or not deposit.params or not _numeric(deposit.params[0])):
        raise HarnessError(f"{contract} has no deposit(uint256[,address])")
    deposit_receiver = False
    if len(deposit.params) == 2:
        base, _ = _param_parts(deposit.params[1])
        if base != "address":
            raise HarnessError(f"{contract}.deposit's second parameter is not a receiver")
        deposit_receiver = True
    elif len(deposit.params) != 1:
        raise HarnessError(f"{contract}.deposit has an unsupported signature")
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
    return surface, asset, deposit_receiver


def _render_donation_dos(files: dict[str, str], contract: str,
                         engine: str) -> HarnessPlan:
    surface, asset, deposit_receiver = _donation_dos_surface(files, contract)
    deployment = _deployment(files, contract, asset)
    if "asset" not in deployment:
        raise HarnessError(
            f"{contract} does not take the asset in its constructor; the generated "
            "harness cannot deploy the target/asset pair")
    test_name = f"{contract}{engine.title()}Harness"
    contract_import = _import_path(files, contract)
    token_import = _import_path(files, asset)
    deposit_args = "1_000e18" + (", address(this)" if deposit_receiver else "")
    skipped = tuple(
        f"{fn.name}: not exposed (the donation-DoS harness models "
        "deposit/donate/flashLoan only)"
        for fn in surface.functions
        if fn.externally_callable and fn.state_changing
        and fn.name not in ("deposit", "flashLoan")
    )
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. A donation must
// not make a core flash loan revert; a false property is a liveness lead, not a
// finding.

import {{{contract}}} from "{contract_import}";
import {{{asset}}} from "{token_import}";

interface IERC20Like {{
    function approve(address spender, uint256 amount) external returns (bool);
}}

contract FlashReceiver {{
    function onFlashLoan(address, address token, uint256 amount, uint256 fee,
                         bytes calldata) external returns (bytes32) {{
        IERC20Like(token).approve(msg.sender, amount + fee);
        return keccak256("IERC3156FlashBorrower.onFlashLoan");
    }}
}}

contract {test_name} {{
    {contract} public vault;
    {asset} public asset;
    FlashReceiver public receiver;
    bool public donated;

    function setUp() public {{
        asset = new {asset}();
        vault = {deployment};
        receiver = new FlashReceiver();
        asset.mint(address(this), 1_000_000e18);
        asset.approve(address(vault), type(uint256).max);
        vault.deposit({deposit_args});
    }}

    function action_donate(uint256 amount) public {{
        amount = 1 + (amount % 1_000e18);
        asset.transfer(address(vault), amount);
        donated = true;
    }}

    function echidna_flash_loan_survives_donation() public returns (bool) {{
        if (!donated) return true;
        try vault.flashLoan(address(receiver), address(asset), 1, "") {{
            return true;
        }} catch {{
            return false;
        }}
    }}
}}
"""
    return HarnessPlan(
        contract=contract, asset=asset, engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="denial-of-service:donation-breaks-flashloan", skipped=skipped,
        notes=("A liveness check: an unprivileged donation must not make a core "
               "flash loan revert. A falsification is a lead, not a finding.",),
    )


def _lending_pair_surface(files: dict[str, str], target: str,
                          control: str, oracle: str,
                          control_oracle: str) -> tuple[str, str]:
    """Validate a lending target/control pair and return (collateral, debt)."""
    for name in (target, control):
        surface = _surface(files, name)
        for required in ("depositCollateral", "borrow"):
            fn = _function(surface, required)
            if fn is None or not fn.externally_callable or not fn.state_changing:
                raise HarnessError(f"{name} has no external {required}()")
            if not fn.params or not _numeric(fn.params[0]):
                raise HarnessError(f"{name}.{required} does not take a numeric amount")
        for getter in ("collateralOf", "debtOf"):
            if not any(var == getter for var, _ in surface.state_types):
                raise HarnessError(f"{name} has no {getter}(address) getter")
        params = _constructor_params(files, surface)
        if len(params) != 3:
            raise HarnessError(
                f"{name}'s constructor does not take (collateral, debt, oracle)")
    for name in (oracle, control_oracle):
        surface = _surface(files, name)
        if _function(surface, "setReserves") is None:
            raise HarnessError(f"{name} has no setReserves(uint256,uint256)")
        if _function(surface, "price") is None:
            raise HarnessError(f"{name} has no price(address)")
    target_params = _constructor_params(files, _surface(files, target))
    collateral, _ = _param_parts(target_params[0])
    debt, _ = _param_parts(target_params[1])
    for token in (collateral, debt):
        surface = _surface(files, token)
        for required in ("mint", "approve", "transfer"):
            fn = _function(surface, required)
            if fn is None or not fn.externally_callable:
                raise HarnessError(f"{token} has no external {required} function")
        if not _has_balance_getter(surface):
            raise HarnessError(f"{token} has no balanceOf getter")
    return collateral, debt


def _simple_deployment(files: dict[str, str], contract: str) -> str:
    params = _constructor_params(files, _surface(files, contract))
    if not params:
        return f"new {contract}()"
    if len(params) == 1 and _numeric(params[0]):
        return f"new {contract}(0)"
    raise HarnessError(f"{contract}'s constructor cannot be inferred")


def _oracle_deployment(files: dict[str, str], contract: str) -> str:
    params = _constructor_params(files, _surface(files, contract))
    if len(params) == 1 and _numeric(params[0]):
        return f"new {contract}(1e18)"
    if len(params) == 2 and all(_numeric(param) for param in params):
        return f"new {contract}(1000, 1000)"
    raise HarnessError(f"{contract}'s constructor cannot be inferred")


def _render_oracle_pair(files: dict[str, str], target: str, control: str,
                        oracle: str, control_oracle: str,
                        engine: str) -> HarnessPlan:
    if not (control and oracle and control_oracle):
        raise HarnessError(
            "lending:oracle-manipulation needs control, oracle and control_oracle")
    collateral, debt = _lending_pair_surface(
        files, target, control, oracle, control_oracle)
    test_name = f"{target}{control}{engine.title()}Harness"
    imports: dict[str, list[str]] = {}
    for symbol, path in (
        (target, _import_path(files, target)),
        (control, _import_path(files, control)),
        (collateral, _import_path(files, collateral)),
        (debt, _import_path(files, debt)),
        (oracle, _import_path(files, oracle)),
        (control_oracle, _import_path(files, control_oracle)),
    ):
        symbols = imports.setdefault(path, [])
        if symbol not in symbols:
            symbols.append(symbol)
    import_lines = "\n".join(
        f'import {{{", ".join(symbols)}}} from "{path}";'
        for path, symbols in imports.items())
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. It is a real
// differential property harness: the same attack runs against the target and
// the control, and the target must not borrow more than the control. A
// falsification is a lead, not a finding.

{import_lines}

interface Vm {{
    function prank(address sender) external;
}}

interface ILendingMarket {{
    function depositCollateral(uint256 amount) external;
    function borrow(uint256 amount) external;
    function debtOf(address account) external view returns (uint256);
}}

interface IOracle {{
    function setReserves(uint256 r0, uint256 r1) external;
}}

contract {test_name} {{
    Vm private constant vm =
        Vm(address(bytes20(uint160(uint256(keccak256("hevm cheat code"))))));
    {collateral} public collateral;
    {debt} public debt;
    {oracle} public targetOracle;
    {control_oracle} public controlOracle;
    {target} public target;
    {control} public control;
    address public constant ATTACKER = address(0xA11CE);

    constructor() {{
        collateral = {_simple_deployment(files, collateral)};
        debt = {_simple_deployment(files, debt)};
        targetOracle = {_oracle_deployment(files, oracle)};
        controlOracle = {_oracle_deployment(files, control_oracle)};
        target = new {target}(collateral, debt, targetOracle);
        control = new {control}(collateral, debt, controlOracle);
        collateral.mint(ATTACKER, 100e18);
        debt.mint(address(target), 1_000_000e18);
        debt.mint(address(control), 1_000_000e18);
    }}

    function _attack(address market, address oracle, uint256 amount) internal {{
        vm.prank(ATTACKER);
        collateral.approve(market, amount);
        vm.prank(ATTACKER);
        ILendingMarket(market).depositCollateral(amount);
        IOracle(oracle).setReserves(1, 1000);
        vm.prank(ATTACKER);
        try ILendingMarket(market).borrow(amount * 500) {{}} catch {{}}
    }}

    function action_attack(uint256 amount) public {{
        amount = 1 + (amount % 50e18);
        _attack(address(target), address(targetOracle), amount);
        _attack(address(control), address(controlOracle), amount);
    }}

    function echidna_no_borrow_beyond_true_ltv() public view returns (bool) {{
        return target.debtOf(ATTACKER) <= control.debtOf(ATTACKER);
    }}
}}
"""
    return HarnessPlan(
        contract=target, asset=collateral, engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="lending:oracle-manipulation",
        skipped=("The harness models depositCollateral, one oracle move and "
                 "borrow; it does not model repay, liquidation or a second "
                 "collateral asset.",),
        notes=("A differential check: the target must not borrow more than the "
               "control for the same collateral and oracle move. A falsification "
               "is a lead, not a finding.",),
    )


def _render_aave_wrapper(files: dict[str, str], target: str,
                         engine: str) -> HarnessPlan:
    """Deploy a real Aave stata wrapper behind a UUPS proxy with minimal mocks."""
    if target != "AaveV3ATokenWrapper":
        raise HarnessError(
            "aave:stata-wrapper only models AaveV3ATokenWrapper")
    surface = _surface(files, target)
    initializer = _function(surface, "initialize")
    if initializer is None or not initializer.externally_callable:
        raise HarnessError(f"{target} has no external initialize(...)")
    params = _constructor_params(files, surface)
    if len(params) != 4:
        raise HarnessError(
            f"{target}'s constructor does not take (evc, factory, pool, rewards)")
    test_name = f"{target}{engine.title()}Harness"
    target_import = _import_path(files, target)
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Generated by BLACKHEART from the recovered source surface. It deploys the
// real Aave wrapper behind a UUPS proxy with minimal EVC/factory/pool/aToken
// mocks, then runs the standard deposit/withdraw attacker property. A passing
// property is a negative on this wrapper, never safety.

import {{{target}}} from "{target_import}";
import {{ERC1967Proxy}} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {{IPool}} from "aave-v3/interfaces/IPool.sol";
import {{IRewardsController}} from "aave-v3/extensions/stata-token/StataTokenV2.sol";

contract MockUnderlying {{
    string public name = "Underlying";
    string public symbol = "UND";
    uint8 public decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {{
        balanceOf[to] += amount;
    }}

    function approve(address spender, uint256 amount) external returns (bool) {{
        allowance[msg.sender][spender] = amount;
        return true;
    }}

    function transfer(address to, uint256 amount) external returns (bool) {{
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }}

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {{
        require(allowance[from][msg.sender] >= amount);
        allowance[from][msg.sender] -= amount;
        require(balanceOf[from] >= amount);
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }}
}}

contract MockAToken {{
    address public immutable POOL;
    address public immutable UNDERLYING;
    mapping(address => uint256) public balanceOf;

    constructor(address pool, address underlying) {{
        POOL = pool;
        UNDERLYING = underlying;
    }}

    function UNDERLYING_ASSET_ADDRESS() external view returns (address) {{
        return UNDERLYING;
    }}

    function mint(address to, uint256 amount) external {{
        balanceOf[to] += amount;
    }}

    function burn(address from, uint256 amount) external {{
        balanceOf[from] -= amount;
    }}

    function transfer(address to, uint256 amount) external returns (bool) {{
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }}

    function approve(address, uint256) external pure returns (bool) {{
        return true;
    }}
}}

contract MockProvider {{}}

contract MockPool {{
    address public immutable ADDRESSES_PROVIDER;
    MockAToken public aToken;
    MockUnderlying public underlying;

    constructor() {{
        ADDRESSES_PROVIDER = address(new MockProvider());
    }}

    function setAToken(MockAToken a, MockUnderlying u) external {{
        aToken = a;
        underlying = u;
    }}

    function deposit(address asset, uint256 amount, address onBehalfOf, uint16) external {{
        MockUnderlying(asset).transferFrom(msg.sender, address(this), amount);
        aToken.mint(onBehalfOf, amount);
    }}

    function supply(address asset, uint256 amount, address onBehalfOf, uint16) external {{
        MockUnderlying(asset).transferFrom(msg.sender, address(this), amount);
        aToken.mint(onBehalfOf, amount);
    }}

    function withdraw(address asset, uint256 amount, address to) external returns (uint256) {{
        aToken.burn(msg.sender, amount);
        MockUnderlying(asset).transfer(to, amount);
        return amount;
    }}

    function getReserveNormalizedIncome(address) external pure returns (uint256) {{
        return 1e27;
    }}
}}

contract MockEVC {{}}

contract MockFactory {{
    address public immutable EVC;

    constructor(address evc) {{
        EVC = evc;
    }}

    function isCollateralVault(address) external pure returns (bool) {{
        return false;
    }}
}}

interface Vm {{
    function prank(address sender) external;
}}

contract {test_name} {{
    Vm private constant vm =
        Vm(address(bytes20(uint160(uint256(keccak256("hevm cheat code"))))));
    {target} public wrapper;
    MockUnderlying public underlying;
    MockAToken public aToken;
    MockPool public pool;
    address public constant ATTACKER = address(0xA11CE);
    address public constant VICTIM = address(0x71C71);
    uint256 public attackerIn;
    uint256 public attackerOut;

    constructor() {{
        MockEVC evc = new MockEVC();
        MockFactory factory = new MockFactory(address(evc));
        pool = new MockPool();
        underlying = new MockUnderlying();
        aToken = new MockAToken(address(pool), address(underlying));
        pool.setAToken(aToken, underlying);
        {target} implementation = new {target}(
            address(evc), address(factory), IPool(address(pool)),
            IRewardsController(address(0xBEEF)));
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(implementation),
            abi.encodeCall(
                {target}.initialize,
                (address(aToken), address(this), "Stata", "STA")));
        wrapper = {target}(address(proxy));
        underlying.mint(ATTACKER, 1_000_000e18);
        underlying.mint(VICTIM, 1_000_000e18);
        vm.prank(ATTACKER);
        underlying.approve(address(wrapper), type(uint256).max);
        vm.prank(VICTIM);
        underlying.approve(address(wrapper), type(uint256).max);
    }}

    function action_deposit(uint256 assets, bool asAttacker) public {{
        assets = 1 + (assets % 1000e18);
        address actor = asAttacker ? ATTACKER : VICTIM;
        vm.prank(actor);
        uint256 shares = wrapper.deposit(assets, actor);
        if (asAttacker) attackerIn += assets;
        shares;
    }}

    function action_withdraw(uint256 shares, bool asAttacker) public {{
        address actor = asAttacker ? ATTACKER : VICTIM;
        uint256 bal = wrapper.balanceOf(actor);
        if (bal == 0) return;
        shares = 1 + (shares % bal);
        vm.prank(actor);
        uint256 out = wrapper.redeem(shares, actor, actor);
        if (asAttacker) attackerOut += out;
    }}

    function action_donate(uint256 amount, bool asAttacker) public {{
        amount = 1 + (amount % 1000e18);
        address actor = asAttacker ? ATTACKER : VICTIM;
        vm.prank(actor);
        underlying.transfer(address(wrapper), amount);
        if (asAttacker) attackerIn += amount;
    }}

    function action_skim(bool asAttacker) public {{
        address actor = asAttacker ? ATTACKER : VICTIM;
        vm.prank(actor);
        wrapper.skim(actor);
    }}

    function echidna_no_attacker_profit() public view returns (bool) {{
        return attackerOut <= attackerIn + attackerIn / 10_000;
    }}
}}
"""
    return HarnessPlan(
        contract=target, asset="MockUnderlying", engine=engine,
        solidity=solidity, sources=dict(_production_files(files)),
        test_name=test_name, template="aave:stata-wrapper",
        skipped=("The mocks model a 1:1 pool, a non-rebasing aToken and an empty "
                 "EVC; the property covers deposit/withdraw only.",),
        notes=("The real wrapper is deployed behind an ERC1967 proxy. A passing "
               "property is a negative, not safety.",),
    )


def _render_solvency(files: dict[str, str], target: str,
                     engine: str) -> HarnessPlan:
    """A deposit/withdraw bank whose withdrawal must not reuse a balance."""
    surface = _surface(files, target)
    for required in ("deposit", "withdraw"):
        fn = _function(surface, required)
        if fn is None or not fn.externally_callable or not fn.state_changing:
            raise HarnessError(f"{target} has no external {required}()")
        if not fn.params or not _numeric(fn.params[0]):
            raise HarnessError(f"{target}.{required} does not take a numeric amount")
    if not any(var == "balanceOf" for var, _ in surface.state_types):
        raise HarnessError(f"{target} has no balanceOf getter")
    params = _constructor_params(files, surface)
    if len(params) != 1:
        raise HarnessError(f"{target}'s constructor does not take a token")
    token, _ = _param_parts(params[0])
    token_surface = _surface(files, token)
    for required in ("mint", "approve", "transfer"):
        fn = _function(token_surface, required)
        if fn is None or not fn.externally_callable:
            raise HarnessError(f"{token} has no external {required} function")
    if not _has_balance_getter(token_surface):
        raise HarnessError(f"{token} has no balanceOf getter")
    test_name = f"{target}{engine.title()}Harness"
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. The attacker
// deposits and withdraws repeatedly; a bank that does not decrement the
// balance pays the same deposit twice. A falsification is a lead, not a
// finding.

import {{{target}}} from "{_import_path(files, target)}";
import {{{token}}} from "{_import_path(files, token)}";

interface Vm {{
    function prank(address sender) external;
}}

contract {test_name} {{
    Vm private constant vm =
        Vm(address(bytes20(uint160(uint256(keccak256("hevm cheat code"))))));
    {token} public token;
    {target} public target;
    address public constant ATTACKER = address(0xA11CE);
    address public constant VICTIM = address(0x71C71);
    uint256 public attackerIn;
    uint256 public attackerOut;

    constructor() {{
        token = {_simple_deployment(files, token)};
        target = new {target}(token);
        token.mint(ATTACKER, 1_000_000e18);
        token.mint(VICTIM, 1_000_000e18);
        vm.prank(ATTACKER);
        token.approve(address(target), type(uint256).max);
        vm.prank(VICTIM);
        token.approve(address(target), type(uint256).max);
    }}

    function action_deposit(uint256 amount, bool asAttacker) public {{
        amount = 1 + (amount % 1000e18);
        address actor = asAttacker ? ATTACKER : VICTIM;
        vm.prank(actor);
        target.deposit(amount);
        if (asAttacker) attackerIn += amount;
    }}

    function action_withdraw(uint256 amount, bool asAttacker) public {{
        address actor = asAttacker ? ATTACKER : VICTIM;
        uint256 bal = target.balanceOf(actor);
        if (bal == 0) return;
        amount = 1 + (amount % bal);
        vm.prank(actor);
        target.withdraw(amount);
        if (asAttacker) attackerOut += amount;
    }}

    function echidna_no_attacker_profit() public view returns (bool) {{
        return attackerOut <= attackerIn + attackerIn / 10_000;
    }}
}}
"""
    return HarnessPlan(
        contract=target, asset=token, engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="solvency:withdraw-reuse",
        skipped=("The harness models deposit and withdraw; it does not model "
                 "interest, a second token or a reentrant hook.",),
        notes=("A falsification is a lead: the attacker withdrew more than they "
               "deposited from a bank that reused a balance.",),
    )


def _render_governance(files: dict[str, str], target: str,
                       engine: str) -> HarnessPlan:
    """A vote that must use the balance at the proposal snapshot."""
    surface = _surface(files, target)
    for required in ("propose", "castVote"):
        fn = _function(surface, required)
        if fn is None or not fn.externally_callable or not fn.state_changing:
            raise HarnessError(f"{target} has no external {required}()")
    if not any(var == "forVotes" for var, _ in surface.state_types):
        raise HarnessError(f"{target} has no forVotes getter")
    params = _constructor_params(files, surface)
    if len(params) != 1:
        raise HarnessError(f"{target}'s constructor does not take a token")
    token, _ = _param_parts(params[0])
    token_surface = _surface(files, token)
    for required in ("mint", "transfer", "balanceOfAt"):
        fn = _function(token_surface, required)
        if fn is None or not fn.externally_callable:
            raise HarnessError(f"{token} has no external {required} function")
    if not any(var == "totalSupply" for var, _ in token_surface.state_types):
        raise HarnessError(f"{token} has no totalSupply getter")
    test_name = f"{target}{engine.title()}Harness"
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from the recovered source surface. The attacker
// votes, moves the tokens to a second address, and votes again. A governor
// that reads the current balance counts the same tokens twice; a snapshot
// governor counts them once. A falsification is a lead, not a finding.

import {{{target}}} from "{_import_path(files, target)}";
import {{{token}}} from "{_import_path(files, token)}";

interface Vm {{
    function prank(address sender) external;
    function roll(uint256 blockNumber) external;
}}

contract {test_name} {{
    Vm private constant vm =
        Vm(address(bytes20(uint160(uint256(keccak256("hevm cheat code"))))));
    {token} public token;
    {target} public governor;
    address public constant ATTACKER = address(0xA11CE);
    address public constant ATTACKER2 = address(0xB0B);
    address public constant VICTIM = address(0x71C71);
    uint256 public id;

    constructor() {{
        token = {_simple_deployment(files, token)};
        governor = new {target}(token);
        token.mint(ATTACKER, 1_500e18);
        token.mint(VICTIM, 500e18);
        id = governor.propose();
        vm.prank(ATTACKER);
        governor.castVote(id, true);
        vm.roll(block.number + 1);
        vm.prank(ATTACKER);
        token.transfer(ATTACKER2, 1_500e18);
        vm.prank(ATTACKER2);
        governor.castVote(id, true);
    }}

    function echidna_no_double_vote() public view returns (bool) {{
        return governor.forVotes(id) <= token.totalSupply();
    }}
}}
"""
    return HarnessPlan(
        contract=target, asset=token, engine=engine, solidity=solidity,
        sources=dict(_production_files(files)), test_name=test_name,
        template="governance:vote-double-count",
        skipped=("The harness models one proposal, two votes and a token move; "
                 "it does not model delegation, quorum or execution.",),
        notes=("A falsification is a lead: the same tokens voted twice because "
               "the governor read the current balance, not the snapshot.",),
    )


def generate_harness(files: dict[str, str], contract: str = "", *,
                     asset: str = "", engine: str = "echidna",
                     template: str = "auto", project_root: str | Path = "",
                     control: str = "", oracle: str = "",
                     control_oracle: str = "", ast: dict | None = None) -> HarnessPlan:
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
    if selected == "lending:oracle-manipulation" and not (
            control and oracle and control_oracle):
        raise HarnessError(
            "lending:oracle-manipulation needs control, oracle and control_oracle")
    templates = [
        ("aave:stata-wrapper",
         lambda name: _render_aave_wrapper(production, name, engine)),
    ]
    if control and oracle and control_oracle:
        templates.append((
            "lending:oracle-manipulation",
            lambda name: _render_oracle_pair(
                production, name, control, oracle, control_oracle, engine),
        ))
    templates += [
        ("denial-of-service:donation-breaks-flashloan",
         lambda name: _render_donation_dos(production, name, engine)),
        ("erc4626:attacker-profit",
         lambda name: _render_erc4626(production, name,
                                      asset or infer_asset(production, name), engine)),
        ("reentrancy:balance-conservation",
         lambda name: _render_reentrancy(production, name, engine)),
        ("permit:replay",
         lambda name: _render_permit(production, name, engine)),
        ("solvency:withdraw-reuse",
         lambda name: _render_solvency(production, name, engine)),
        ("governance:vote-double-count",
         lambda name: _render_governance(production, name, engine)),
        ("generic:token-conservation",
         lambda name: _render_token_conservation(production, name, engine, ast)),
        ("authorization:protected-state",
         lambda name: _render_protected_state(production, name, engine)),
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
            _check_resolved(
                production,
                (name, control, oracle, control_oracle) if control else (name,),
                project_root)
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


def write_harness(plan: HarnessPlan, root: str | Path, *,
                  project_root: str | Path | None = None) -> Path:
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
    if project_root:
        source = Path(project_root)
        for dependency in ("lib", "node_modules"):
            tree = source / dependency
            if tree.is_dir():
                shutil.copytree(tree, base / dependency, dirs_exist_ok=True,
                                symlinks=True)
        remap = source / "remappings.txt"
        if remap.is_file():
            shutil.copy2(remap, base / "remappings.txt")
    (base / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\n'
        'libs = ["lib"]\nsolc = "0.8.28"\nevm_version = "paris"\n',
        encoding="utf-8",
    )
    (base / "echidna.yaml").write_text(
        "testMode: property\ntestLimit: 50000\nseqLen: 100\n"
        'cryticArgs: ["--compile-force-framework", "solc"]\nsolcArgs: "--allow-paths ."\n',
        encoding="utf-8",
    )
    return test


#: Every attack shape the generator knows, in preference order. ``generate_harness``
#: returns the first that fits a target; ``generate_harnesses`` uses this list to
#: emit a *portfolio* (one plan per attack type the surface can support).
TEMPLATE_ORDER: tuple[str, ...] = (
    "aave:stata-wrapper",
    "lending:oracle-manipulation",
    "denial-of-service:donation-breaks-flashloan",
    "erc4626:attacker-profit",
    "reentrancy:balance-conservation",
    "permit:replay",
    "solvency:withdraw-reuse",
    "governance:vote-double-count",
    "generic:token-conservation",
    "authorization:protected-state",
    "authorization:owner-unchanged",
)


def generate_harnesses(files: dict[str, str], contract: str = "", *,
                       asset: str = "", engine: str = "echidna",
                       project_root: str | Path = "", control: str = "",
                       oracle: str = "", control_oracle: str = "",
                       ast: dict | None = None,
                       templates: tuple[str, ...] = TEMPLATE_ORDER
                       ) -> list[HarnessPlan]:
    """Every applicable attack harness for the target, one per attack type.

    ``generate_harness`` returns the first template that fits; this returns a
    *portfolio* -- one plan per template label any candidate contract can render
    -- so the caller sees the distinct attack shapes the surface supports (erc4626
    profit, reentrancy, permit replay, solvency, governance, donation DoS, oracle
    manipulation, token conservation, protected state, owner unchanged, ...),
    not just the first. A template that cannot fit is skipped, never raised.
    """
    plans: list[HarnessPlan] = []
    seen: set[str] = set()
    for name in templates:
        if name in seen:
            continue
        try:
            plan = generate_harness(
                files, contract, asset=asset, engine=engine, template=name,
                project_root=project_root, control=control, oracle=oracle,
                control_oracle=control_oracle, ast=ast)
        except (HarnessError, ValueError):
            continue
        seen.add(name)
        plans.append(plan)
    return plans


__all__ = [
    "HarnessError", "HarnessPlan", "PROPERTY_ENGINES", "TEMPLATE_ORDER",
    "generate_harness", "generate_harnesses", "write_harness",
]
