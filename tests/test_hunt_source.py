"""The universal hunt runs on a source tree's own derived model.

Rust has two source-derived models -- an Anchor account-authorization model and a
Substrate pallet balance-accounting model. Both are proven here through the hunt
itself, with the guarded twin as the discriminating control, so the source path
is held to the same bar as every other target: a witness is VERIFIED only after a
fresh re-run and a clean control.
"""

from __future__ import annotations

import json

from blackheart.cli import main
from blackheart.ingest.source_model import ModelNotDerivable, derive_model_target

ANCHOR_VULNERABLE = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
"""

ANCHOR_GUARDED = ANCHOR_VULNERABLE.replace(
    "    #[account(mut)]\n    pub vault: AccountInfo<'info>,",
    "    #[account(mut, has_one = authority)]\n    pub vault: Account<'info, Vault>,",
)

PALLET_HEAD = """
#[frame_support::pallet]
pub mod pallet {
    #[pallet::storage]
    pub type Total<T> = StorageValue<_, u64, ValueQuery>;
    #[pallet::storage]
    pub type Balances<T> = StorageMap<_, Blake2_128Concat, T::AccountId, u64, ValueQuery>;
    #[pallet::call]
    impl<T: Config> Pallet<T> {
"""

PALLET_VULNERABLE = PALLET_HEAD + """
        #[pallet::call_index(0)]
        pub fn transfer(origin: OriginFor<T>, to: T::AccountId, amount: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(amount > 0u64, Error::<T>::BadInput);
            Self::set_balance(&to, Self::balance(&to).checked_add(amount).ok_or(Error::<T>::BadInput)?);
            Ok(())
        }
    }
}
"""

PALLET_GUARDED = PALLET_HEAD + """
        #[pallet::call_index(0)]
        pub fn transfer(origin: OriginFor<T>, to: T::AccountId, amount: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(amount > 0u64, Error::<T>::BadInput);
            let left = Self::balance(&who).checked_sub(amount).ok_or(Error::<T>::BadInput)?;
            Self::set_balance(&who, left);
            Self::set_balance(&to, Self::balance(&to).checked_add(amount).ok_or(Error::<T>::BadInput)?);
            Ok(())
        }
    }
}
"""


def _tree(root, source):
    src = root / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(source, encoding="utf-8")
    return str(src)


def _hunt(tmp_path, vulnerable, guarded, *extra):
    return main(["hunt", "--source", _tree(tmp_path / "v", vulnerable),
                 "--control-source", _tree(tmp_path / "g", guarded),
                 "--stages", "search,certify,verify", "--depth", "2",
                 "--json", *extra])


def test_hunt_verifies_an_anchor_pair_from_source(tmp_path, capsys):
    assert _hunt(tmp_path, ANCHOR_VULNERABLE, ANCHOR_GUARDED,
                 "--in-scope", "--authorized") == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target"].startswith("anchor:")
    dispositions = [v["disposition"] for v in payload["verifications"]]
    assert dispositions and set(dispositions) == {"INDEPENDENTLY_VERIFIED"}
    assert payload["verdict"].startswith("VERIFIED")


def test_hunt_verifies_a_pallet_pair_from_source(tmp_path, capsys):
    assert _hunt(tmp_path, PALLET_VULNERABLE, PALLET_GUARDED,
                 "--in-scope", "--authorized") == 0
    payload = json.loads(capsys.readouterr().out)
    verified = [v for v in payload["verifications"]
                if v["disposition"] == "INDEPENDENTLY_VERIFIED"]
    assert verified
    assert {v["invariant_id"] for v in verified} == {"conservation"}
    assert payload["verdict"].startswith("VERIFIED")


def test_hunt_names_the_check_that_is_actually_missing(tmp_path, capsys):
    assert _hunt(tmp_path, ANCHOR_VULNERABLE, ANCHOR_GUARDED) == 0
    verdict = json.loads(capsys.readouterr().out)["verdict"]
    assert "scope_and_authorization" in verdict
    assert "discriminating control was not established" not in verdict


def test_hunt_refuses_a_tree_with_no_model(tmp_path, capsys):
    rc = main(["hunt", "--source", _tree(
        tmp_path / "v", "pub fn helper() -> u64 { 1 }\n"), "--json"])
    assert rc == 2
    assert "no model" in capsys.readouterr().err


def test_derive_model_target_names_the_kind(tmp_path):
    assert derive_model_target(_tree(tmp_path / "a", ANCHOR_VULNERABLE)).kind == "anchor"
    assert derive_model_target(_tree(tmp_path / "p", PALLET_VULNERABLE)).kind == "pallet"
    try:
        derive_model_target(_tree(tmp_path / "n", "pub fn helper() {}\n"))
    except ModelNotDerivable as exc:
        assert "no model" in str(exc)
    else:
        raise AssertionError("a tree with no model must be refused, not guessed")


# --------------------------------------------------------------------------- #
# Solidity: composed into one protocol target, so a call edge is in the model
# --------------------------------------------------------------------------- #
SOLIDITY_VULNERABLE = """
contract Token {
    mapping(address => uint) balance;
    uint totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
contract Vault {
    mapping(address => uint) shares;
    uint totalShares;
    function deposit(uint amount) external {
        shares[msg.sender] += amount;
        totalShares += amount;
    }
}
"""

SOLIDITY_GUARDED = """
contract Token {
    mapping(address => uint) balance;
    uint totalSupply;
    function mint(uint amount) external {
        balance[msg.sender] += amount;
        totalSupply += amount;
    }
}
contract Vault {
    mapping(address => uint) shares;
    uint totalShares;
    function deposit(uint amount) external {
        shares[msg.sender] += amount;
        totalShares += amount;
    }
}
"""


def _sol(tmp_path, name, source):
    root = tmp_path / name
    root.mkdir(parents=True)
    path = root / "Protocol.sol"
    path.write_text(source, encoding="utf-8")
    return str(path)


def test_hunt_verifies_a_solidity_protocol_pair(tmp_path, capsys):
    assert main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
                 "--control-source", _sol(tmp_path, "g", SOLIDITY_GUARDED),
                 "--stages", "search,certify,verify", "--depth", "2",
                 "--in-scope", "--authorized", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target"] == "Protocol"
    verified = [v for v in payload["verifications"]
                if v["disposition"] == "INDEPENDENTLY_VERIFIED"]
    assert verified
    # The invariant is the composed one: it names the contract it belongs to.
    assert all(v["invariant_id"].startswith("Token:") for v in verified)
    assert payload["verdict"].startswith("VERIFIED")


def test_hunt_composes_one_contract_on_request(tmp_path, capsys):
    assert main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
                 "--contract", "Token", "--stages", "search,certify",
                 "--depth", "2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target"] == "Token"
    assert {v["invariant_id"].split(":")[0]
            for v in payload["certified"]} == {"Token"}


def test_hunt_refuses_an_unknown_contract(tmp_path, capsys):
    rc = main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
               "--contract", "Nope", "--json"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "not in" in err and "Token" in err


def test_the_solidity_model_reads_only_the_targets_own_source():
    """One tree hygiene governs every reader, the model included.

    ``source_model._source_files`` used to ``rglob`` the whole tree, so a harness
    with a vendored ``lib/forge-std`` and its own ``test/`` suite composed
    forge-std's ``Test``, ``console`` and ``MockERC20`` into the attack surface.
    Measured on ``harnesses/adversarial``: the derivation went from minutes (and
    never finished) to 0.3 s once the shared hygiene applied, and the model
    holds only the harness's own ``src/`` contracts.
    """
    from blackheart.ingest.source_model import source_authority, derive_model_target

    with source_authority():
        derived = derive_model_target("harnesses/adversarial")
    names = set(derived.target.roots) or {
        name for name, _ in derived.target.targets.items()}
    assert "VulnerableVault" in names
    for vendored in ("Test", "console", "safeconsole", "StdAssertions", "MockERC20"):
        assert vendored not in names, f"{vendored} is not the target's own code"


def test_hunt_takes_a_renamed_control_contract(tmp_path, capsys):
    """`--control-contract` names the twin when it is called something else.

    Without it, `--control-source` demanded the twin carry `--contract`'s name,
    so a renamed guarded twin (the ordinary case: `Token` beside `SafeToken`)
    could not be used as the control at all -- the CLI refused the file.
    """
    control = tmp_path / "Control.sol"
    control.write_text(SOLIDITY_GUARDED.replace("contract Token", "contract SafeToken"),
                       encoding="utf-8")
    assert main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
                 "--contract", "Token", "--control-source", str(control),
                 "--control-contract", "SafeToken", "--stages", "search,certify",
                 "--depth", "2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target"] == "Token"
    assert payload["certified"]
