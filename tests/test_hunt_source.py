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


def test_a_renamed_control_actually_discriminates(tmp_path, capsys):
    """A twin under its own name must replay the witness, not trivially "hold".

    The composition namespaces its sub-targets and invariants by contract name, so
    a `SafeToken`-namespaced control answered no `Token.mint` step and declared no
    `Token:...` invariant: the verifier found the invariant absent and reported
    *"secure control holds the invariant"*. That converted a non-discriminating
    control into a pass -- the one direction a control must never fail in.
    """
    control = tmp_path / "Control.sol"
    control.write_text(SOLIDITY_GUARDED.replace("contract Token", "contract SafeToken"),
                       encoding="utf-8")
    assert main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
                 "--contract", "Token", "--control-source", str(control),
                 "--control-contract", "SafeToken",
                 "--stages", "search,certify,verify", "--depth", "2",
                 "--in-scope", "--authorized", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    verifications = payload["verifications"]
    assert verifications
    for v in verifications:
        assert v["checks"]["control_integrity"]["passed"] is True, v
        assert v["invariant_id"].startswith("Token:"), (
            "the control must answer the target's own namespace")


def test_a_renamed_control_that_also_breaks_the_invariant_is_refused(tmp_path, capsys):
    """The false pass this closes: a VULNERABLE twin, merely renamed, read as clean.

    Before the twin was renamed to the target's contract name, its steps and
    invariant id could never match, so `control_integrity` passed and the hunt
    said `VERIFIED: ... and controlled` for a control whose body is the
    vulnerable one under another name.
    """
    control = tmp_path / "Control.sol"
    control.write_text(SOLIDITY_VULNERABLE.replace("contract Token", "contract SafeToken"),
                       encoding="utf-8")
    assert main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
                 "--contract", "Token", "--control-source", str(control),
                 "--control-contract", "SafeToken",
                 "--stages", "search,certify,verify", "--depth", "2",
                 "--in-scope", "--authorized", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verifications"]
    for v in payload["verifications"]:
        assert v["checks"]["control_integrity"]["passed"] is False
    assert not payload["verdict"].startswith("VERIFIED"), payload["verdict"]
    assert "CERTIFIED LEAD" in payload["verdict"]


def test_hunt_infers_a_renamed_twin_without_the_flag(tmp_path, capsys):
    """A supplied control file holds only the twin; identify it by interface."""
    control = tmp_path / "Control.sol"
    control.write_text(SOLIDITY_GUARDED.replace("contract Token", "contract SafeToken"),
                       encoding="utf-8")
    assert main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
                 "--contract", "Token", "--control-source", str(control),
                 "--stages", "search,certify,verify", "--depth", "2",
                 "--in-scope", "--authorized", "--json"]) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["verdict"].startswith("VERIFIED")
    assert "SafeToken identified" in captured.err


def test_an_unlabelled_sibling_is_ambiguous_not_guessed(tmp_path, capsys):
    """A same-interface sibling with no guarded-name hint is named, never picked."""
    control = tmp_path / "Control.sol"
    control.write_text(SOLIDITY_GUARDED.replace("contract Token", "contract OtherToken")
                       .replace("contract Vault", "contract OtherVault"),
                       encoding="utf-8")
    rc = main(["hunt", "--source", _sol(tmp_path, "v", SOLIDITY_VULNERABLE),
               "--contract", "Token", "--control-source", str(control),
               "--stages", "search,certify,verify", "--depth", "2", "--json"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "AMBIGUOUS" in err
    assert "--control-contract" in err


JS_SAFE_TOKEN = """
export class SafeToken {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(sender, to, amount) {
    if (this.balances[sender] < amount) throw new Error("insufficient");
    this.balances[sender] -= amount;
    this.balances[to] += amount;
  }
}
"""

JS_VULN_TOKEN = """
export class VulnToken {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(sender, to, amount) {
    this.balances[to] += amount;
  }
}
"""


def test_a_vulnerable_class_is_not_hidden_behind_the_first_one(tmp_path, capsys):
    """Two classes in one tree: the vulnerable one sorts second.

    The ledger model read one class per tree, so `SafeToken` was the whole model
    and the tree came back NOT FOUND -- a false clean over code never read. Every
    class is composed now, and the witness names the class it broke.
    """
    root = tmp_path / "multi"
    root.mkdir()
    (root / "a_safe.js").write_text(JS_SAFE_TOKEN, encoding="utf-8")
    (root / "b_vuln.js").write_text(JS_VULN_TOKEN, encoding="utf-8")
    assert main(["hunt", "--source", str(root), "--stages", "search,certify",
                 "--depth", "2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert {c["invariant_id"] for c in payload["candidates"]} == {
        "VulnToken:conservation"}
    # Every reported witness is prefix-minimal and names the class it broke.
    for candidate in payload["candidates"]:
        assert [s["action"] for s in candidate["minimal_sequence"]] == [
            "VulnToken:transfer"]
        assert candidate["length"] == 1
    assert payload["target"] == "js-ts:SafeToken+VulnToken"


def test_the_composed_target_does_not_depend_on_the_host_s_directory_order(tmp_path):
    """A target name is an identity, so a tree must name it the same on every host.

    The two files are created in reverse alphabetical order: an unsorted walk
    yields ``js-ts:VulnToken+SafeToken`` on a host that lists them that way and
    ``js-ts:SafeToken+VulnToken`` on another, and the same tree then carries two
    different targets.
    """
    from blackheart.ingest.js_ts_synth import compose_syntheses, synthesize_js_ts_all

    root = tmp_path / "reverse"
    root.mkdir()
    (root / "z_vuln.js").write_text(JS_VULN_TOKEN, encoding="utf-8")
    (root / "a_safe.js").write_text(JS_SAFE_TOKEN, encoding="utf-8")
    syntheses = synthesize_js_ts_all(root)
    assert [s.target.name for s in syntheses if s.target is not None] == [
        "js-ts:SafeToken", "js-ts:VulnToken"]
    composed = compose_syntheses(syntheses, "js-ts")
    assert composed is not None
    assert composed.name == "js-ts:SafeToken+VulnToken"


def test_the_first_class_alone_is_a_bounded_negative(tmp_path, capsys):
    """The counterfactual: the same tree without the second class finds nothing."""
    root = tmp_path / "safe_only"
    root.mkdir()
    (root / "a_safe.js").write_text(JS_SAFE_TOKEN, encoding="utf-8")
    assert main(["hunt", "--source", str(root), "--stages", "search,certify",
                 "--depth", "2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"].startswith("NOT FOUND")
