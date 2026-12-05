"""Cairo ingestion must read the Starknet surface and flag only real gaps."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from blackheart.ingest import assess_coverage, detect_language
from blackheart.ingest.cairo import evaluate_cairo, scan_cairo
from blackheart.intake import intake

SAMPLE = '''#[starknet::contract]
mod Vault {
    use starknet::ContractAddress;
    use starknet::get_caller_address;

    #[storage]
    struct Storage {
        owner: ContractAddress,
        total: u256,
    }

    #[constructor]
    fn constructor(ref self: ContractState, owner: ContractAddress) {
        self.owner.write(owner);
    }

    #[external(v0)]
    fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
        self.owner.write(new_owner);
    }

    #[external(v0)]
    fn drain(ref self: ContractState) {
        assert!(get_caller_address() == self.owner.read());
        self.total.write(0);
    }
}
'''

GUARDED = SAMPLE.replace(
    "fn set_owner(ref self: ContractState, new_owner: ContractAddress) {\n"
    "        self.owner.write(new_owner);",
    "fn set_owner(ref self: ContractState, new_owner: ContractAddress) {\n"
    "        assert!(get_caller_address() == self.owner.read());\n"
    "        self.owner.write(new_owner);",
)


def test_scanner_recovers_contract_functions_and_storage():
    report = scan_cairo(SAMPLE, "vault.cairo")
    assert [c.name for c in report.contracts] == ["Vault"]
    assert report.contracts[0].state_vars == {
        "owner": "ContractAddress", "total": "u256"}
    names = [(f.name, f.external, f.constructor) for f in report.functions]
    assert names == [
        ("constructor", True, True),
        ("set_owner", True, False),
        ("drain", True, False),
    ]


def test_rules_flag_the_unguarded_and_clear_the_guarded_twin():
    vulnerable = {(f.rule, f.function) for f in evaluate_cairo(scan_cairo(SAMPLE))}
    guarded = {(f.rule, f.function) for f in evaluate_cairo(scan_cairo(GUARDED))}
    assert ("cairo-unguarded-privileged-write", "set_owner") in vulnerable
    assert not any(rule == "cairo-unguarded-privileged-write" for rule, _ in guarded)
    # The guarded setter is still an external write, but it checks the caller.
    assert all(f.category for f in evaluate_cairo(scan_cairo(SAMPLE)))


def test_every_cairo_category_exists_in_the_objective_catalog():
    from blackheart.objectives import _OBJECTIVE_CATALOG

    for flag in evaluate_cairo(scan_cairo(SAMPLE)):
        assert flag.category in _OBJECTIVE_CATALOG


def test_l1_handler_and_upgrade_rules():
    source = '''#[starknet::contract]
mod Bridge {
    #[storage]
    struct Storage { l1_peer: felt252, total: u256, class_hash: felt252 }

    #[l1_handler]
    fn handle(ref self: ContractState, from_address: felt252, amount: u256) {
        self.total.write(amount);
    }

    #[external(v0)]
    fn upgrade(ref self: ContractState, new_class: felt252) {
        starknet::syscalls::replace_class_syscall(new_class).unwrap();
    }
}
'''
    rules = {(f.rule, f.function) for f in evaluate_cairo(scan_cairo(source))}
    assert ("cairo-l1-handler-unchecked-sender", "handle") in rules
    assert ("cairo-unprotected-upgrade", "upgrade") in rules
    assert ("cairo-unwrap-dos", "upgrade") in rules

    guarded = source.replace(
        "self.total.write(amount);",
        "assert!(from_address == self.l1_peer.read());\n        self.total.write(amount);",
    ).replace(
        "starknet::syscalls::replace_class_syscall(new_class).unwrap();",
        "assert!(get_caller_address() == self.l1_peer.read());\n"
        "        starknet::syscalls::replace_class_syscall(new_class);",
    )
    guarded_rules = {(f.rule, f.function) for f in evaluate_cairo(scan_cairo(guarded))}
    assert not any(rule in ("cairo-l1-handler-unchecked-sender",
                            "cairo-unprotected-upgrade", "cairo-unwrap-dos")
                   for rule, _ in guarded_rules)


def test_a_library_file_without_a_contract_is_not_an_error():
    report = scan_cairo("pub fn helper(x: u256) -> u256 { x + 1 }\n", "math.cairo")
    assert report.contracts == []
    assert report.errors == []


def test_detection_prefers_a_pure_cairo_tree(tmp_path: Path):
    (tmp_path / "lib.cairo").write_text(SAMPLE, encoding="utf-8")
    assert detect_language(str(tmp_path)) == "cairo"
    assert detect_language(str(tmp_path / "lib.cairo")) == "cairo"
    (tmp_path / "Other.sol").write_text("contract A {}", encoding="utf-8")
    assert detect_language(str(tmp_path)) == "unknown"
    (tmp_path / "Scarb.toml").write_text('[package]\nname = "v"\n', encoding="utf-8")
    assert detect_language(str(tmp_path)) == "cairo"


def test_coverage_gate_opens_cairo_and_blocks_the_wrong_scanner(tmp_path: Path):
    (tmp_path / "Scarb.toml").write_text('[package]\nname = "v"\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.cairo").write_text(SAMPLE, encoding="utf-8")
    assert assess_coverage(tmp_path, "cairo").status == "FULL"
    wrong = assess_coverage(tmp_path, "solidity")
    assert wrong.blocked
    assert "Cairo" in " ".join(wrong.unscanned)


def test_intake_opens_cairo(tmp_path: Path):
    (tmp_path / "Scarb.toml").write_text('[package]\nname = "v"\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.cairo").write_text(SAMPLE, encoding="utf-8")
    result = intake(tmp_path)
    assert result.status == "COMPLETE", result.reasons
    cairo = next(r for r in result.reports if r.language == "cairo")
    assert cairo.status == "SCANNED"
    assert cairo.units >= 3


def test_cli_ingests_a_cairo_file(tmp_path: Path):
    target = tmp_path / "vault.cairo"
    target.write_text(SAMPLE, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--language", "cairo"],
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "Cairo surface" in result.stdout
    assert "cairo-unguarded-privileged-write" in result.stdout


def test_an_apostrophe_in_a_comment_cannot_swallow_code():
    source = '''#[starknet::contract]
mod Vault {
    // don't let this apostrophe hide the function below
    #[storage]
    struct Storage { owner: ContractAddress }

    #[external(v0)]
    fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
        // it's a real write
        self.owner.write(new_owner);
    }
}
'''
    report = scan_cairo(source)
    assert [f.name for f in report.functions] == ["set_owner"]
    assert any(f.rule == "cairo-unguarded-privileged-write"
               for f in evaluate_cairo(report))


def test_a_storage_bound_dispatch_target_is_not_an_attacker_target():
    source = '''#[starknet::contract]
mod Router {
    use starknet::ContractAddress;
    use starknet::contract_address::ContractAddressZeroable;
    use super::{IVenueDispatcher, IVenueDispatcherTrait};

    #[storage]
    struct Storage { venue: ContractAddress }

    #[external(v0)]
    fn route(ref self: ContractState, amount: u256) {
        let venue = IVenueDispatcher { contract_address: self.venue.read() };
        venue.deposit(amount);
    }

    #[external(v0)]
    fn route_untrusted(ref self: ContractState, target: ContractAddress, amount: u256) {
        let venue = IVenueDispatcher { contract_address: target };
        venue.deposit(amount);
    }
}
'''
    rules = {(f.rule, f.function) for f in evaluate_cairo(scan_cairo(source))}
    assert ("cairo-untrusted-call-target", "route_untrusted") in rules
    assert ("cairo-untrusted-call-target", "route") not in rules


def test_owner_without_a_constructor_is_a_module_level_lead():
    source = '''#[starknet::contract]
mod Vault {
    use starknet::ContractAddress;
    use starknet::get_caller_address;

    #[storage]
    struct Storage { owner: ContractAddress, total: u256 }

    #[external(v0)]
    fn drain(ref self: ContractState) {
        assert!(get_caller_address() == self.owner.read());
        self.total.write(0);
    }
}
'''
    flags = evaluate_cairo(scan_cairo(source))
    ownerless = [f for f in flags if f.rule == "cairo-ownerless-init"]
    assert ownerless and ownerless[0].function == "<module>"
    assert not any(f.rule == "cairo-ownerless-init"
                   for f in evaluate_cairo(scan_cairo(SAMPLE)))


def test_visibility_prefixes_are_recovered():
    source = '''#[starknet::contract]
pub mod Core {
    #[storage]
    pub struct Storage { owner: ContractAddress, total: u256 }

    #[constructor]
    pub fn constructor(ref self: ContractState, owner: ContractAddress) {
        self.owner.write(owner);
    }

    #[abi(embed_v0)]
    pub impl CoreImpl of ICore<ContractState> {
        fn deposit(ref self: ContractState, amount: u256) {
            self.total.write(self.total.read() + amount);
        }
    }
}
'''
    contracts = scan_cairo(source).contracts
    assert [c.name for c in contracts] == ["Core"]
    contract = contracts[0]
    assert set(contract.state_vars) == {"owner", "total"}
    by_name = {f.name: f for f in contract.functions}
    assert by_name["constructor"].constructor and by_name["constructor"].external
    assert by_name["deposit"].external


def test_an_impl_alias_does_not_mark_a_later_function_external():
    source = '''#[starknet::contract]
mod C {
    #[storage]
    struct Storage { n: u256 }

    #[abi(embed_v0)]
    impl OwnableImpl = OwnableComponent::OwnableImpl<ContractState>;

    fn helper(ref self: ContractState) { self.n.write(1); }
}
'''
    contract = scan_cairo(source).contracts[0]
    assert [f.name for f in contract.functions] == ["helper"]
    assert contract.functions[0].external is False


def test_an_external_impl_block_exposes_its_functions():
    source = '''#[starknet::contract]
mod Account {
    #[storage]
    struct Storage { n: u256 }

    #[external(v0)]
    impl AccountImpl of IAccount<ContractState> {
        fn set(ref self: ContractState, v: u256) {
            self.n.write(v);
        }
    }
}
'''
    contract = scan_cairo(source).contracts[0]
    assert [f.name for f in contract.functions] == ["set"]
    assert contract.functions[0].external is True


COMPONENT_SOURCE = '''#[starknet::component]
mod VaultComponent {
    #[storage]
    struct Storage {
        owner: ContractAddress,
        total: u256,
    }

    fn assert_only_owner(self: @ComponentState<TContractState>) {
        assert(get_caller_address() == self.owner.read(), 'not owner');
    }

    #[embeddable_as(VaultImpl)]
    impl VaultImpl of IVault<ContractState> {
        fn set_owner(ref self: ComponentState<TContractState>, new_owner: ContractAddress) {
            self.owner.write(new_owner);
        }
    }
}

#[starknet::contract]
mod Vault {
    component!(path: VaultComponent, storage: vault, event: VaultEvent);

    #[storage]
    struct Storage {
        #[substorage(v0)]
        vault: VaultComponent::Storage,
    }

    #[abi(embed_v0)]
    impl VaultImpl = VaultComponent::VaultImpl<ContractState>;
}
'''


def test_a_component_is_scanned_separately_from_contracts():
    report = scan_cairo(COMPONENT_SOURCE)
    assert [c.name for c in report.contracts] == ["Vault"]
    assert [c.name for c in report.components] == ["VaultComponent"]
    assert report.components[0].kind == "component"


def test_component_wiring_is_recorded():
    contract = scan_cairo(COMPONENT_SOURCE).contracts[0]
    assert contract.substorage == {"vault": "VaultComponent"}
    assert contract.component_aliases == {"VaultImpl": "VaultComponent"}
    # The `#[substorage(v0)]` attribute is not part of the slot name.
    assert contract.state_vars == {"vault": "VaultComponent::Storage"}


def test_component_functions_are_attributed_to_their_impl():
    component = scan_cairo(COMPONENT_SOURCE).components[0]
    impls = {fn.name: fn.impl_name for fn in component.functions}
    assert impls["set_owner"] == "VaultImpl"
    assert impls["assert_only_owner"] == ""
