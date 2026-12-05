"""Cairo contracts reach the same model, certifier and invariant as Solidity."""

from __future__ import annotations

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.cairo_synth import cairo_to_surface, synthesize_cairo

VULNERABLE = '''
#[starknet::contract]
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

GUARDED = VULNERABLE.replace(
    "fn set_owner(ref self: ContractState, new_owner: ContractAddress) {\n"
    "        self.owner.write(new_owner);",
    "fn set_owner(ref self: ContractState, new_owner: ContractAddress) {\n"
    "        assert!(get_caller_address() == self.owner.read());\n"
    "        self.owner.write(new_owner);",
)


def test_the_surface_is_translated_without_guessing():
    surface = cairo_to_surface(VULNERABLE, name="Vault")
    names = {f.name for f in surface.functions}
    assert {"constructor", "set_owner", "drain"} <= names
    setter = next(f for f in surface.functions if f.name == "set_owner")
    assert setter.visibility == "external"
    assert setter.params == ("address new_owner",)
    drain = next(f for f in surface.functions if f.name == "drain")
    assert "require(msg.sender == owner)" in drain.body
    assert "total = 0" in drain.body


def test_the_constructor_is_not_an_attacker_operation():
    target, report = synthesize_cairo(VULNERABLE, name="Vault")
    assert "constructor" not in report.modelled_ops
    constructor = next(f for f in target.contract.functions if f.name == "constructor")
    assert constructor.visibility == "internal"
    assert "owner = arg_owner" in constructor.body


def test_the_unguarded_setter_reaches_the_owner_only_drain():
    target, report = synthesize_cairo(VULNERABLE, name="Vault")
    assert {"set_owner", "drain"} <= set(report.modelled_ops)
    cert = certify(target, CertifyConfig(max_depth=4, price_findings=False))
    assert cert.broke
    assert any(v["invariant_id"] == "authorization:owner" for v in cert.violations)
    sequences = [[step["action"] for step in v["minimal_sequence"]]
                 for v in cert.violations]
    assert any("set_owner" in actions and "drain" in actions for actions in sequences)


def test_the_guarded_setter_keeps_the_drain_unreachable():
    target, _ = synthesize_cairo(GUARDED, name="Vault")
    cert = certify(target, CertifyConfig(max_depth=4, price_findings=False))
    assert not cert.broke


def test_a_mapping_key_is_translated():
    source = '''
#[starknet::contract]
mod Bank {
    use starknet::ContractAddress;
    use starknet::get_caller_address;

    #[storage]
    struct Storage {
        balances: LegacyMap<ContractAddress, u256>,
        total: u256,
    }

    #[external(v0)]
    fn deposit(ref self: ContractState, amount: u256) {
        let caller = get_caller_address();
        let bal = self.balances.read(caller);
        self.balances.write(caller, bal + amount);
        self.total.write(self.total.read() + amount);
    }
}
'''
    surface = cairo_to_surface(source, name="Bank")
    deposit = next(f for f in surface.functions if f.name == "deposit")
    assert "balances[caller] = bal + amount" in deposit.body
    assert "total = total + amount" in deposit.body
    assert ("balances", "mapping") in surface.state_types


def test_an_unreadable_construct_is_marked_unmodelled():
    source = '''
#[starknet::contract]
mod Weird {
    #[storage]
    struct Storage { x: u256 }

    #[external(v0)]
    fn choose(ref self: ContractState, flag: bool) {
        match flag {
            true => { self.x.write(1); },
            false => { self.x.write(2); },
        }
    }
}
'''
    _, report = synthesize_cairo(source, name="Weird")
    assert "choose" in report.unmodelled_ops


def test_an_unknown_contract_name_is_refused():
    with pytest.raises(ValueError, match="no contract named"):
        cairo_to_surface(VULNERABLE, name="Missing")


def test_a_component_call_leaves_the_model_incomplete():
    source = '''#[starknet::contract]
pub mod Core {
    #[storage]
    struct Storage { total: u256 }

    #[abi(embed_v0)]
    pub impl CoreImpl of ICore<ContractState> {
        fn deposit(ref self: ContractState, amount: u256) {
            self.deposit.deposit(amount);
        }
    }
}
'''
    surface = cairo_to_surface(source)
    assert [f.visibility for f in surface.functions] == ["external"]
    _, report = synthesize_cairo(source)
    assert report.model_coverage["complete"] is False
    assert report.unmodelled_statements


COMPOSED_VULNERABLE = '''
#[starknet::component]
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

        fn set_total(ref self: ComponentState<TContractState>, amount: u256) {
            self.assert_only_owner();
            self.total.write(amount);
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

COMPOSED_GUARDED = COMPOSED_VULNERABLE.replace(
    "            self.owner.write(new_owner);",
    "            self.assert_only_owner();\n            self.owner.write(new_owner);")

UNRESOLVED = '''
#[starknet::contract]
mod Vault {
    #[storage]
    struct Storage {
        #[substorage(v0)]
        vault: MissingComponent::Storage,
    }

    #[abi(embed_v0)]
    impl VaultImpl = MissingComponent::VaultImpl<ContractState>;
}
'''

COLLISION = '''
#[starknet::component]
mod C {
    #[storage]
    struct Storage { x: u256 }

    #[embeddable_as(CImpl)]
    impl CImpl of IC<ContractState> {
        fn set(ref self: ComponentState<TContractState>, v: u256) {
            self.x.write(v);
        }
    }
}

#[starknet::contract]
mod Vault {
    #[storage]
    struct Storage {
        #[substorage(v0)]
        c: C::Storage,
    }

    #[abi(embed_v0)]
    impl VaultImpl of IVault<ContractState> {
        fn set(ref self: ContractState, v: u256) {
        }
    }

    #[abi(embed_v0)]
    impl CImpl = C::CImpl<ContractState>;
}
'''


def test_a_component_entry_point_is_composed_into_the_contract():
    surface = cairo_to_surface(COMPOSED_VULNERABLE)
    names = [f.name for f in surface.functions]
    assert "set_owner" in names
    assert "set_total" in names
    assert "assert_only_owner" not in names
    assert "owner" in surface.state_vars
    assert "vault_total" in surface.state_vars
    target, report = synthesize_cairo(COMPOSED_VULNERABLE)
    assert report.model_coverage["complete"] is True
    assert any(i.inv_id == "authorization:owner" for i in target.invariants())


def test_a_component_guard_is_rewritten_to_a_real_check():
    surface = cairo_to_surface(COMPOSED_GUARDED)
    set_owner = next(f for f in surface.functions if f.name == "set_owner")
    assert "require(msg.sender == owner" in set_owner.body


def test_an_unresolvable_component_is_an_unmodelled_entry_point():
    surface = cairo_to_surface(UNRESOLVED)
    assert any(f.declaration_only for f in surface.functions)
    _, report = synthesize_cairo(UNRESOLVED)
    assert report.model_coverage["complete"] is False


def test_a_name_collision_is_reported_not_overwritten():
    surface = cairo_to_surface(COLLISION)
    own = next(f for f in surface.functions if f.name == "set")
    assert own.declaration_only is False
    gap = next(f for f in surface.functions if f.name == "CImpl.set")
    assert gap.declaration_only is True
