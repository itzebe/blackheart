"""Cairo surfaces make claims, and the belief ledger actually tests them."""

from __future__ import annotations

from blackheart.belief import believe
from blackheart.interrogate import interrogate

VULNERABLE = '''
#[starknet::contract]
mod Vault {
    #[storage]
    struct Storage {
        owner: ContractAddress,
        total: u256,
    }

    #[abi(embed_v0)]
    impl VaultImpl of IVault<ContractState> {
        fn deposit(ref self: ContractState, amount: u256) {
            self.total.write(self.total.read() + amount);
        }

        fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
            self.owner.write(new_owner);
        }

        fn drain(ref self: ContractState) {
            assert(get_caller_address() == self.owner.read(), 'not owner');
            self.total.write(0);
        }
    }
}
'''

GUARDED = '''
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
            self.assert_only_owner();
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


def test_cairo_interrogation_is_tested_not_untestable(tmp_path):
    path = tmp_path / "vault.cairo"
    path.write_text(VULNERABLE, encoding="utf-8")
    verdicts, language, errors = interrogate(str(path))
    assert language == "cairo"
    assert errors == ()
    assert verdicts
    assert all(v.status != "UNTESTABLE" for v in verdicts)
    assert any(v.status == "FALSIFIED" for v in verdicts)


def test_a_component_guard_survives(tmp_path):
    path = tmp_path / "vault.cairo"
    path.write_text(GUARDED, encoding="utf-8")
    verdicts, _, _ = interrogate(str(path))
    authorization = [v for v in verdicts if v.claim.key.startswith("authorization:")]
    assert authorization
    assert all(v.status == "SURVIVED" for v in authorization)


def test_believe_marks_a_cairo_surface_tested(tmp_path):
    path = tmp_path / "vault.cairo"
    path.write_text(GUARDED, encoding="utf-8")
    ledger = believe(str(path))
    assert ledger.tested
    assert ledger.language == "cairo"
