"""The source pipeline runs on Cairo, and refuses what it cannot execute."""

from __future__ import annotations

from blackheart.pipeline import PipelineConfig, run_source_pipeline

VAULT = """
#[starknet::contract]
mod Vault {
    #[storage]
    struct Storage {
        owner: ContractAddress,
        total: u256,
    }

    #[constructor]
    fn constructor(ref self: ContractState, owner: ContractAddress) {
        self.owner.write(owner);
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
"""

GUARDED = VAULT.replace(
    "        fn set_owner(ref self: ContractState, new_owner: ContractAddress) {\n",
    "        fn set_owner(ref self: ContractState, new_owner: ContractAddress) {\n"
    "            assert(get_caller_address() == self.owner.read(), 'not owner');\n",
)


def _run(tmp_path, source: str, **overrides):
    path = tmp_path / "Vault.cairo"
    path.write_text(source, encoding="utf-8")
    config = PipelineConfig(
        source_path=str(path),
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
        **overrides,
    )
    return run_source_pipeline(config)


def test_cairo_source_pipeline_finds_and_reruns_the_witness(tmp_path):
    result = _run(tmp_path, VAULT)
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id == "authorization:owner"
    assert result.verification["disposition"] == "REPRODUCED"
    assert result.model["status"] == "CERTIFIED"
    assert result.model_coverage["complete"] is True
    assert result.model["binding"]["surface_source"] == "cairo-scanner"


def test_cairo_guarded_twin_is_not_reproduced(tmp_path):
    result = _run(tmp_path, GUARDED)
    assert result.status == "NO_VIOLATION", result.to_dict()
    assert result.invariant_id != "authorization:owner"
    assert result.belief["status"] == "TESTED"


def test_cairo_poc_is_refused_not_faked(tmp_path):
    result = _run(tmp_path, VAULT, run_poc=True)
    assert result.poc["status"] == "SKIPPED"
    assert "Cairo" in result.poc["detail"]


def test_cairo_protocol_composition_is_refused(tmp_path):
    result = _run(tmp_path, VAULT, protocol=True)
    assert result.status == "UNMODELLED"
    assert any("Solidity-only" in reason for reason in result.reasons)


def test_explicit_cairo_language_selects_the_cairo_path(tmp_path):
    result = _run(tmp_path, VAULT, language="cairo")
    assert result.status == "REPRODUCED"
    assert result.model["binding"]["surface_source"] == "cairo-scanner"


def test_cairo_guarded_control_discriminates_the_violation(tmp_path):
    vulnerable = tmp_path / "Vault.cairo"
    vulnerable.write_text(VAULT, encoding="utf-8")
    control = tmp_path / "VaultGuarded.cairo"
    control.write_text(GUARDED, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(vulnerable),
        control_source=str(control),
        control_contract="Vault",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.verification["checks"]["control_integrity"]["passed"] is True


def test_cairo_tree_root_named_test_is_still_scanned(tmp_path):
    root = tmp_path / "test"
    root.mkdir()
    (root / "Vault.cairo").write_text(VAULT, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(root), max_depth=3, write_finding=False,
        evidence_root=str(tmp_path / "evidence")))
    assert result.status == "REPRODUCED", result.to_dict()


def test_cairo_internal_tests_dir_is_skipped(tmp_path):
    from blackheart.pipeline import _cairo_source_files

    root = tmp_path / "project"
    (root / "tests").mkdir(parents=True)
    (root / "Vault.cairo").write_text(VAULT, encoding="utf-8")
    (root / "tests" / "Other.cairo").write_text(
        VAULT.replace("mod Vault", "mod Other"), encoding="utf-8")
    assert list(_cairo_source_files(str(root))) == ["Vault.cairo"]


COMPONENT_TEMPLATE = '''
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
            GUARDself.owner.write(new_owner);
        }

        fn set_total(ref self: ComponentState<TContractState>, amount: u256) {
            self.assert_only_owner();
            self.total.write(amount);
        }
    }
}
'''

CONTRACT_SOURCE = '''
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


def _component_tree(tmp_path, guard: str):
    (tmp_path / "component.cairo").write_text(
        COMPONENT_TEMPLATE.replace("GUARD", guard), encoding="utf-8")
    (tmp_path / "vault.cairo").write_text(CONTRACT_SOURCE, encoding="utf-8")
    return tmp_path


def test_cairo_component_is_composed_and_the_violation_is_reproduced(tmp_path):
    root = _component_tree(tmp_path, "")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(root), max_depth=3, write_finding=False,
        evidence_root=str(tmp_path / "evidence")))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id == "authorization:owner"
    assert result.model_coverage["complete"] is True
    assert result.belief["status"] == "TESTED"


def test_cairo_guarded_component_closes_clean(tmp_path):
    root = _component_tree(tmp_path, "self.assert_only_owner();\n            ")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(root), max_depth=3, write_finding=False,
        evidence_root=str(tmp_path / "evidence")))
    assert result.status == "NO_VIOLATION", result.to_dict()
    assert result.belief["status"] == "TESTED"
    assert result.model_coverage["complete"] is True
