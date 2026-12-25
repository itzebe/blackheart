"""The storage-layout resolver, ABI argument renderer and seeding, with no compiler.

The replay uses solc's own ``storageLayout`` so packing, struct member offsets,
array/mapping encodings and inherited slots are exact. These tests pin that
resolver against hand-written layouts that match the shape solc emits -- the
packed Uniswap-V2 reserve word, a struct array behind a mapping, a nested
mapping -- and the ABI rules that pick an overload and spell a non-scalar.
"""

from __future__ import annotations

from blackheart.relations.solidity import _deploy_order, _seed_lines, _step_block
from blackheart.relations.solidity_compile import ContractArtifact
from blackheart.relations.solidity_layout import (
    StorageLayout,
    choose_overload,
    render_argument,
)

PAIR = {
    "storage": [
        {"label": "reserve0", "slot": "8", "offset": 0, "type": "t_uint112"},
        {"label": "reserve1", "slot": "8", "offset": 14, "type": "t_uint112"},
        {"label": "blockTimestampLast", "slot": "8", "offset": 28, "type": "t_uint32"},
    ],
    "types": {
        "t_uint112": {"encoding": "inplace", "label": "uint112", "numberOfBytes": "14"},
        "t_uint32": {"encoding": "inplace", "label": "uint32", "numberOfBytes": "4"},
    },
}

CHECKPOINTS = {
    "storage": [{"label": "_checkpoints", "slot": "5", "offset": 0,
                 "type": "t_mapping(t_address,t_array(t_struct(Checkpoint)23_storage)dyn_storage)"}],
    "types": {
        "t_address": {"encoding": "inplace", "label": "address", "numberOfBytes": "20"},
        "t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"},
        "t_struct(Checkpoint)23_storage": {
            "encoding": "inplace", "label": "struct GovernanceToken.Checkpoint",
            "numberOfBytes": "64", "members": [
                {"label": "blockNumber", "slot": "0", "offset": 0, "type": "t_uint256"},
                {"label": "balance", "slot": "1", "offset": 0, "type": "t_uint256"}]},
        "t_array(t_struct(Checkpoint)23_storage)dyn_storage": {
            "encoding": "dynamic_array", "label": "struct GovernanceToken.Checkpoint[]",
            "base": "t_struct(Checkpoint)23_storage", "numberOfBytes": "32"},
        "t_mapping(t_address,t_array(t_struct(Checkpoint)23_storage)dyn_storage)": {
            "encoding": "mapping", "label": "mapping(address => struct GovernanceToken.Checkpoint[])",
            "key": "t_address",
            "value": "t_array(t_struct(Checkpoint)23_storage)dyn_storage",
            "numberOfBytes": "32"},
    },
}

NESTED = {
    "storage": [{"label": "allowance", "slot": "4", "offset": 0,
                 "type": "t_mapping(t_address,t_mapping(t_address,t_uint256))"}],
    "types": {
        "t_address": {"encoding": "inplace", "label": "address", "numberOfBytes": "20"},
        "t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"},
        "t_mapping(t_address,t_uint256)": {
            "encoding": "mapping", "label": "mapping(address => uint256)",
            "key": "t_address", "value": "t_uint256", "numberOfBytes": "32"},
        "t_mapping(t_address,t_mapping(t_address,t_uint256))": {
            "encoding": "mapping", "label": "mapping(address => mapping(address => uint256))",
            "key": "t_address", "value": "t_mapping(t_address,t_uint256)",
            "numberOfBytes": "32"},
    },
}


def test_packed_pair_reads_each_field_at_its_own_offset():
    layout = StorageLayout(PAIR)
    second = layout.resolve(["reserve1"])
    assert (second.slot, second.offset) == ("8", 14)
    assert ">> 112" in layout.read_expr(second, "c_Pair")
    last = layout.resolve(["blockTimestampLast"])
    assert ">> 224" in layout.read_expr(last, "c_Pair")


def test_packed_fields_are_combined_into_one_store():
    layout = StorageLayout(PAIR)
    lines, error = _seed_lines("Pair", layout,
                               {"reserve0": 1, "reserve1": 2, "blockTimestampLast": 3},
                               {}, "c_Pair")
    assert error == "", error
    stores = [line for line in lines if "vm.store" in line]
    assert len(stores) == 1, stores
    assert stores[0].count("<<") == 3, stores[0]


def test_a_struct_field_behind_a_mapping_array_resolves():
    layout = StorageLayout(CHECKPOINTS)
    leaf = layout.resolve(["_checkpoints", "alice", "0", "balance"])
    assert leaf is not None
    assert leaf.slot.endswith("+ 1"), leaf.slot
    assert "keccak256(abi.encode(_addr(\"alice\")" in layout.read_expr(leaf, "c_Token")


def test_a_nested_mapping_resolves_through_both_keys():
    layout = StorageLayout(NESTED)
    leaf = layout.resolve(["allowance", "alice", "bob"])
    expr = layout.read_expr(leaf, "c_Token")
    assert "_addr(\"alice\")" in expr and "_addr(\"bob\")" in expr


def test_a_string_field_is_not_a_scalar():
    layout = StorageLayout({"storage": [{"label": "name", "slot": "0", "offset": 0,
                                         "type": "t_string_storage"}],
                            "types": {"t_string_storage": {"encoding": "bytes",
                                                           "label": "string",
                                                           "numberOfBytes": "32"}}})
    assert layout.resolve(["name"]) is None


def test_an_overload_is_chosen_by_parameter_names():
    abi = (
        {"type": "function", "name": "f", "inputs": [{"name": "a", "type": "uint256"}]},
        {"type": "function", "name": "f", "inputs": [{"name": "x", "type": "address"},
                                                     {"name": "y", "type": "uint256"}]},
    )
    chosen = choose_overload(abi, "f", {"x", "y"})
    assert chosen is not None and len(chosen["inputs"]) == 2


def test_array_tuple_bytes_and_string_arguments_render():
    assert render_argument({"0": 1, "1": 2}, {"type": "uint256[]"},
                           contract_var="c", names={}) == "[1, 2]"
    assert render_argument({"amount": 5, "to": "bob"},
                           {"type": "tuple", "internalType": "struct V.P",
                            "components": [{"name": "amount", "type": "uint256"},
                                           {"name": "to", "type": "address"}]},
                           contract_var="c", names={}) == 'P({amount: 5, to: _addr("bob")})'
    assert render_argument(b"\x01\x02", {"type": "bytes"},
                           contract_var="c", names={}) == 'hex"0102"'
    assert render_argument("hi", {"type": "string"}, contract_var="c", names={}) == '"hi"'


def test_a_step_is_rendered_from_its_abi_overload():
    artifact = ContractArtifact(
        "P", ({"type": "function", "name": "f",
               "inputs": [{"name": "a", "type": "uint256"}]},), {})
    block, error = _step_block(0, {"action": "P.f", "actor": "attacker",
                                   "params": {"a": 5}},
                               {"P": object()}, {"P": artifact}, {"P": "c_P"})
    assert error == "", error
    assert "c_P.f(5)" in block


def test_a_reentry_step_is_refused_by_name():
    artifact = ContractArtifact(
        "P", ({"type": "function", "name": "f", "inputs": []},), {})
    block, error = _step_block(0, {"action": "P.f", "actor": "attacker",
                                   "params": {"__reenter__": "P.g"}},
                               {"P": object()}, {"P": artifact}, {"P": "c_P"})
    assert block is None
    assert "re-entry" in error


def test_deploy_order_follows_a_constructor_reference():
    order = _deploy_order({"c_A": [], "c_B": ["address(c_A)"]})
    assert order == ["c_A", "c_B"]
    assert _deploy_order({"c_A": ["address(c_B)"], "c_B": ["address(c_A)"]}) is None
