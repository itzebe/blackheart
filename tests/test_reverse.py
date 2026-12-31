"""Reverse engineering: the CFG, the summary, the proxy, the lead.

Every property is tested in both directions. A summariser that finds nothing is
as useless as one that finds everything, so each rule has a shape that must fire
and a twin that must stay silent. The guarded twin is the load-bearing one: it
is what keeps a caller check from being reported as a missing one.
"""

from __future__ import annotations

import pytest

from blackheart.deployed import function_selector
from blackheart.reverse import (
    build_cfg,
    detect_proxy,
    lookup_signature_openchain,
    resolve_signature,
    reverse_report,
)
from blackheart.reverse.abi import SIGNATURES
from blackheart.reverse.behaviour import summarise
from blackheart.reverse.findings import INCOMPLETE, LEADS_ONLY, NO_LEADS, RULE_CATEGORIES

OPS = {
    "STOP": "00", "ADD": "01", "SUB": "03", "EQ": "14", "ISZERO": "15",
    "GT": "11", "LT": "10", "CALLER": "33", "CALLVALUE": "34",
    "CALLDATALOAD": "35", "CALLDATASIZE": "36", "SLOAD": "54", "SSTORE": "55",
    "JUMP": "56", "JUMPI": "57", "JUMPDEST": "5b", "DUP1": "80",
    "RETURN": "f3", "DELEGATECALL": "f4", "STATICCALL": "fa", "CALL": "f1",
    "SELFDESTRUCT": "ff", "REVERT": "fd", "POP": "50",
}


def asm(program: list) -> bytes:
    """A tiny label-aware assembler, so a test's offsets cannot be wrong by hand.

    Items: ``("op", NAME)``, ``("push", size, value)``, ``("push_label", size,
    name)``, ``("label", name)``, ``("raw", hex)``.
    """
    offsets: dict[str, int] = {}
    cursor = 0
    for item in program:
        kind = item[0]
        if kind == "label":
            offsets[item[1]] = cursor
        elif kind == "op":
            cursor += 1
        elif kind == "push":
            cursor += 1 + item[1]
        elif kind == "push_label":
            cursor += 1 + item[1]
        elif kind == "raw":
            cursor += len(item[1]) // 2
        else:  # pragma: no cover - a typo in a test is a test bug
            raise AssertionError(kind)
    out = bytearray()
    for item in program:
        kind = item[0]
        if kind == "label":
            continue
        if kind == "op":
            out.append(int(OPS[item[1]], 16))
        elif kind == "push":
            size, value = item[1], item[2]
            out.append(0x5F + size)
            out += value.to_bytes(size, "big")
        elif kind == "push_label":
            size, name = item[1], item[2]
            out.append(0x5F + size)
            out += offsets[name].to_bytes(size, "big")
        else:
            out += bytes.fromhex(item[1])
    return bytes(out)


def runtime(selector: str, body: list, *, name: str = "body") -> bytes:
    """A valid dispatcher for one selector, then the body at its JUMPDEST."""
    return asm([
        ("push", 1, 0x80),
        ("raw", f"8063{selector}14"),
        ("push_label", 2, name),
        ("op", "JUMPI"),
        ("op", "STOP"),
        ("label", name),
        ("op", "JUMPDEST"),
        *body,
    ])


GUARDED_WRITE = [
    ("op", "CALLER"),
    ("push", 1, 0),
    ("op", "EQ"),
    ("push_label", 1, "ok"),
    ("op", "JUMPI"),
    ("op", "REVERT"),
    ("label", "ok"),
    ("op", "JUMPDEST"),
    ("push", 1, 1),
    ("push", 1, 7),
    ("op", "SSTORE"),
    ("op", "STOP"),
]

UNGUARDED_WRITE = [
    ("push", 1, 1),
    ("push", 1, 7),
    ("op", "SSTORE"),
    ("op", "STOP"),
]


def test_the_cfg_resolves_both_branches_of_a_jumpi():
    code = runtime("a9059cbb", GUARDED_WRITE)
    cfg = build_cfg(code)
    assert cfg.complete
    entry = cfg.blocks[0]
    assert len(entry.successors) == 2, "a JUMPI has a jump edge and a fall-through"
    assert any(b.instructions[0].name == "JUMPDEST" for b in cfg.blocks[1:])
    assert all(b.start in cfg.reachable for b in cfg.blocks)


def test_a_range_checked_computed_jump_is_a_jump_table_and_makes_the_graph_incomplete():
    # GT before a computed JUMP is the shape of a jump table: code behind it was
    # not read, so the report must say so.
    code = runtime("a9059cbb", [
        ("op", "CALLDATALOAD"),
        ("push", 1, 5),
        ("op", "GT"),
        ("op", "JUMP"),
    ])
    cfg = build_cfg(code)
    assert cfg.has_dynamic_jumps
    assert cfg.jump_tables
    assert not cfg.complete
    assert any("dynamic jump" in r for r in reverse_report(code).incomplete)


def test_a_computed_jump_without_a_range_check_is_a_return_and_keeps_the_caller_s_continuation():
    """An internal call must not hide the caller's post-call write.

    ``caller`` calls ``helper`` (a constant JUMP), the helper returns (a computed
    JUMP), and the caller then writes slot 9. The write is reachable, so the
    summary must contain it -- and a *different* function that makes no call must
    not inherit it.
    """
    code = asm([
        ("push", 1, 0x80),
        ("raw", "8063a9059cbb14"),
        ("push_label", 2, "caller_body"),
        ("op", "JUMPI"),
        ("raw", "8063deadbeef14"),
        ("push_label", 2, "other_body"),
        ("op", "JUMPI"),
        ("op", "STOP"),
        ("label", "caller_body"),
        ("op", "JUMPDEST"),
        ("push_label", 2, "helper"),
        ("op", "JUMP"),
        ("label", "after_call"),
        ("op", "JUMPDEST"),
        ("push", 1, 1),
        ("push", 1, 9),
        ("op", "SSTORE"),
        ("op", "STOP"),
        ("label", "other_body"),
        ("op", "JUMPDEST"),
        ("op", "STOP"),
        ("label", "helper"),
        ("op", "JUMPDEST"),
        ("op", "CALLDATALOAD"),
        ("op", "JUMP"),
    ])
    cfg = build_cfg(code)
    assert not cfg.has_dynamic_jumps, "a computed jump with no range check is a return"
    assert cfg.return_jumps >= 1
    functions = {f.selector: f for f in summarise(code, cfg=cfg)}
    assert functions["a9059cbb"].storage_writes == (9,)
    assert functions["deadbeef"].storage_writes == (), \
        "a function that makes no call must not inherit another's writes"


def test_a_constant_target_that_is_not_a_jumpdest_is_never_a_silent_edge():
    # JUMPI to offset 0x03, which is inside the pushed operand: invalid EVM.
    code = runtime("a9059cbb", [("push", 1, 3), ("op", "JUMPI"), ("op", "STOP")])
    report = reverse_report(code)
    assert report.verdict == INCOMPLETE
    assert any("not a block start" in r for r in report.incomplete)


def test_an_unguarded_state_write_is_a_lead_and_the_guarded_twin_is_silent():
    vulnerable = reverse_report(runtime("a9059cbb", UNGUARDED_WRITE))
    guarded = reverse_report(runtime("a9059cbb", GUARDED_WRITE))
    assert [f.rule for f in vulnerable.findings] == ["unguarded-state-write"]
    assert vulnerable.findings[0].is_finding is False
    assert guarded.findings == []
    assert guarded.functions[0].caller_checked
    assert not vulnerable.functions[0].caller_seen


def test_the_guard_is_only_believed_when_the_comparison_guards_a_jump():
    # CALLER compared, result POPped: a read, not a check.
    code = runtime("a9059cbb", [
        ("op", "CALLER"), ("push", 1, 0), ("op", "EQ"), ("op", "POP"),
        *UNGUARDED_WRITE,
    ])
    behaviour = summarise(code)[0]
    assert behaviour.caller_seen
    assert not behaviour.caller_checked
    # A bare CALLER is not a guard, but it is also not "no CALLER at all", so the
    # unguarded-write rule stays silent: an ambiguity is never promoted.
    assert reverse_report(code).findings == []


def test_a_delegatecall_whose_target_is_read_from_calldata_is_controlled():
    code = runtime("a9059cbb", [
        ("push", 1, 0), ("op", "CALLDATALOAD"),
        ("push", 1, 0), ("push", 1, 0), ("push", 1, 0),
        ("push", 1, 0), ("op", "DELEGATECALL"), ("op", "STOP"),
    ])
    report = reverse_report(code)
    assert [f.rule for f in report.findings] == ["delegatecall-controlled"]
    assert report.findings[0].severity_hint == "high"


def test_selfdestruct_reachable_without_a_caller_check_is_a_lead():
    report = reverse_report(runtime("a9059cbb", [("op", "SELFDESTRUCT")]))
    assert [f.rule for f in report.findings] == ["selfdestruct-reachable"]


def test_a_value_carrying_call_without_a_guard_is_a_lead():
    code = runtime("a9059cbb", [
        ("op", "CALLVALUE"), ("op", "POP"),
        ("push", 1, 0), ("push", 1, 0), ("push", 1, 0),
        ("push", 1, 0), ("push", 1, 0), ("op", "CALL"), ("op", "STOP"),
    ])
    rules = [f.rule for f in reverse_report(code).findings]
    assert "unchecked-call-value" in rules


def test_a_minimal_proxy_is_recognised_from_its_prefix_and_embedded_address():
    implementation = "11" * 20
    code = bytes.fromhex("363d3d373d3d3d363d73" + implementation
                         + "5af43d82803e903d91602b57fd5bf3")
    facts = detect_proxy(code)
    assert facts.kind == "EIP-1167"
    assert facts.embedded_implementation == "0x" + implementation
    assert facts.is_proxy


def test_an_eip1967_slot_constant_is_recognised_and_a_plain_contract_is_not():
    slot = bytes.fromhex("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
    proxy_code = runtime("a9059cbb", [("push", 32, int.from_bytes(slot, "big")),
                                      ("op", "SLOAD"), ("op", "POP"), ("op", "STOP")])
    facts = detect_proxy(proxy_code)
    assert facts.kind == "EIP-1967"
    assert facts.slots
    assert detect_proxy(runtime("a9059cbb", UNGUARDED_WRITE)).kind == "NONE"


def test_a_delegatecall_with_no_recognised_slot_is_unknown_not_none():
    code = runtime("a9059cbb", [("push", 1, 0), ("op", "DELEGATECALL")])
    assert detect_proxy(code).kind == "UNKNOWN"


def test_a_proxy_slot_write_without_a_guard_is_a_lead():
    slot = bytes.fromhex("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
    # SSTORE pops (slot, value): the value is pushed first, the slot last.
    body = [("push", 1, 1), ("push", 32, int.from_bytes(slot, "big")),
            ("op", "SSTORE"), ("op", "STOP")]
    rules = [f.rule for f in reverse_report(runtime("a9059cbb", body)).findings]
    assert "proxy-write-unprotected" in rules


def test_an_initializer_that_writes_state_with_no_caller_read_is_a_lead():
    selector = function_selector("initialize()")
    body = [("push", 1, 1), ("push", 1, 0), ("op", "SSTORE"), ("op", "STOP")]
    report = reverse_report(runtime(selector, body))
    rules = [f.rule for f in report.findings]
    assert "unprotected-initializer" in rules
    assert report.functions[0].signature == "initialize()"


def test_the_standard_signature_table_is_computed_not_typed():
    assert len(SIGNATURES) >= 50
    assert resolve_signature("0x" + function_selector("transfer(address,uint256)")).signature \
        == "transfer(address,uint256)"
    assert resolve_signature("0x70a08231").signature == "balanceOf(address)"
    unknown = resolve_signature("0xdeadbeef")
    assert unknown.status == "UNRESOLVED"
    assert unknown.signature == ""


def test_an_unresolved_selector_is_named_as_unresolved_not_guessed():
    report = reverse_report(runtime("deadbeef", UNGUARDED_WRITE))
    assert report.unresolved_selectors == ["0xdeadbeef"]


def test_no_foundry_makes_the_online_lookup_unavailable_never_a_guess(monkeypatch):
    import blackheart.reverse.abi as abi

    monkeypatch.setattr(abi, "resolve_tool", lambda name, **kw: None)
    result = abi.lookup_signature_online("0xdeadbeef")
    assert result.status == "UNAVAILABLE"
    assert result.signature == ""


def test_openchain_names_a_selector_the_offline_table_does_not_know(monkeypatch):
    import blackheart.reverse.abi as abi

    monkeypatch.setattr(abi, "_openchain_payload", lambda selector, **kw: {
        "ok": True,
        "result": {"function": {"0xdeadbeef": [{
            "name": "withdraw()", "hasVerifiedContract": True,
        }]}},
    })
    result = lookup_signature_openchain("0xDEADBEEF")
    assert result.status == "KNOWN"
    assert result.signature == "withdraw()"
    assert result.source.startswith("OpenChain")


def test_openchain_collision_is_ambiguous_not_a_guessed_name(monkeypatch):
    import blackheart.reverse.abi as abi

    monkeypatch.setattr(abi, "_openchain_payload", lambda selector, **kw: {
        "ok": True,
        "result": {"function": {"0xdeadbeef": [
            {"name": "alpha()", "hasVerifiedContract": True},
            {"name": "beta()", "hasVerifiedContract": True},
        ]}},
    })
    result = lookup_signature_openchain("0xdeadbeef")
    assert result.status == "AMBIGUOUS"
    assert result.signature == ""


def test_openchain_failure_is_unavailable_never_a_guess(monkeypatch):
    import blackheart.reverse.abi as abi

    def fail(selector, **kw):
        raise OSError("offline")

    monkeypatch.setattr(abi, "_openchain_payload", fail)
    result = lookup_signature_openchain("0xdeadbeef")
    assert result.status == "UNAVAILABLE"
    assert result.signature == ""


def test_reverse_report_accepts_a_resolver_for_a_closed_component():
    import blackheart.reverse.abi as abi

    def resolve(selector):
        return abi.SignatureResolution(selector=selector, signature="withdraw()",
                                       status="KNOWN", source="test resolver")

    report = reverse_report(runtime("deadbeef", UNGUARDED_WRITE), resolve=resolve)
    assert report.functions[0].signature == "withdraw()"
    assert "0xdeadbeef" not in report.unresolved_selectors


def test_a_closed_component_is_never_clean():
    report = reverse_report(runtime("a9059cbb", [("op", "STOP")]))
    assert report.clean is False
    assert report.verdict in (NO_LEADS, LEADS_ONLY, INCOMPLETE)
    assert all(f.is_finding is False for f in report.findings)
    assert set(RULE_CATEGORIES) >= {f.rule for f in report.findings}


def test_an_empty_bytecode_is_incomplete_not_clean():
    report = reverse_report(b"")
    assert report.verdict == INCOMPLETE
    assert report.clean is False


def test_a_real_compiled_contract_is_summarised_from_its_bytecode():
    """Compile with solc (no forge) and reverse the real runtime code."""
    from blackheart.engines.solidity.base import resolve_tool
    from blackheart.ingest.compile import compile_standard_json

    solc = resolve_tool("solc")
    if not solc:
        pytest.skip("solc is not installed; the in-engine compile is unavailable")
    source = """
    pragma solidity ^0.8.20;
    contract Vault {
        mapping(address => uint256) public balances;
        uint256 public total;
        function deposit(uint256 amount) external {
            balances[msg.sender] += amount;
            total += amount;
        }
        function sweep() external {
            total = 0;
        }
    }
    """
    outcome = compile_standard_json({"Vault.sol": source}, solc.binary)
    assert outcome.status == "OK", outcome.reason
    artifact = next(iter(outcome.artifacts.values()))
    runtime_hex = artifact.runtime_bytecode
    assert runtime_hex
    report = reverse_report(runtime_hex)
    assert report.verdict != NO_LEADS or report.findings, "a real vault has writes"
    names = {f.signature for f in report.functions}
    assert "deposit(uint256)" in names
    assert "sweep()" in names
    assert any(f.rule == "unguarded-state-write" for f in report.findings)


def test_a_committed_compiled_fixture_reverses_without_solc():
    """The fixture is real solc 0.8.26 output, committed so the check needs no compiler."""
    from pathlib import Path

    hexcode = (Path(__file__).parent / "fixtures" / "reverse" / "Vault.bin-runtime"
               ).read_text().strip()
    report = reverse_report(hexcode)
    assert report.code_size > 400
    signatures = {f.signature for f in report.functions}
    assert {"owner()", "balances(address)", "total()"} <= signatures
    sweep = next(f for f in report.functions if f.signature == "sweep()")
    assert sweep.caller_checked and sweep.storage_writes
    owner = next(f for f in report.functions if f.signature == "owner()")
    assert not owner.storage_writes
    assert not report.clean


def test_a_write_to_a_computed_slot_is_still_a_write():
    """A mapping is state. Dropping a dynamic SSTORE made WETH's balances read as
    write-free, so an unguarded write to a mapping could never be a lead."""
    code = runtime("a9059cbb", [
        ("push", 1, 1),
        ("op", "CALLDATALOAD"),
        ("op", "SSTORE"),
        ("op", "STOP"),
    ])
    report = reverse_report(code)
    fn = next(f for f in report.functions if f.selector == "a9059cbb")
    assert fn.storage_writes == (None,), "a dynamic slot is recorded, not dropped"
    assert "unguarded-state-write" in [lead.rule for lead in report.findings]


def test_a_mapping_write_that_reads_the_caller_is_not_a_lead():
    code = runtime("a9059cbb", [
        ("op", "CALLER"),
        ("op", "CALLDATALOAD"),
        ("op", "SSTORE"),
        ("op", "STOP"),
    ])
    report = reverse_report(code)
    assert "unguarded-state-write" not in [lead.rule for lead in report.findings]


def _two_selector(a_sel: str, a_body: list, b_sel: str, b_body: list) -> bytes:
    """A dispatcher for two selectors, so one function can reach the other."""
    return asm([
        ("push", 1, 0x80),
        ("raw", f"8063{a_sel}14"),
        ("push_label", 2, "a"),
        ("op", "JUMPI"),
        ("push", 1, 0x80),
        ("raw", f"8063{b_sel}14"),
        ("push_label", 2, "b"),
        ("op", "JUMPI"),
        ("op", "STOP"),
        ("label", "a"), ("op", "JUMPDEST"),
        *a_body,
        ("label", "b"), ("op", "JUMPDEST"),
        *b_body,
    ])


def test_a_summary_that_reaches_another_entry_is_unknown_not_attributed():
    """A constant jump into another selector's entry means the reachable effects
    belong to two functions. Attributing them to the caller invented a write and
    a call on every function of a real 47-selector dispatcher (33 of 47), so the
    summary must read unknown rather than as a set this function may not run."""
    code = _two_selector(
        "11111111", [("push_label", 2, "b"), ("op", "JUMP")],
        "22222222", UNGUARDED_WRITE,
    )
    report = reverse_report(code)
    a = next(f for f in report.functions if f.selector == "11111111")
    b = next(f for f in report.functions if f.selector == "22222222")
    assert a.summary_unknown, "the traversal left this function"
    assert "cannot be attributed" in " ".join(a.incomplete)
    assert not b.summary_unknown, "b reaches only itself"
    assert b.storage_writes == (7,), "an isolated summary keeps its real write"
    assert not any(f.selector == "11111111" for f in report.findings), \
        "a rule must not fire on code this selector may never run"
    assert "cannot be attributed" in " ".join(report.incomplete)


def test_one_guarded_writer_beside_an_unguarded_sibling_is_a_lead():
    """The guarded writer establishes that the slot is an authority slot; the
    sibling that writes the same slot with no caller check is the bypass. That
    shape is invisible to a per-function rule, and it needs no source."""
    code = _two_selector("11111111", GUARDED_WRITE, "22222222", UNGUARDED_WRITE)
    report = reverse_report(code)
    leads = [lead for lead in report.findings
             if lead.rule == "unguarded-sibling-write"]
    assert [lead.selector for lead in leads] == ["22222222"], report.findings
    lead = leads[0]
    assert "0x7" in lead.evidence and "11111111" in lead.evidence
    assert lead.severity_hint == "high"
    assert RULE_CATEGORIES["unguarded-sibling-write"] == "access-control"
    assert not report.clean


def test_two_guarded_writers_of_one_slot_are_not_a_lead():
    code = _two_selector("11111111", GUARDED_WRITE, "22222222", GUARDED_WRITE)
    report = reverse_report(code)
    assert "unguarded-sibling-write" not in [lead.rule for lead in report.findings]


def test_unguarded_writers_of_different_slots_are_not_siblings():
    other_slot = [("push", 1, 1), ("push", 1, 8), ("op", "SSTORE"), ("op", "STOP")]
    code = _two_selector("11111111", GUARDED_WRITE, "22222222", other_slot)
    report = reverse_report(code)
    assert "unguarded-sibling-write" not in [lead.rule for lead in report.findings]


def test_a_swap_between_a_literal_and_the_jump_is_not_a_jump_target():
    # solc's epilogue is `PUSH20 <an address literal>; SWAP1; JUMP`: the literal is
    # a value being returned, and the destination is whatever the SWAP brought to
    # the top. Reading the literal as the destination produced 198 "constant jump
    # target is not a block start" notes on a real 39 KB oracle implementation,
    # every one of them a plain return. Only DUP1 leaves a pushed value on top.
    code = asm([
        ("push", 20, 0x9FE46736679D2D9A65F0992F2272DE9F3C7FA6E0),
        ("raw", "90"),           # SWAP1
        ("op", "JUMP"),
        ("op", "JUMPDEST"),
        ("op", "STOP"),
    ])
    cfg = build_cfg(code)
    assert cfg.invalid_targets == ()
    assert any(b.return_jump for b in cfg.blocks), "the destination came from the stack"


def test_a_tail_call_does_not_invent_a_return_site():
    # The byte after a JUMP is a block leader whether or not it is a JUMPDEST, so
    # accepting it as the continuation made a tail call -- which has no
    # continuation -- return into whatever code followed and leak one function's
    # effects into another's summary.
    code = asm([
        ("push_label", 2, "callee"),
        ("op", "JUMP"),
        ("op", "STOP"),          # not a JUMPDEST: the EVM could not return here
        ("label", "callee"),
        ("op", "JUMPDEST"),
        ("op", "STOP"),
    ])
    cfg = build_cfg(code)
    caller = cfg.block_at(0)
    assert caller is not None and caller.call_target is not None
    assert caller.return_site is None
