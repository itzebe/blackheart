"""Render a model-level ``cargo test`` for a pallet witness.

The harness is a standalone Rust ``#[test]`` module that mirrors the pallet's
parsed accounting actions and replays the witness. It is a **model-level**
reproduction, not a mock Substrate runtime: it proves the accounting shape, not
the chain. The runner compiles and runs it when cargo is installed; a PASS is a
model reproduction, never a chain reproduction.
"""

from __future__ import annotations

import re


def _acct(name, params):
    return name if name in params else f'"{name}"'


def _expr(e, params):
    kind = e[0]
    if kind == "num":
        return f"{e[1]}u64"
    if kind == "var":
        return e[1]
    if kind == "add":
        return f"({_expr(e[1], params)} + {_expr(e[2], params)})"
    if kind == "sub":
        return f"({_expr(e[1], params)} - {_expr(e[2], params)})"
    if kind == "read_balance":
        return f"self.balance({_acct(e[1], params)})"
    if kind == "read_total":
        return "self.total"
    raise ValueError(f"unsupported expr: {kind}")


def _action(a, params):
    kind = a[0]
    if kind == "signed":
        return "        // signed by `who`"
    if kind == "guard":
        op, left, right = a[1]
        return (f"        assert!({_expr(left, params)} {op} {_expr(right, params)});")
    if kind == "set_balance":
        return (f"        self.set_balance({_acct(a[1], params)}, "
                f"{_expr(a[2], params)});")
    if kind == "set_total":
        return f"        self.total = {_expr(a[1], params)};"
    if kind == "add_total":
        return f"        self.total += {_expr(a[1], params)};"
    if kind == "bind":
        return f"        let {a[1]} = {_expr(a[2], params)};"
    raise ValueError(f"unsupported action: {kind}")


def _method(name, program) -> str:
    params = program.param_names
    args = [f"{p}: u64" if p == "amount" else f"{p}: &str" for p in params]
    body = "\n".join(_action(a, params) for a in program.actions)
    return (f"    fn {name}(&mut self, who: &str, {', '.join(args)}) {{\n"
            f"        let _ = who;\n{body}\n    }}")


def render_pallet_cargo_test(source_path: str, sequence: list[dict],
                             invariant_id: str) -> str:
    """A standalone ``#[test]`` that replays ``sequence`` against the model."""
    from ..ingest.rust import ingest_rust
    from ..ingest.rust_synth import synthesize_pallet

    target = synthesize_pallet(ingest_rust(source_path)).target
    if target is None:
        return ""
    programs = target._programs
    methods = "\n\n".join(_method(name, prog) for name, prog in programs.items())
    calls = []
    for step in sequence:
        name = step.get("action")
        if name not in programs:
            continue
        actor = step.get("actor", "attacker")
        params = step.get("params") or {}
        args = [f'"{actor}"']
        for p in programs[name].param_names:
            v = params.get(p, 0)
            args.append(f"{v}u64" if p == "amount" else f'"{v}"')
        calls.append(f"        m.{name}({', '.join(args)});")
    call_body = "\n".join(calls)
    return f"""// Model-level cargo test for {invariant_id} on {source_path}.
//
// MODEL-LEVEL: it mirrors the pallet's parsed accounting actions, not a mock
// Substrate runtime. The runner compiles and runs it with cargo; a PASS is a
// model reproduction, never a chain reproduction.
#[cfg(test)]
mod blackheart_repro {{
    use std::collections::BTreeMap;

    struct Model {{
        total: u64,
        balances: BTreeMap<String, u64>,
    }}

    impl Model {{
        fn new() -> Self {{
            let mut balances = BTreeMap::new();
            balances.insert("alice".to_string(), 100u64);
            balances.insert("bob".to_string(), 100u64);
            Self {{ total: 200, balances }}
        }}

        fn balance(&self, who: &str) -> u64 {{
            *self.balances.get(who).unwrap_or(&0)
        }}

        fn set_balance(&mut self, who: &str, amount: u64) {{
            self.balances.insert(who.to_string(), amount);
        }}

{methods}
    }}

    #[test]
    fn reproduces_the_witness() {{
        let mut m = Model::new();
{call_body}
        let sum: u64 = m.balances.values().sum();
        assert_ne!(m.total, sum, "{invariant_id} broken");
    }}
}}
"""


_CONFIG_DEFAULTS = {
    "RuntimeEvent": "RuntimeEvent",
    "RuntimeOrigin": "RuntimeOrigin",
    "RuntimeCall": "RuntimeCall",
    "RuntimeHoldReason": "RuntimeHoldReason",
    "RuntimeFreezeReason": "RuntimeFreezeReason",
    "Currency": "Balances",
    "NativeBalance": "Balances",
    "WeightInfo": "()",
}


def _config_types(source: str | None) -> list[tuple[str, str | None]]:
    """The pallet's ``#[pallet::config]`` associated types and their defaults."""
    if not source:
        return []
    m = re.search(
        r"#\[pallet::config\][\s\S]*?\btrait\s+Config\b[\s\S]*?\{([\s\S]*?)\n\s*\}",
        source,
    )
    body = m.group(1) if m else ""
    return [(n, _CONFIG_DEFAULTS.get(n))
            for n in re.findall(r"\btype\s+([A-Z]\w*)\s*:", body)]


def render_frame_support_template(pallet: str, sequence: list[dict],
                                  source: str | None = None) -> str:
    """Emit a ``frame_support`` ``construct_runtime!`` harness *template*.

    The ``#[pallet::config]`` associated types are read from ``source`` when it
    is given: a known type gets a working default (``RuntimeEvent``,
    ``RuntimeOrigin``, ``Currency = Balances``, ``WeightInfo = ()``) and an
    unknown one is emitted as a named ``TODO``, never guessed. It remains a
    template: the unknown associated types and the witness body are completed
    by the operator. The runnable harness is ``render_pallet_cargo_test``.
    """
    calls = "\n".join(
        f"        // {a.get('actor', 'attacker')}.{a.get('action')}"
        for a in sequence
    )
    types = _config_types(source)
    assoc = ["    type RuntimeEvent = RuntimeEvent;"]
    needs_balances = False
    for name, default in types:
        if name == "RuntimeEvent":
            continue
        if default == "Balances":
            needs_balances = True
        if default is not None:
            assoc.append(f"    type {name} = {default};")
        else:
            assoc.append(
                f"    // TODO: supply `type {name} = ...;` from the pallet's Config")
    balances = "        Balances: pallet_balances,\n" if needs_balances else ""
    return (
        "// frame_support harness TEMPLATE for `%s`.\n"
        "// Fill in the remaining `TODO` types from the pallet's own `Config`.\n"
        "use frame_support::construct_runtime;\n"
        "use sp_runtime::BuildStorage;\n\n"
        "construct_runtime!(\n"
        "    pub enum Test {\n"
        "        System: frame_system,\n"
        "%s"
        "        Pallet: %s,\n"
        "    }\n"
        ");\n\n"
        "impl frame_system::Config for Test {\n"
        "    type RuntimeEvent = RuntimeEvent;\n"
        "    type BaseCallFilter = frame_support::traits::Everything;\n"
        "    type BlockWeights = ();\n"
        "    type BlockLength = ();\n"
        "    type DbWeight = ();\n"
        "    type RuntimeOrigin = RuntimeOrigin;\n"
        "    type RuntimeCall = RuntimeCall;\n"
        "    type Hash = sp_core::H256;\n"
        "    type Hashing = sp_runtime::traits::BlakeTwo256;\n"
        "    type AccountId = u64;\n"
        "    type Lookup = sp_runtime::traits::IdentityLookup<Self::AccountId>;\n"
        "    type Block = frame_system::mocking::MockBlock<Test>;\n"
        "    type RuntimeTask = ();\n"
        "    type Nonce = u64;\n"
        "}\n\n"
        "impl %s::Config for Test {\n"
        "%s\n"
        "}\n\n"
        "#[test]\n"
        "fn reproduces_the_witness() {\n"
        "    let mut ext = sp_io::TestExternalities::new_empty();\n"
        "    ext.execute_with(|| {\n"
        "        // TODO: seed state, then run the witness\n"
        "%s\n"
        "    });\n"
        "}\n"
    ) % (pallet, balances, pallet, pallet, "\n".join(assoc), calls)
