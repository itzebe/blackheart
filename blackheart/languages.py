"""The one name boundary: every language BLACKHEART claims to know, and how far
it can actually go in each.

Seven layers used to carry their own language list -- the rule packs, the
arsenal's tool plan, the ingest scanners, the source-model dispatch, the
reproduction adapters, the target ledger and the capability statement -- and
nothing checked that they agreed. They drifted: the arsenal said *"no FunC
scanner yet"* after the TON pack shipped, and the capability statement counted
"four deep environments" while eleven already had a model.

This module is the single source of truth. Everything else reads *this* table,
and :func:`validate` refuses an inconsistent registry instead of letting a claim
grow arms. The four tiers are the honest answer to "can it model this?":

``EXECUTABLE``
    a target model is derived from source and searched (the certifier, the
    portfolio, the value engine, a PoC). The strongest claim.
``REPRO_ONLY``
    no in-engine model, but an operator-supplied spec can be *executed*
    against the real source, so a witness can be replayed (never derived).
``LEADS_ONLY``
    a rule pack yields statically triaged leads. A lead is never a finding.
``INFRA``
    a manifest (container, IaC, CI, unit file) is scanned, never executed.

A tier is a bound, not a boast: every entry names the exact limitation, and the
tier is computed from the fields, so a language cannot be called executable
without naming the module that makes it so.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

CODE = "code"
INFRA = "infra"

TIER_EXECUTABLE = "EXECUTABLE"
TIER_REPRO_ONLY = "REPRO_ONLY"
TIER_LEADS_ONLY = "LEADS_ONLY"
TIER_INFRA = "INFRA"
TIERS: tuple[str, ...] = (TIER_EXECUTABLE, TIER_REPRO_ONLY, TIER_LEADS_ONLY, TIER_INFRA)

#: Verification date of this table (the tier of a language, not its tool version).
VERIFIED_AT = "2026-12-11"

_LEADS_LIMIT = ("A rule pack only: every hit is a lead, never a certified "
                "model. A clean scan is not a secure program.")
_INFRA_LIMIT = ("A manifest is scanned, never executed: every hit is a lead, "
                "and a clean scan is not a deployed environment.")


@dataclass(frozen=True)
class Language:
    """One language, and every layer's fact about it in one place."""

    name: str
    kind: str = CODE
    #: Alternative spellings a caller may use (a detection id, a short name).
    aliases: tuple[str, ...] = ()
    #: Source suffixes, for documentation and drift checks.
    extensions: tuple[str, ...] = ()
    #: ``ingest`` surface scanner id, when one exists (see ingest.coverage).
    scanner: str = ""
    #: The module implementing the scanner when it is not ``ingest.<scanner>``.
    scanner_module: str = ""
    #: Model families this language can be derived into, strongest first.
    models: tuple[str, ...] = ()
    #: The module implementing the model (a dotted path inside the package).
    model_module: str = ""
    #: Replay adapter id, when a spec can be executed on the real source.
    repro: str = ""
    repro_module: str = ""
    #: External scanners `arsenal` can run (each must be in engines.external).
    tools: tuple[str, ...] = ()
    #: Deeper engines worth naming in a plan (the `engines` registry runs these).
    engines: tuple[str, ...] = ()
    #: Non-scanner engines worth naming in a plan.
    engine_hints: tuple[str, ...] = ()
    #: The entry point that sets this tier apart.
    command: str = ""
    limitation: str = ""

    @property
    def tier(self) -> str:
        if self.kind == INFRA:
            return TIER_INFRA
        if self.models:
            return TIER_EXECUTABLE
        if self.repro:
            return TIER_REPRO_ONLY
        return TIER_LEADS_ONLY

    @property
    def executable(self) -> bool:
        return self.tier == TIER_EXECUTABLE

    def to_dict(self) -> dict:
        return {
            "name": self.name, "kind": self.kind, "tier": self.tier,
            "aliases": list(self.aliases), "extensions": list(self.extensions),
            "scanner": self.scanner, "scanner_module": self.scanner_module,
            "models": list(self.models),
            "model_module": self.model_module, "repro": self.repro,
            "repro_module": self.repro_module, "tools": list(self.tools),
            "engines": list(self.engines),
            "engine_hints": list(self.engine_hints), "command": self.command,
            "limitation": self.limitation, "verified_at": VERIFIED_AT,
        }


#: The table. Order is the order every renderer prints, so the tiers read
#: strongest-first and a diff shows exactly what changed tier.
_TABLE: tuple[Language, ...] = (
    # -- executable: a model is derived and searched ----------------------- #
    Language(
        "Solidity", aliases=("sol",), extensions=(".sol",), scanner="solidity", scanner_module="solidity",
        models=("synthesize", "protocol", "ast-synthesize"),
        model_module="blackheart.ingest.synthesize",
        repro="foundry", repro_module="blackheart.repro.pocgen",
        tools=("semgrep",),
        engines=("slither", "wake", "halmos", "echidna", "medusa"),
        engine_hints=("blackheart ingest --synthesize", "blackheart pipeline --source",
                      "blackheart fork-repro"),
        command="blackheart pipeline --source <tree> --poc",
        limitation=(
            "The synthesised statement subset is bounded: inline assembly, try/catch, "
            "while loops and index-dependent bounds stay unmodelled and are named in "
            "the coverage ledger. A witness is model-level until a PoC runs."),
    ),
    Language(
        "Vyper", aliases=("vy",), extensions=(".vy",), scanner="vyper", scanner_module="vyper",
        models=("vyper-synthesize",), model_module="blackheart.ingest.vyper_synth",
        tools=("semgrep",),
        engines=("slither", "wake"),
        engine_hints=("blackheart ingest --language vyper",),
        command="blackheart drive <tree>",
        limitation=(
            "Translated onto the Solidity interpreter; an unreadable construct marks "
            "the operation unmodelled. A Vyper-only tree has no in-engine EVM PoC "
            "today, so a witness stays model-level."),
    ),
    Language(
        "Rust/Substrate", aliases=("rust", "substrate"), extensions=(".rs",),
        scanner="rust", scanner_module="rust", models=("pallet", "anchor"),
        model_module="blackheart.ingest.rust_synth",
        repro="cargo", repro_module="blackheart.repro.pallet_cargo",
        tools=("semgrep",),
        engines=("cargo-audit", "cargo-deny", "cargo-fuzz"),
        engine_hints=("blackheart ingest --language rust", "blackheart pallet",
                      "blackheart svm study"),
        command="blackheart drive <crate>",
        limitation=(
            "A pallet model needs a Total value and a Balances map; an Anchor program "
            "needs #[derive(Accounts)]. Lamport arithmetic, weight accounting and full "
            "runtime semantics are unmodelled."),
    ),
    Language(
        "Go", aliases=("golang",), extensions=(".go",), scanner="go",
        scanner_module="golang",
        models=("cosmos", "ledger"), model_module="blackheart.cosmos.model",
        tools=("gosec", "govulncheck", "staticcheck", "semgrep"),
        engine_hints=("blackheart hunt --source <tree>",
                      "blackheart ingest --language go",
                      "blackheart cosmos from-go", "blackheart interrogate --language go"),
        command="blackheart hunt --source <tree>",
        limitation=(
            "A struct with a balances map whose methods move value, modelled as "
            "balance accounting (conservation + supply-authorization); a struct "
            "field the code compares against is seeded, never offered as an input. "
            "The Cosmos reference accounting model is reachable with `cosmos "
            "from-go` / `cosmos certify`; IBC, BeginBlock/EndBlock, governance "
            "execution, the EVM lane and slashing rounding are unmodelled."),
    ),
    Language(
        "JavaScript/TypeScript", aliases=("javascript", "typescript", "js", "ts"),
        extensions=(".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
        models=("js-ts",), model_module="blackheart.ingest.js_ts_synth",
        repro="node", repro_module="blackheart.ingest.js_ts_repro",
        tools=("njsscan", "retire", "semgrep"),
        engine_hints=("blackheart scan <tree>",),
        command="blackheart hunt --source <tree> --repro",
        limitation=(
            "A class with a balances map whose methods move value. A target outside "
            "that shape is UNMODELLED; a string-literal authorization guard is not "
            "parseable, so a guarded mint is conservatively excluded (a miss)."),
    ),
    Language(
        "Python", aliases=("py",), extensions=(".py",),
        models=("python",), model_module="blackheart.ingest.py_synth",
        repro="python3", repro_module="blackheart.repro.lang",
        tools=("bandit", "pip-audit", "semgrep"),
        engine_hints=("blackheart scan <tree>",),
        command="blackheart hunt --source <tree> --repro",
        limitation=(
            "The same two-account token shape, after an indentation normalisation. A "
            "class whose constructor requires arguments is constructed by the harness; "
            "anything else is UNMODELLED."),
    ),
    Language(
        "Java", extensions=(".java",), scanner="java", scanner_module="java",
        models=("ledger",), model_module="blackheart.ingest.ledger_synth",
        repro="lang", repro_module="blackheart.repro.lang",
        tools=(),
        engine_hints=("blackheart scan <tree>", "blackheart interrogate --language java"),
        command="blackheart lang-repro --spec <file>",
        limitation=(
            "A ledger model for a class with a balances map and a value-moving method. "
            "Spring/EE request handling, reflection and generics are unmodelled."),
    ),
    Language(
        "C#", aliases=("csharp", "cs"), extensions=(".cs",), scanner="csharp", scanner_module="csharp",
        models=("ledger",), model_module="blackheart.ingest.ledger_synth",
        repro="lang", repro_module="blackheart.repro.lang",
        command="blackheart lang-repro --spec <file>",
        limitation=(
            "The ledger shape only; ASP.NET routing, EF and reflection are unmodelled. "
            "Replay needs mcs + mono, else UNAVAILABLE."),
    ),
    Language(
        "PHP", extensions=(".php",), scanner="php", scanner_module="php",
        models=("ledger",), model_module="blackheart.ingest.ledger_synth",
        repro="lang", repro_module="blackheart.repro.lang",
        tools=("semgrep",),
        command="blackheart lang-repro --spec <file>",
        limitation=(
            "The ledger shape only; a framework request lifecycle and magic methods are "
            "unmodelled."),
    ),
    Language(
        "Ruby", aliases=("rb",), extensions=(".rb",), scanner="ruby",
        models=("ledger",), model_module="blackheart.ingest.ledger_synth",
        repro="lang", repro_module="blackheart.repro.lang",
        command="blackheart lang-repro --spec <file>",
        limitation=(
            "The ledger shape only (methods are recovered from `def` blocks); Rails "
            "callbacks and metaprogramming are unmodelled."),
    ),
    Language(
        "TON FunC/Tact", aliases=("ton", "func", "tact"),
        extensions=(".fc", ".func", ".tact"),
        models=("ton-derive", "ledger"), model_module="blackheart.ton.derive",
        engine_hints=("blackheart ton scan", "blackheart ton hunt",
                      "blackheart scan <tree>"),
        command="blackheart ton hunt <tree>",
        limitation=(
            "`ton hunt` derives authorization from the recovered Tact surface: TVM gas, "
            "asynchronous delivery, the masterchain split and jetton payloads are "
            "unmodelled, and a broken invariant is a lead about authorization shape. "
            "`ton ledger <tree>` complements it by modelling balance accounting "
            "(conservation + supply-authorization) from the source bodies."),
    ),
    # -- repro only: no model, but a spec can be executed ------------------ #
    Language(
        "Cairo", aliases=("cairo",), extensions=(".cairo",),
        models=("ledger",), model_module="blackheart.ingest.ledger_synth",
        repro="cairo", repro_module="blackheart.repro.cairo",
        command="blackheart hunt --source <tree>",
        limitation=(
            "The ledger model reads a Starknet contract's `total` and LegacyMap "
            "`balances` and its external functions, and asserts conservation and "
            "supply-authorization; a `self.total.write(self.total.read() + v)` and a "
            "`self.balances.read/write` are understood. Anything else (a felt-only "
            "arithmetic, `#[external]` dispatch through a component, events) is named "
            "UNMODELLED. A Scarb package with a #[test] can also be compiled and run "
            "(`scarb cairo-test`); a missing scarb is UNAVAILABLE, never a pass."),
    ),
    Language(
        "Move", aliases=("move",), extensions=(".move",),
        models=("ledger",), model_module="blackheart.ingest.ledger_synth",
        repro="move", repro_module="blackheart.repro.move",
        command="blackheart hunt --source <tree>",
        limitation=(
            "The ledger model reads a module's `total` and `Table` `balances` and its "
            "`public entry fun`s, resolving `table::borrow_mut` aliases and "
            "`signer::address_of`, and asserts conservation and supply-authorization. "
            "Framework calls (`coin::mint_to`, `balance::join`) are named UNMODELLED "
            "rather than guessed. A Move.toml package can also be run with "
            "`aptos move test`; a missing aptos is UNAVAILABLE, never a pass."),
    ),
    # -- leads only: a rule pack ------------------------------------------- #
    Language("C/C++", aliases=("cpp", "c++", "c"), extensions=(".c", ".cc", ".cpp", ".h", ".hpp"),
             tools=("cppcheck", "clang-tidy", "semgrep"),
             limitation=_LEADS_LIMIT + " cppcheck/clang-tidy are MANUAL: they need a "
             "compile database, and the registry never guesses a command line."),
    Language("Kotlin", aliases=("kt",), extensions=(".kt",), limitation=_LEADS_LIMIT),
    Language("Scala", extensions=(".scala",), limitation=_LEADS_LIMIT),
    Language("Dart", extensions=(".dart",), limitation=_LEADS_LIMIT),
    Language("Swift", extensions=(".swift",), limitation=_LEADS_LIMIT),
    Language("Elixir", aliases=("ex",), extensions=(".ex", ".exs"),
             models=("ledger", "request-authorization"),
             model_module="blackheart.ingest.ledger_synth",
             command="blackheart hunt --source <tree>",
             limitation=(
                 "The ledger model reads a `defmodule`'s `state.balances`/`state.total` "
                 "and its `def` clauses' `Map.put`/`Map.get`/`Map.update!` and "
                 "`%{state | ...}` updates, reads `when` and `if ... do raise` as "
                 "guards, and asserts conservation and supply-authorization. A "
                 "GenServer callback or a construct outside that grammar is named "
                 "UNMODELLED. Phoenix route reachability is not modelled, so a rule "
                 "pack lead over Elixir is still a lead.")),
    Language("Perl", aliases=("pl",), extensions=(".pl", ".pm"), limitation=_LEADS_LIMIT),
    Language("Lua", extensions=(".lua",), limitation=_LEADS_LIMIT),
    Language("Zig", extensions=(".zig",), limitation=_LEADS_LIMIT),
    Language("Objective-C", aliases=("objc", "objective-c"), extensions=(".m", ".mm"),
             limitation=_LEADS_LIMIT),
    # A template is markup with an expression language: the rule pack reads the
    # escaping choices (safe/raw/html_safe/v-html) and never executes the engine.
    Language("HTML/Templates", aliases=("html", "jinja", "erb", "blade", "razor"),
             extensions=(".html", ".htm", ".jinja", ".jinja2", ".j2", ".twig",
                         ".erb", ".jsp", ".jspx", ".cshtml", ".hbs", ".ejs",
                         ".pug", ".tpl", ".mustache", ".vue", ".svelte"),
             limitation=("A rule pack only: it reads the escaping choice in a "
                         "template (safe/raw/html_safe/v-html) and every hit is a "
                         "lead. The engine's runtime context, a custom escaper and "
                         "a value escaped in another layer are not modelled, so a "
                         "clean template is not a secure page.")),

    # -- deployment scripts, database queries and message schemas ---------- #
    Language("Shell", aliases=("shell", "sh", "bash", "zsh"),
             extensions=(".sh", ".bash", ".zsh"), limitation=_LEADS_LIMIT),
    Language("SQL", aliases=("sql", "ddl", "dml"), extensions=(".sql",),
             limitation=_LEADS_LIMIT),
    Language("Protobuf", kind=INFRA, aliases=("protobuf", "proto", "protobuf3"),
             extensions=(".proto",), limitation=_INFRA_LIMIT),

    # -- infrastructure: a manifest, never executed ------------------------ #
    Language("Dockerfile", kind=INFRA, aliases=("docker",), extensions=("Dockerfile",),
             limitation=_INFRA_LIMIT),
    Language("Docker Compose", kind=INFRA, aliases=("compose", "docker-compose"),
             extensions=("docker-compose.yml", "compose.yml"), limitation=_INFRA_LIMIT),
    Language("Kubernetes", kind=INFRA, aliases=("k8s",), extensions=(".yaml",),
             limitation=_INFRA_LIMIT),
    Language("Terraform", kind=INFRA, aliases=("tf", "hcl"), extensions=(".tf", ".tfvars"),
             limitation=_INFRA_LIMIT),
    Language("Nginx", kind=INFRA, aliases=("nginx.conf",), extensions=(".conf",),
             limitation=_INFRA_LIMIT),
    Language("GitHub Actions", kind=INFRA, aliases=("gha", "github-actions", "actions"),
             extensions=(".yml",), limitation=_INFRA_LIMIT),
    Language("Systemd", kind=INFRA, aliases=("unit",), extensions=(".service", ".timer"),
             limitation=_INFRA_LIMIT),
)

REGISTRY: dict[str, Language] = {language.name: language for language in _TABLE}

#: Every accepted spelling (name included) -> the canonical name.
_ALIASES: dict[str, str] = {}
for _language in _TABLE:
    for _spelling in (_language.name, *_language.aliases):
        _ALIASES[_spelling.casefold()] = _language.name


# --------------------------------------------------------------------------- #
# Lookup
# --------------------------------------------------------------------------- #

def canonical(name: str) -> str:
    """The canonical name for ``name`` (a name, alias or detection id), or ``""``."""
    return _ALIASES.get(str(name).strip().casefold(), "")


def get(name: str) -> Language | None:
    """The :class:`Language` for any accepted spelling, or ``None``."""
    found = canonical(name)
    return REGISTRY.get(found) if found else None


def tier(name: str) -> str:
    """The tier of ``name``; an unknown language is ``""`` (never a guess)."""
    language = get(name)
    return language.tier if language else ""


def all_languages() -> tuple[Language, ...]:
    return _TABLE


def names() -> tuple[str, ...]:
    return tuple(language.name for language in _TABLE)


def code_languages() -> tuple[str, ...]:
    return tuple(language.name for language in _TABLE if language.kind == CODE)


def infra_languages() -> tuple[str, ...]:
    return tuple(language.name for language in _TABLE if language.kind == INFRA)


def with_tier(wanted: str) -> tuple[Language, ...]:
    return tuple(language for language in _TABLE if language.tier == wanted)


def executable_languages() -> tuple[str, ...]:
    return tuple(language.name for language in _TABLE if language.executable)


def model_families(name: str) -> tuple[str, ...]:
    language = get(name)
    return language.models if language else ()


def model_module(family: str) -> str:
    """The module implementing ``family``, or ``""`` (a family must be declared)."""
    for language in _TABLE:
        if family in language.models:
            return language.model_module
    return ""


#: Language -> ingest surface scanner id (the one direction ``ingest`` reads).
SCANNERS: dict[str, str] = {
    language.name: language.scanner for language in _TABLE if language.scanner
}

#: Language -> the model families it can be derived into (empty: none).
MODELS: dict[str, tuple[str, ...]] = {
    language.name: language.models for language in _TABLE if language.models
}

#: Language -> the module implementing its model.
MODEL_MODULES: dict[str, str] = {
    language.name: language.model_module for language in _TABLE if language.model_module
}


def models_for(name: str) -> tuple[str, ...]:
    """The model families a language can be derived into (empty when none)."""
    language = get(name)
    return language.models if language else ()


#: The model families ``ingest.source_model.derive_model_target`` can build here
#: and now. A family in ``MODELS`` but not here is real capability behind another
#: command (``blackheart cosmos``, ``blackheart ton``), and ``derive_model_target``
#: refuses it with that command's name -- so it must not read as derivable.
#: ``tests/test_languages.py`` binds this to ``source_model.DERIVERS`` both ways.
DERIVABLE_FAMILIES: tuple[str, ...] = (
    "synthesize", "vyper-synthesize", "pallet", "js-ts", "python", "ledger",
    "request-authorization",
)


def derivable(name: str) -> bool:
    """True when ``derive_model_target`` can build this language's model now."""
    return any(family in DERIVABLE_FAMILIES for family in models_for(name))


def has_model(name: str) -> bool:
    """True when the engine can build an executable model from this language now.

    This is the one predicate the routing reads: ``hunt`` and ``pursue`` send a
    tree to ``derive_model_target`` only when it answers True. A language whose
    model lives behind another command answers False and is routed to that
    command by name -- promising a derivation the seam cannot perform is the
    defect this predicate exists to prevent.
    """
    return derivable(name)


def model_via(name: str) -> str:
    """The command that derives this language's model ("" when there is none)."""
    language = get(name)
    return language.command if language and language.models else ""


#: Language -> the module implementing its scanner.
SCANNER_MODULES: dict[str, str] = {
    language.name: f"blackheart.ingest.{language.scanner_module}"
    for language in _TABLE if language.scanner_module
}

#: Detection id / alias -> external tools (arsenal's plan).
def tools_for(name: str) -> tuple[str, ...]:
    language = get(name)
    return language.tools if language else ()


def engine_hints_for(name: str) -> tuple[str, ...]:
    language = get(name)
    return language.engine_hints if language else ()


def engines_for(name: str) -> tuple[str, ...]:
    language = get(name)
    return language.engines if language else ()


def counts() -> dict[str, int]:
    """How many languages sit in each tier, and how many are code vs infra."""
    tiers = {tier_name: len(with_tier(tier_name)) for tier_name in TIERS}
    return {**tiers, "code": len(code_languages()),
            "infra": len(infra_languages()), "total": len(_TABLE)}


def as_dict() -> dict:
    return {"verified_at": VERIFIED_AT, "counts": counts(),
            "languages": [language.to_dict() for language in _TABLE]}


def render_markdown() -> str:
    summary = counts()
    lines = [
        "# Language coverage",
        "",
        f"{summary['total']} languages ({summary['code']} code + {summary['infra']} "
        f"infrastructure), verified {VERIFIED_AT}: "
        f"{summary[TIER_EXECUTABLE]} executable, {summary[TIER_REPRO_ONLY]} "
        f"reproducible from a spec, {summary[TIER_LEADS_ONLY]} leads only, "
        f"{summary[TIER_INFRA]} infrastructure.",
        "",
        "| language | tier | model | reproduction | limitation |",
        "|---|---|---|---|---|",
    ]
    for language in _TABLE:
        model = ", ".join(language.models) or "—"
        if language.models and not derivable(language.name) and language.command:
            # A model the source seam cannot build must say where it does live, or
            # the table promises a derivation `derive_model_target` refuses.
            model += f" (via `{language.command}`)"
        repro = language.repro or "—"
        lines.append(f"| {language.name} | {language.tier} | {model} | {repro} | "
                     f"{language.limitation.replace('|', '/')} |")
    lines += ["", "A lead is not a finding, and a clean scan is not a secure program."]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# The one check every layer runs
# --------------------------------------------------------------------------- #

def validate(*, packs: Iterable[str] | None = None) -> None:
    """Refuse an inconsistent registry, or raise ``RuntimeError``.

    ``packs`` is the set of languages the scanner actually has a rule pack for;
    the pack module passes its own keys so the drift is caught at import rather
    than in a review. Every other check is on the table itself.
    """
    problems: list[str] = []

    seen: dict[str, str] = {}
    for language in _TABLE:
        for spelling in (language.name, *language.aliases):
            key = spelling.casefold()
            if key in seen and seen[key] != language.name:
                problems.append(f"alias {spelling!r} names both {seen[key]} and "
                                f"{language.name}")
            seen[key] = language.name

    for language in _TABLE:
        if language.kind not in (CODE, INFRA):
            problems.append(f"{language.name}: unknown kind {language.kind!r}")
        if language.kind == INFRA and language.models:
            problems.append(f"{language.name}: infrastructure must not name a model")
        if language.models and not language.model_module:
            problems.append(f"{language.name}: models named with no module")
        if language.repro and not language.repro_module:
            problems.append(f"{language.name}: repro named with no module")
        if language.scanner and not (language.scanner_module or language.models):
            problems.append(
                f"{language.name}: scanner id with no module and no model")
        if not language.limitation:
            problems.append(f"{language.name}: no named limitation")

    if packs is not None:
        pack_set = {name for name in packs}
        registry_set = set(names())
        for name in sorted(registry_set - pack_set):
            problems.append(f"{name}: in the registry with no rule pack")
        for name in sorted(pack_set - registry_set):
            problems.append(f"{name}: rule pack with no registry entry")

    if problems:
        raise RuntimeError("language registry is inconsistent: " + "; ".join(problems))


validate()
