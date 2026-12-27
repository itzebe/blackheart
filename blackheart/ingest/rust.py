"""Rust / Substrate and Solana / Anchor attack-surface ingestion.

The Solidity scanner answers "what can an unprivileged account call here?". A
Polkadot-SDK runtime and a Solana program are different environments with the
same question, and the EVM engines cannot read a line of either. This module is
the Rust counterpart of ``ingest.solidity``: a lexer-grade scan of pallets and
dispatchables (with their weight annotation), or of Anchor instruction handlers
and their ``Accounts`` structs, attributes and body, so the rule engine in
``ingest.rust_flags`` can produce evidence at an exact ``file:line``.

It is deliberately a *scanner*, not a compiler. It cannot resolve macros, trait
bounds or generics, and it says so: anything it could not parse is reported in
``RustSurfaceReport.errors`` rather than guessed at. A dispatchable it fails to
recognise is a blind spot the caller must know about, never a silent "clean".
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Iterable, Iterator, Optional

from .solidity import line_of

#: Directories that hold vendored code, fixtures or build output. Scanning them
#: would report the same lead hundreds of times and bury the real surface.
SKIP_DIRS = {
    "target", "vendor", "node_modules", ".git", ".cargo", "benches",
    "tests", "test", "examples", "example", "mocks", "mock",
}


def strip_rust_noise(src: str) -> str:
    """Blank comments and literals, preserving length and newlines.

    Offsets stay identical to the original, so ``line_of`` on the stripped text
    is the real line. Rust needs more care than Solidity: block comments nest,
    raw strings carry a variable number of ``#``, and ``'a`` is a lifetime, not
    a character literal.
    """
    out = list(src)
    i, n = 0, len(src)

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            end = src.find("\n", i)
            end = n if end == -1 else end
            blank(i, end)
            i = end
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
            continue
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i, min(j + 1, n))
            i = j + 1
            continue
        if c == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'r(#+)?"', src[i:])
            if m:
                hashes = m.group(1) or ""
                close = '"' + hashes
                start_body = i + len(m.group(0))
                end = src.find(close, start_body)
                end = n if end == -1 else end + len(close)
                blank(i, end)
                i = end
                continue
        if c == "'":
            # A lifetime (``'a``) has no closing quote; a char literal does.
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 2
                while j < n and src[j] != "'":
                    j += 1
                blank(i, min(j + 1, n))
                i = j + 1
                continue
            if i + 2 < n and src[i + 2] == "'":
                blank(i, i + 3)
                i += 3
                continue
        i += 1
    return "".join(out)


@dataclass(frozen=True)
class RustFunction:
    module: str
    name: str
    signature: str
    visibility: str
    is_dispatchable: bool
    weight: str
    body: str
    line: int
    #: The Anchor ``Context<T>`` / ``#[pallet::call]`` Accounts type, when the
    #: handler takes one. Empty for a plain Rust function.
    accounts_struct: str = ""
    #: The innermost ``mod <name>`` that encloses the function, so a qualified
    #: call (``helpers::check``) resolves to the right definition.
    enclosing_mod: str = ""
    #: The enclosing ``impl ... {`` header, so ``self.method()`` resolves to the
    #: method defined in that same impl rather than to an ambiguous name.
    enclosing_impl: str = ""

    @property
    def is_public(self) -> bool:
        return self.visibility.startswith("pub")


@dataclass(frozen=True)
class AnchorField:
    """One field of an Anchor ``#[derive(Accounts)]`` struct."""

    name: str
    type: str
    attrs: str
    line: int


@dataclass(frozen=True)
class AnchorAccounts:
    """A Solana/Anchor account-validation struct."""

    name: str
    line: int
    fields: tuple[AnchorField, ...] = ()

    def field(self, name: str) -> Optional[AnchorField]:
        for f in self.fields:
            if f.name == name:
                return f
        return None


@dataclass(frozen=True)
class RustModule:
    name: str
    path: str
    line: int
    functions: tuple[RustFunction, ...] = ()
    storage_items: tuple[str, ...] = ()
    #: ``use`` statements in the file, so a local alias can be resolved back to
    #: the module path it names.
    uses: tuple[str, ...] = ()
    anchor: bool = False
    accounts: tuple[AnchorAccounts, ...] = ()
    #: The ``declare_id!`` value, when this module is a program crate root.
    program_id: Optional[str] = None

    @property
    def dispatchables(self) -> tuple[RustFunction, ...]:
        return tuple(f for f in self.functions if f.is_dispatchable)

    def accounts_for(self, name: str) -> Optional[AnchorAccounts]:
        for a in self.accounts:
            if a.name == name:
                return a
        return None


@dataclass(frozen=True)
class RustSurfaceReport:
    root: str
    files: tuple[str, ...] = ()
    modules: tuple[RustModule, ...] = ()
    errors: tuple[str, ...] = field(default_factory=tuple)
    #: ``*.rs`` files read from the tree but excluded from the surface because
    #: they belong to no member of the root Cargo workspace (a vendored crate).
    #: The count travels with the surface so a coverage claim stays a claim about
    #: the target, not about everything on disk.
    skipped: tuple[str, ...] = ()

    @property
    def functions(self) -> tuple[RustFunction, ...]:
        return tuple(f for m in self.modules for f in m.functions)

    @property
    def dispatchables(self) -> tuple[RustFunction, ...]:
        return tuple(f for f in self.functions if f.is_dispatchable)

    @property
    def programs(self) -> tuple[tuple[str, str], ...]:
        """``(program id, crate directory)`` for every crate that declares one."""
        base = Path(self.root) if Path(self.root).is_dir() else Path(self.root).parent
        found: dict[str, str] = {}
        for module in self.modules:
            if module.program_id is None:
                continue
            crate = _crate_dir(base, base / module.path)
            rel = crate.relative_to(base) if crate.is_relative_to(base) else crate
            found.setdefault(module.program_id, str(rel))
        return tuple(sorted(found.items()))

    def scope_to_programs(self, ids: Iterable[str]) -> tuple["RustSurfaceReport", tuple[tuple[str, str], ...]]:
        """Keep the crates of the named programs; report the ones excluded.

        A module belongs to the program whose ``declare_id!`` shares its crate
        directory. A crate that declares no id is kept: it cannot be attributed
        to an out-of-scope program, and dropping it would read as a clean surface
        for code that was never opened. The excluded crates travel with the
        report so the denominator is visible.
        """
        wanted = set(ids)
        if not wanted:
            return self, ()
        base = Path(self.root) if Path(self.root).is_dir() else Path(self.root).parent
        crate_program: dict[Path, str] = {}
        for module in self.modules:
            if module.program_id is not None:
                crate_program[_crate_dir(base, base / module.path)] = module.program_id
        dropped: set[Path] = set()
        excluded: dict[str, str] = {}
        for crate, program in crate_program.items():
            if program not in wanted:
                dropped.add(crate)
                rel = crate.relative_to(base) if crate.is_relative_to(base) else crate
                excluded.setdefault(program, str(rel))

        def crate_of(relative: str) -> Path:
            return _crate_dir(base, base / relative)

        scoped = RustSurfaceReport(
            root=self.root,
            files=tuple(f for f in self.files if crate_of(f) not in dropped),
            modules=tuple(m for m in self.modules if crate_of(m.path) not in dropped),
            errors=self.errors,
            skipped=self.skipped,
        )
        return scoped, tuple(sorted(excluded.items()))


def _match_brace(src: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


_FN = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
_IMPL = re.compile(r"\bimpl\b([^{;]*)\{")
_STORAGE = re.compile(r"pub\s+type\s+([A-Za-z_][A-Za-z0-9_]*)")
_ATTR = re.compile(r"#\[([^\]]*)\]")
_PROGRAM = re.compile(r"#\[program\]\s*(?:pub\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*")
_DERIVE = re.compile(r"#\[derive\(([^)]*)\)\]")


_SELF_RECEIVER = re.compile(r"fn\s+\w+\s*\(\s*(?:&\s*(?:'\w+\s*)?)?(?:mut\s+)?self\b")


def _has_self_receiver(signature: str) -> bool:
    """A method is not a program instruction, whatever it takes.

    `fn validate(&self, ctx: &Context<ExecuteTransaction>)` is a helper on the
    accounts struct; treating it as an instruction added a phantom operation
    to the model and a false authorization lead on Squads Smart Account.
    """
    return bool(_SELF_RECEIVER.match(signature))


def _context_accounts(signature: str) -> str:
    """The Accounts type in ``Context<...>``, tolerating lifetimes and nesting.

    ``Context<'_, '_, 'info, 'info, ConfigTransactionExecute<'info>>`` matched
    nothing under a ``Context<\\s*Ident`` regex, so those instructions were
    invisible to the Anchor model while its coverage ledger read as complete.
    """
    match = re.search(r"\bContext\s*<", signature)
    if not match:
        return ""
    start = match.end()
    depth = 1
    for index in range(start, len(signature)):
        char = signature[index]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth == 0:
                inner = signature[start:index]
                args: list[str] = []
                buffer: list[str] = []
                nesting = 0
                for ch in inner:
                    if ch in "<([":
                        nesting += 1
                    elif ch in ">)]":
                        nesting -= 1
                    if ch == "," and nesting == 0:
                        args.append("".join(buffer).strip())
                        buffer = []
                    else:
                        buffer.append(ch)
                args.append("".join(buffer).strip())
                types = [arg for arg in args if arg and not arg.startswith("'")]
                if not types:
                    return ""
                ident = re.match(r"[A-Za-z_][A-Za-z0-9_]*", types[-1])
                return ident.group(0) if ident else ""
    return ""


_ACCOUNT_FIELD = re.compile(
    r"^(?:pub\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+?),?\s*$"
)


def _parse_anchor_accounts(src: str) -> tuple[AnchorAccounts, ...]:
    """Recover Solana/Anchor ``#[derive(Accounts)]`` structs and their constraints.

    Each field carries the concatenated text of its ``#[account(...)]``
    attribute(s), so a rule can tell a validated account (``address``,
    ``owner``, ``seeds``, ``has_one``, ``constraint``, token mint/authority)
    from a bare writable one. A multi-line attribute is joined until its
    brackets close; that matters for precision, because Anchor's real structs
    wrap ``has_one``/``constraint`` across several lines and a line-only parser
    would read them as unguarded.

    The body is scanned with offsets into ``src`` (which is noise-stripped but
    position-preserving), so every field line is the real source line.
    """
    out: list[AnchorAccounts] = []
    for m in _DERIVE.finditer(src):
        if "Accounts" not in m.group(1):
            continue
        sm = re.search(r"\b(?:pub\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)", src[m.end():])
        if not sm:
            continue
        name = sm.group(1)
        name_at = m.end() + sm.start()
        brace = src.find("{", m.end() + sm.end())
        if brace == -1:
            continue
        end = _match_brace(src, brace)
        body = src[brace + 1:end]
        fields: list[AnchorField] = []
        pending = ""
        depth = 0
        offset = brace + 1
        for line in body.splitlines(keepends=True):
            stripped = line.strip()
            if depth > 0:
                pending = f"{pending} {stripped}".strip()
                depth += stripped.count("[") + stripped.count("(")
                depth -= stripped.count("]") + stripped.count(")")
                offset += len(line)
                continue
            if not stripped:
                offset += len(line)
                continue
            if stripped.startswith("#"):
                pending = stripped
                depth = stripped.count("[") + stripped.count("(")
                depth -= stripped.count("]") + stripped.count(")")
                offset += len(line)
                continue
            fm = _ACCOUNT_FIELD.match(stripped)
            if fm:
                attrs = pending.strip()
                ty = fm.group(2).strip().rstrip(",").strip()
                fields.append(
                    AnchorField(
                        name=fm.group(1),
                        type=ty,
                        attrs=attrs,
                        line=line_of(src, offset + (len(line) - len(line.lstrip()))),
                    )
                )
                pending = ""
            offset += len(line)
        out.append(AnchorAccounts(name=name, line=line_of(src, name_at), fields=tuple(fields)))
    return tuple(out)



def _attributes_before(src: str, index: int) -> list[str]:
    """Attribute blocks immediately preceding ``index``.

    Two things make a line-based scan wrong here. ``src[:index]`` ends mid-line,
    with the indentation and ``pub `` that precede ``fn``, so that partial line
    must be dropped before the run starts. And a weight is routinely written
    across several lines::

        #[pallet::weight(<T as Config>::WeightInfo::report_equivocation(
            key_owner_proof.validator_count(),
            T::MaxNominators::get(),
        ))]

    so attributes are matched as balanced ``#[...]`` blocks, not as lines. Doc
    comments between the attributes and ``fn`` are skipped.
    """
    head, _, partial = src[:index].rpartition("\n")
    attrs: list[str] = []
    same_line = re.search(r"#\[[^\]]*\]", partial)
    if same_line:
        attrs.append(" ".join(same_line.group(0).split()))

    text = head
    while True:
        text = text.rstrip()
        if not text.endswith("]"):
            last_line = text.rsplit("\n", 1)[-1].strip()
            if last_line.startswith("///") or last_line.startswith("//!"):
                text = text[: len(text) - len(last_line)]
                continue
            break
        depth = 0
        start = None
        i = len(text) - 1
        while i >= 0:
            ch = text[i]
            if ch in "])":
                depth += 1
            elif ch in "[(":
                depth -= 1
                if depth == 0 and ch == "[" and i > 0 and text[i - 1] == "#":
                    start = i - 1
                    break
            i -= 1
        if start is None:
            break
        attrs.append(" ".join(text[start:].split()))
        text = text[:start]
    return list(reversed(attrs))


def _scan_file(path: Path, root: Path, report_errors: list[str]) -> Optional[RustModule]:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:  # pragma: no cover - unreadable file
        report_errors.append(f"{path}: {exc}")
        return None

    src = strip_rust_noise(raw)
    anchor = "#[program]" in src or "derive(Accounts)" in src or "anchor_lang" in src
    accounts = _parse_anchor_accounts(src) if anchor else ()
    # A file can carry the program's account structs and nothing else (Squads V3
    # keeps every `#[derive(Accounts)]` in `account.rs`, with no `fn`/`impl`), so
    # dropping it here would hide the validation for every instruction.
    if "fn " not in src and "impl" not in src and not accounts:
        return None

    # Anchor marks its reachable surface two ways: a handler lives in the
    # `#[program]` module, and the real implementation takes `Context<T>`.
    # Both are dispatchables; the Accounts struct is the validation the handler
    # actually gets, so it is recovered alongside.
    program_ranges: list[tuple[int, int]] = []
    for m in _PROGRAM.finditer(src):
        brace = src.find("{", m.end())
        if brace != -1:
            program_ranges.append((m.start(), _match_brace(src, brace)))

    # Innermost enclosing `mod X {` for a byte, so a qualified call such as
    # `helpers::check` resolves to the definition in that module, not just the
    # file's flattened module.
    mod_ranges: list[tuple[int, int, str]] = []
    for m in re.finditer(r"\bmod\s+(\w+)\s*\{", src):
        mod_ranges.append((m.start(), _match_brace(src, m.end() - 1), m.group(1)))

    def enclosing_mod(idx: int) -> str:
        best, best_start = "", -1
        for start, end, name in mod_ranges:
            if start <= idx <= end and start > best_start:
                best, best_start = name, start
        return best

    # The enclosing `impl ... {` header, so `self.method()` resolves to the
    # method declared in the same impl block.
    impl_ranges: list[tuple[int, int, str]] = []
    for m in re.finditer(r"\bimpl\b([^{]*)\{", src):
        impl_ranges.append((m.start(), _match_brace(src, m.end() - 1),
                            " ".join(m.group(1).split())))

    def enclosing_impl(idx: int) -> str:
        best, best_start = "", -1
        for start, end, header in impl_ranges:
            if start <= idx <= end and start > best_start:
                # `start` makes two impls with the same header distinct keys, so
                # `self.m()` resolves to the method in *its own* impl block.
                best, best_start = f"{header}@{start}", start
        return best

    # Which byte ranges are inside a `#[pallet::call]` impl block. Modern pallets
    # spell it `#[pallet::call(weight(<T as Config>::WeightInfo))]`, so the marker
    # must allow a parenthesised argument; matching only the bare form silently
    # reported a pallet full of dispatchables as having none.
    call_ranges: list[tuple[int, int]] = []
    impl_weight = ""
    for m in re.finditer(r"#\[pallet::call\b[^\]]*\]", src):
        # Three spellings supply the weight for the whole impl: `weight(X)`,
        # `weight = X`, and `weight(<T as Config>::WeightInfo)`.
        if re.search(r"\bweight\b", m.group(0)):
            impl_weight = "impl-level weight"
        impl = _IMPL.search(src, m.end())
        if impl:
            call_ranges.append((impl.start(), _match_brace(src, impl.end() - 1)))

    def is_dispatchable_at(idx: int, attrs: list[str]) -> bool:
        if any("pallet::call_index" in a for a in attrs):
            return True
        return any(start <= idx <= end for start, end in call_ranges)

    module_name = path.stem
    impl = _IMPL.search(src)
    if impl:
        head = " ".join(impl.group(1).split())
        if "Pallet<" in head:
            module_name = f"{path.stem}::Pallet"

    functions: list[RustFunction] = []
    for m in _FN.finditer(src):
        name = m.group(1)
        # Skip the `fn` tokens of nested closures/macros by requiring a `(` next.
        rest = src[m.end():]
        paren = rest.find("(")
        brace = rest.find("{")
        semi = rest.find(";")
        if paren == -1 or (brace != -1 and brace < paren):
            continue
        if semi != -1 and semi < paren:
            continue  # a trait declaration, not a definition
        try:
            params_end = paren + _match_paren(rest, paren) + 1
        except Exception:  # pragma: no cover - malformed input
            continue
        # A trait declaration (`fn f(...) -> T;`) has no body; the next `{`
        # belongs to a different item, so skip it rather than stealing it.
        tail = rest[params_end:]
        next_brace = tail.find("{")
        next_semi = tail.find(";")
        if next_semi != -1 and (next_brace == -1 or next_semi < next_brace):
            continue
        body_start = src.find("{", m.end() + params_end)
        if body_start == -1:
            continue
        body_end = _match_brace(src, body_start)
        signature = " ".join(src[m.start():body_start].split())
        visibility = "pub" if re.search(r"\bpub\b", src[max(0, m.start() - 12):m.start()]) else "private"
        attrs = _attributes_before(src, m.start())
        weight = ""
        for attr in attrs:
            w = re.search(r"pallet::weight\s*\((.*)\)", attr)
            if w:
                weight = w.group(1).strip()
        accounts_struct = "" if _has_self_receiver(signature) else _context_accounts(signature)
        in_program = any(start <= m.start() <= end for start, end in program_ranges)
        dispatchable = is_dispatchable_at(m.start(), attrs) or bool(
            anchor and (in_program or accounts_struct)
        )
        if dispatchable and not weight:
            weight = impl_weight
        functions.append(
            RustFunction(
                module=module_name,
                name=name,
                signature=signature,
                visibility=visibility,
                is_dispatchable=dispatchable,
                weight=weight,
                body=src[body_start:body_end + 1],
                line=line_of(src, m.start()),
                accounts_struct=accounts_struct,
                enclosing_mod=enclosing_mod(m.start()),
                enclosing_impl=enclosing_impl(m.start()),
            )
        )

    storage = tuple(_STORAGE.findall(src))
    uses = tuple(re.findall(r"\buse\s+([^;]+);", src))
    # `strip_rust_noise` blanks string literals, so the id is read from the raw
    # text at the macro's offset (offsets are preserved). A commented-out
    # `declare_id!` is blanked in `src` and so cannot name a program.
    declared = None
    for macro in _DECLARE_ID.finditer(src):
        key = _BASE58_KEY.match(raw, macro.end())
        if key is None:
            continue
        if declared is None:
            declared = key.group(1)
        # The attribute is read from `raw`: `strip_rust_noise` blanks string
        # literals, so `feature = "devnet"` would read as an empty string.
        if _declares_production_id(raw[max(0, macro.start() - 160):macro.start()]):
            declared = key.group(1)
            break
    if not functions and not storage and not accounts:
        return None
    return RustModule(
        name=module_name,
        path=str(path.relative_to(root)) if path.is_relative_to(root) else str(path),
        line=1,
        functions=tuple(functions),
        storage_items=storage,
        uses=uses,
        anchor=anchor,
        accounts=accounts,
        program_id=declared,
    )


def _match_paren(src: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(src)):
        if src[i] == "(":
            depth += 1
        elif src[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


#: File stems that hold tests, mocks or benchmarks rather than the pallet itself.
#: A directory named ``tests`` was already skipped; ``src/tests.rs`` and
#: ``src/benchmarking.rs`` were not, and their helper functions are not
#: attacker-reachable.
SKIP_STEMS = {"tests", "test", "mock", "mocks", "benchmarking", "testing_utils", "benchmarks"}


def _workspace_members(root: Path) -> Optional[tuple[tuple[str, ...], bool]]:
    """The root manifest's ``[workspace] members``, and whether the root is a package.

    ``None`` when the scan root is not a Cargo workspace: a standalone crate has
    no member list, so every file it holds is production.
    """
    manifest = root / "Cargo.toml"
    if not manifest.is_file():
        return None
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8", errors="replace"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    workspace = data.get("workspace")
    if not isinstance(workspace, dict):
        return None
    members = tuple(m for m in workspace.get("members") or () if isinstance(m, str))
    return members, isinstance(data.get("package"), dict)


_DECLARE_ID = re.compile(r'declare_id!\s*\(')
_BASE58_KEY = re.compile(r'\s*"([1-9A-HJ-NP-Za-km-z]{32,44})"')

#: A feature whose name marks a non-production build. Raydium's CLMM declares the
#: devnet id first under ``#[cfg(feature = "devnet")]`` and mainnet second under
#: ``#[cfg(not(feature = "devnet"))]``; reading only the first ``declare_id!``
#: named the wrong program, and scope and funds live on mainnet.
_NON_PRODUCTION_FEATURE = re.compile(
    r"(devnet|localnet|testnet|staging|local|test)", re.IGNORECASE)


def _declares_production_id(prefix: str) -> bool:
    """Whether the ``#[cfg(...)]`` immediately before a ``declare_id!`` is production.

    ``#[cfg(not(feature = "devnet"))]`` is the production branch; a positive gate
    on a devnet-like feature is not. No attribute at all is production.
    """
    match = re.search(r"#\[cfg\(([^\]]*)\]\s*$", prefix.rstrip())
    if match is None:
        return True
    condition = match.group(1).replace(" ", "")
    if "not(" in condition.casefold():
        return True
    return _NON_PRODUCTION_FEATURE.search(condition) is None


def _crate_dir(root: Path, file: Path) -> Path:
    """The nearest ancestor of ``file`` (at or below ``root``) holding a manifest."""
    directory = file.parent
    while directory != root and root in directory.parents:
        if (directory / "Cargo.toml").is_file():
            return directory
        directory = directory.parent
    return root


def _production_files(root: Path, files: list[Path]) -> tuple[list[Path], list[str]]:
    """Split the walked files into the target's own crates and everything else.

    A repository vendors whole crates (Anchor's ``ts/packages/*/program`` are real
    SPL programs used by its TypeScript test harness) and ships documentation
    snippets; none of them is the target, and a lead on one is noise that buries
    the surface. Only a root Cargo workspace makes the split decidable, and
    naming a vendored crate directly still reads it, because then that crate is
    the root.
    """
    workspace = _workspace_members(root)
    if workspace is None:
        return files, []
    members, root_is_package = workspace
    kept: list[Path] = []
    skipped: list[str] = []
    for file in files:
        relative = _crate_dir(root, file).relative_to(root).as_posix()
        owned = root_is_package if relative == "." else any(
            fnmatchcase(relative, member) for member in members
        )
        if owned:
            kept.append(file)
        else:
            skipped.append(str(file.relative_to(root)))
    return kept, skipped


def _walk(root: Path) -> Iterator[Path]:
    for path in sorted(root.rglob("*.rs")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.stem in SKIP_STEMS:
            continue
        yield path


def ingest_rust(path: str | Path) -> RustSurfaceReport:
    """Scan a Rust file or crate root into a surface report.

    A directory is walked for ``*.rs``, skipping vendored, test and build trees.
    Every file that cannot be read is recorded in ``errors``; the caller decides
    whether a partial surface is enough to act on.
    """
    root = Path(path).expanduser()
    if not root.exists():
        return RustSurfaceReport(root=str(root), errors=(f"{root}: does not exist",))
    skipped: list[str] = []
    if root.is_file():
        files, base = [root], root.parent
    else:
        base = root
        files, skipped = _production_files(root, list(_walk(root)))

    errors: list[str] = []
    modules: list[RustModule] = []
    for file in files:
        module = _scan_file(file, base, errors)
        if module is not None:
            modules.append(module)

    return RustSurfaceReport(
        root=str(root),
        files=tuple(str(f.relative_to(base)) if f.is_relative_to(base) else str(f) for f in files),
        modules=tuple(modules),
        errors=tuple(errors),
        skipped=tuple(skipped),
    )
