"""A narrow token-ledger synthesiser for Java, C#, PHP and Ruby.

It models the same shape the JS/TS and Python synthesisers model -- a class that
keeps a ``balances`` map and a ``total``, and whose methods move value -- so the
statement grammar is reused from :mod:`blackheart.ingest.js_ts_synth` after a
language normalisation. The three models cannot drift.

This is a reference model of the accounting shape, not the program: the initial
balances are declared, not read from storage, and a construct outside the narrow
grammar is reported as ``UNMODELLED`` rather than guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

from ..invariants.engine import OpSpec
from ..source_tree import relative_skipped
from .js_ts_synth import (
    ACCOUNTS,
    AMOUNT_DOMAIN,
    TokenTarget,
    _match_brace,
    _parse_method,
    _split_top,
)


_SKIP_DIRS = {"test", "tests", "__pycache__", ".git", "vendor", "node_modules",
              "build", "dist", "target", "out", "bin", "obj"}

_SUFFIX = {"java": ".java", "csharp": ".cs", "php": ".php", "ruby": ".rb",
           "move": ".move", "cairo": ".cairo", "tact": ".tact", "go": ".go",
           "elixir": ".ex"}

#: Move and Cairo are module-shaped, not class-shaped (a Starknet contract is a
#: ``mod``, an Aptos package a ``module``).
_MODULE = re.compile(r"\b(?:module|mod)\s+(?P<name>[\w:]+)")
#: A Tact (TON) contract is ``contract Name { ... }``.
_TACT_CONTRACT = re.compile(r"\bcontract\s+(?P<name>\w+)")
_MOVE_METHOD = re.compile(
    r"(?:public(?:\s*\(\s*script\s*\))?\s+)?(?:entry\s+)?(?:native\s+)?"
    r"fun\s+(?P<name>\w+)\s*(?:<[^>{}]*>)?\s*\((?P<params>[^)]*)\)"
    r"[^{;]*\{")
_CAIRO_METHOD = re.compile(
    r"(?:#\[[^\]]*\]\s*)*(?:pub\s+)?fn\s+(?P<name>\w+)\s*"
    r"(?:<[^>{}]*>)?\s*\((?P<params>[^)]*)\)[^{;]*\{")

_CLASS = re.compile(r"\bclass\s+(\w+)")
#: A Go ledger is a struct plus methods with a receiver: ``func (b *Bank) Deposit(...)``.
_GO_STRUCT = re.compile(r"\btype\s+(?P<name>\w+)\s+struct\s*\{")
_GO_METHOD = re.compile(
    r"\bfunc\s*\(\s*(?P<recv>[A-Za-z_]\w*)\s+\*?(?P<rtype>[A-Za-z_]\w*)"
    r"\s*\)\s*(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)[^{;]*\{")
#: ``if cond { return err }`` -- a Go handler that refuses the operation. It is a
#: guard, and mapping it to the grammar's ``throw`` keeps the abort.
_GO_GUARD = re.compile(
    r"\bif\s+(?P<cond>[^{]+?)\s*\{\s*(?:return|panic)\b[^{}]*\}")
_METHOD_BRACE = re.compile(
    r"(?!(?:if|for|while|switch|catch|try|return|new|do|else|throw)\b)"
    r"(?:public|private|protected|internal|static|final|virtual|override|"
    r"async|synchronized|abstract|sealed|extern|unsafe|readonly|partial|\s)*"
    r"(?:[\w<>\[\],.?]+\s+)?(?P<name>\w+)\s*\((?P<params>[^)]*)\)\s*"
    r"(?:throws\s+[^{]+)?\{",
    re.M,
)
_PHP_METHOD = re.compile(
    r"(?:public|private|protected|static|final|abstract|\s)*function\s+"
    r"(?P<name>\w+)\s*\((?P<params>[^)]*)\)\s*(?::\s*\??[\w\\]+)?\s*\{",
    re.I,
)


@dataclass
class LedgerSynthesis:
    target: Optional[TokenTarget] = None
    modelled: tuple[str, ...] = ()
    unmodelled: tuple[tuple[str, str], ...] = ()
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target.name if self.target else "",
            "modelled": list(self.modelled),
            "unmodelled": [{"function": n, "reason": r}
                           for n, r in self.unmodelled],
            "notes": list(self.notes),
        }


def _strip_comments(text: str, language: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    if language in ("php", "ruby"):
        text = re.sub(r"#[^\n]*", " ", text)
    return text


def _go_methods(text: str, struct: str) -> Iterator[tuple[str, str, str, str]]:
    """``(name, params, body, receiver)`` for the methods declared on ``struct``."""
    position = 0
    while position < len(text):
        match = _GO_METHOD.search(text, position)
        if not match:
            return
        brace = match.end() - 1
        try:
            end = _match_brace(text, brace)
        except ValueError:
            return
        if match.group("rtype") == struct:
            yield (match.group("name"), match.group("params"),
                   text[brace + 1:end], match.group("recv"))
        position = end + 1


_ELIXIR_MODULE = re.compile(r"\bdefmodule\s+(?P<name>[A-Za-z_][\w.]*)\s+do\b")
_ELIXIR_DEF = re.compile(
    r"^(?P<indent>\s*)(?:def|defp)\s+(?P<name>[a-zA-Z_]\w*[?!]?)\s*"
    r"\((?P<params>[^)]*)\)(?P<rest>[^\n]*)$", re.M)


def _elixir_opens(line: str) -> int:
    """How many ``do``/``fn`` blocks a line opens (a ``do:`` keyword is not one)."""
    return (len(re.findall(r"\bdo\b(?!\s*:)", line))
            + len(re.findall(r"\bfn\b", line)))


def _elixir_module(text: str) -> Optional[tuple[str, str]]:
    """``defmodule Name do ... end`` -- the body up to the module's own ``end``."""
    match = _ELIXIR_MODULE.search(text)
    if not match:
        return None
    depth = 1
    body: list[str] = []
    for line in text[match.end():].splitlines():
        stripped = line.strip()
        if re.match(r"^end\b", stripped):
            depth -= 1
            if depth == 0:
                return match.group("name").split(".")[-1], "\n".join(body)
            body.append(line)
            continue
        body.append(line)
        depth += _elixir_opens(stripped) - len(re.findall(r"\bend\b", stripped))
        if depth <= 0:
            return match.group("name").split(".")[-1], "\n".join(body[:-1])
    return None


def _elixir_methods(body: str) -> Iterator[tuple[str, str, str]]:
    """``def name(args) [when guard] do ... end`` clauses, in source order."""
    lines = body.splitlines()
    for index, line in enumerate(lines):
        match = _ELIXIR_DEF.match(line)
        if not match:
            continue
        rest = match.group("rest") or ""
        if not re.search(r"\bdo\b(?!\s*:)", rest):
            continue
        depth = _elixir_opens(rest)
        collected: list[str] = []
        for nxt in lines[index + 1:]:
            stripped = nxt.strip()
            if re.match(r"^end\b", stripped) and depth == 1:
                # A ``when`` clause is part of the head, not the body: it is a
                # guard the function proceeds through, so it must travel with
                # the parameters (and be split off before they are parsed).
                head = (match.group("params") + " "
                        + re.sub(r"\bdo\b\s*$", "", rest)).strip()
                yield match.group("name"), head, "\n".join(collected)
                break
            collected.append(nxt)
            depth += (_elixir_opens(stripped)
                      - len(re.findall(r"\bend\b", stripped)))
            if depth <= 0:
                break


def _elixir_expr(value: str) -> str:
    """A value/condition in the shared grammar's spelling."""
    value = re.sub(r"Map\.get\(\s*state\.balances\s*,\s*(\w+)\s*,\s*0\s*\)",
                   r"balances.get(\1)", value)
    value = re.sub(r"Map\.get\(\s*balances\s*,\s*(\w+)\s*,\s*0\s*\)",
                   r"balances.get(\1)", value)
    value = re.sub(r"\bstate\.balances\b", "balances", value)
    value = re.sub(r"\bstate\.total\b", "total", value)
    value = re.sub(r"\band\b", "&&", value)
    value = re.sub(r"\bor\b", "||", value)
    value = re.sub(r"\bnot\b", "!", value)
    return value.strip()


def _elixir_body(body: str, raw_params: str) -> str:
    """Normalise an Elixir clause body into the shared statement grammar.

    The grammar is the one every ledger dialect uses (``balances.set(k, v)``,
    ``total = total + v``, ``if (cond) throw``), so a construct outside it stays
    unmodelled rather than being guessed at.
    """
    statements: list[str] = []
    when = re.search(r"\bwhen\b(?P<cond>.+)$", raw_params)
    if when:
        # ``when`` proceeds on true, so the abort is its negation.
        statements.append(f"if (!({_elixir_expr(when.group('cond'))})) throw")
    for line in body.splitlines():
        stmt = line.strip()
        if not stmt or stmt.startswith("#"):
            continue
        match = re.match(r"^if\s+(?P<cond>.+?)\s+do\s+(?P<inner>.*?)\s*end$", stmt)
        if match:
            if re.search(r"\braise\b", match.group("inner")):
                statements.append(f"if ({_elixir_expr(match.group('cond'))}) throw")
            continue
        match = re.match(r"^unless\s+(?P<cond>.+?)\s+do\s+(?P<inner>.*?)\s*end$",
                         stmt)
        if match and re.search(r"\braise\b", match.group("inner")):
            statements.append(
                f"if (!({_elixir_expr(match.group('cond'))})) throw")
            continue
        match = re.search(r"%\{\s*state\s*\|\s*(?P<fields>[^}]+)\}", stmt)
        if match:
            for part in _split_top(match.group("fields"), ","):
                name, _sep, value = part.partition(":")
                name = name.strip()
                if not name or name == "balances":
                    continue
                statements.append(f"{name} = {_elixir_expr(value)}")
            continue
        match = re.match(r"^balances\s*=\s*Map\.put\(\s*state\.balances\s*,\s*"
                         r"(?P<k>\w+)\s*,\s*(?P<v>.+)\)\s*$", stmt)
        if match:
            statements.append(
                f"balances.set({match.group('k')}, {_elixir_expr(match.group('v'))})")
            continue
        match = re.match(r"^Map\.put\(\s*(?:state\.)?balances\s*,\s*"
                         r"(?P<k>\w+)\s*,\s*(?P<v>.+)\)\s*$", stmt)
        if match:
            statements.append(
                f"balances.set({match.group('k')}, {_elixir_expr(match.group('v'))})")
            continue
        match = re.match(r"^Map\.update!?\(\s*(?:state\.)?balances\s*,\s*"
                         r"(?P<k>\w+)\s*,\s*&\s*\(\s*&\d\s*(?P<op>[-+])\s*"
                         r"(?P<v>[^)]+)\)\s*\)\s*$", stmt)
        if match:
            key = match.group("k")
            statements.append(
                f"balances.set({key}, balances.get({key}) {match.group('op')} "
                f"{match.group('v').strip()})")
            continue
    return "; ".join(statements)


def _class_body(text: str, language: str = "") -> Optional[tuple[str, str]]:
    if language == "elixir":
        return _elixir_module(text)
    if language == "go":
        match = _GO_STRUCT.search(text)
        if not match:
            return None
        # The methods live beside the struct, not inside it: the whole file is
        # the method source, filtered to this struct's receiver.
        return match.group("name"), text
    if language in ("move", "cairo"):
        match = _MODULE.search(text)
    elif language == "tact":
        match = _TACT_CONTRACT.search(text)
    else:
        match = _CLASS.search(text)
    if not match:
        return None
    if language == "ruby":
        newline = text.find("\n", match.end())
        return match.group(1), (text[newline + 1:] if newline >= 0 else "")
    start = text.find("{", match.end())
    if start < 0:
        return None
    try:
        end = _match_brace(text, start)
    except ValueError:
        return None
    return match.group(1), text[start + 1:end]


def _brace_methods(body: str, language: str) -> Iterator[tuple[str, str, str]]:
    if language == "move":
        pattern = _MOVE_METHOD
    elif language == "cairo":
        pattern = _CAIRO_METHOD
    else:
        pattern = _PHP_METHOD if language == "php" else _METHOD_BRACE
    position = 0
    while position < len(body):
        match = pattern.search(body, position)
        if not match:
            return
        brace = match.end() - 1
        try:
            end = _match_brace(body, brace)
        except ValueError:
            return
        yield match.group("name"), match.group("params"), body[brace + 1:end]
        position = end + 1


def _ruby_methods(body: str) -> Iterator[tuple[str, str, list[str]]]:
    lines = body.splitlines()
    index = 0
    while index < len(lines):
        match = re.match(r"^\s*def\s+(\w+)\s*\(?([^)\n]*)\)?", lines[index])
        if not match:
            index += 1
            continue
        depth = 1
        cursor = index + 1
        block: list[str] = []
        while cursor < len(lines):
            statement = lines[cursor].strip()
            if re.match(r"^(def|if|unless|while|until|for|case|begin|class|"
                        r"module)\b", statement) or re.search(r"\bdo\s*(\|[^|]*\|)?$",
                                                              statement):
                depth += 1
            if statement == "end" or statement.startswith("end "):
                depth -= 1
            if depth == 0:
                break
            block.append(lines[cursor])
            cursor += 1
        yield match.group(1), match.group(2), block
        index = cursor + 1


def _params(raw: str, language: str) -> list[str]:
    names: list[str] = []
    for part in _split_top(raw, ","):
        part = part.strip()
        if not part:
            continue
        part = re.sub(r"@\w+(?:\([^)]*\))?", "", part)
        if language == "go":
            tokens = re.findall(r"[A-Za-z_]\w*", part)
            if tokens and tokens[0] not in ("self", "this", "cls"):
                names.append(tokens[0])
            continue
        if language in ("move", "cairo"):
            part = re.sub(r"\b(?:&\s*mut|&|mut|ref)\b", " ", part)
        part = part.replace("$", "").replace("...", "").strip()
        if "=" in part:
            part = part.split("=", 1)[0].strip()
        if ":" in part and language != "ruby":
            part = part.split(":", 1)[0].strip()
        token = re.findall(r"[A-Za-z_]\w*", part)
        if not token:
            continue
        name = token[-1]
        if name in ("self", "this", "cls"):
            continue
        names.append(name)
    return names


def _statement(stmt: str, language: str) -> str:
    stmt = stmt.strip()
    stmt = re.sub(r"\b(this|self)\.", "", stmt)
    if language == "php":
        stmt = stmt.replace("$", "").replace("->", ".")
        stmt = re.sub(r"^balances\.", "balances.", stmt)
    if language == "ruby":
        stmt = re.sub(r"@(\w+)", r"\1", stmt)
        stmt = re.sub(r"\braise\b.*$", "throw", stmt)
    if language == "csharp":
        stmt = re.sub(r"\bTotal\b", "total", stmt)
    if language == "go":
        stmt = stmt.replace(":=", "=")
        stmt = re.sub(r"\b(?:err|nil)\b\s*;?", "", stmt).strip()
    stmt = re.sub(r"\btotal_?[Ss]upply\b(\s*[-+]?=)", r"total\1", stmt)
    stmt = re.sub(r"\.getOrDefault\(([^,]+),\s*[^)]*\)", r".get(\1)", stmt)
    stmt = re.sub(r"\.put\(", ".set(", stmt)
    stmt = re.sub(r"^(?:let|var|const|final)\s+", "", stmt)
    stmt = re.sub(r"^if\s*\(\s*!\s*(\w+)\s*\)\s*\{?\s*throw\b.*$",
                  r"if (\1 == 0) throw", stmt)
    stmt = re.sub(r"^if\s*\(\s*(\w+)\s*\)\s*\{?\s*throw\b.*$",
                  r"if (\1 == 1) throw", stmt)
    stmt = re.sub(r"^require\(\s*(\w+)\s*\)$", r"require(\1 == 1)", stmt)
    stmt = re.sub(r"\bif\s*\((.+?)\)\s*\{?\s*throw\b.*$", r"if (\1) throw", stmt)
    stmt = re.sub(r"^throw\b.*$", "throw", stmt)
    stmt = re.sub(r"\bassert\s*\(", "require(", stmt)
    return stmt


_SIGNER_ADDR = re.compile(r"signer::address_of\(\s*&?\s*(\w+)\s*\)")
_RECEIVER = re.compile(r"\b(?!balances\b)[A-Za-z_]\w*\.(balances|total)\b")
_ALIAS = re.compile(r"^(?:let|var|const|final)\s+(\w+)\s*=\s*(.+)$")


def _dialect_expr(part: str, language: str, first_signer: str) -> str:
    """Rewrite one Move/Cairo/Tact statement into the shared JS statement grammar."""

    if language == "tact":
        # Tact storage is `self.<field>` and `self.<map>.get/set` (Java-style,
        # already understood by the grammar); the sender is `sender()`; `!` is a
        # null-unwrap annotation; `throw_unless(code, cond)` / `require(c, "m")`
        # are guards. Normalise those and leave the accounting statements alone.
        part = re.sub(r"\bself\.", "", part)
        part = re.sub(r"\bsender\(\s*\)", "who", part)
        part = re.sub(r"\bthrow_unless\(\s*\d+\s*,\s*(.+?)\)", r"require(\1)", part)
        part = re.sub(r'\brequire\(\s*(.+?)\s*,\s*"[^"]*"\s*\)', r"require(\1)", part)
        part = part.replace("!", "")
        return part

    if language == "move":
        part = _SIGNER_ADDR.sub(
            lambda m: "who" if m.group(1) == first_signer else f"{m.group(1)}_addr",
            part)
        # `assert!(cond, CODE)` is `require(cond, CODE)`, which the grammar accepts.
        part = re.sub(r"\bassert!\s*\(", "require(", part)
    else:
        part = re.sub(r"\bget_caller_address\(\s*\)", "who", part)
        part = re.sub(r"\bassert\s*\(", "require(", part)
        part = re.sub(r"\bself\.", "", part)
        # `total.write(total.read() + v)` is `total = total + v`.
        part = re.sub(r"\b(\w+)\.write\(\s*\1\.read\(\)\s*([+-])\s*(.+?)\)\s*$",
                      r"\1 = \1 \2 \3", part)
        # `balances.write(k, v)` / `balances.read(k)` are `balances[k] = v` / `balances[k]`.
        part = re.sub(r"\bbalances\.write\(\s*([^,]+?)\s*,\s*(.+?)\)\s*$",
                      r"balances[\1] = \2", part)
        part = re.sub(r"\bbalances\.read\(\s*([^)]+?)\s*\)", r"balances[\1]", part)
    part = _RECEIVER.sub(r"\1", part)
    return part


def _substitute(part: str, aliases: dict[str, str]) -> str:
    for name, value in sorted(aliases.items(), key=lambda kv: -len(kv[0])):
        if value.startswith("balances["):
            # `*bal` and a bare `bal` both mean the balance cell; inside a key
            # position only the account name is wanted.
            part = re.sub(rf"\*\s*\b{name}\b", value, part)
            inner = value[len("balances["):-1]
            part = re.sub(rf"(?<=\[)\s*\b{name}\b(?=\])", inner, part)
            part = re.sub(rf"(?<![.\w\[])\b{name}\b", value, part)
        else:
            part = re.sub(rf"(?<=\[)\s*\b{name}\b(?=\])", value, part)
            part = re.sub(rf"(?<![.\w\[])\b{name}\b", value, part)
    return part


def _first_signer(raw_params: str) -> str:
    for part in _split_top(raw_params, ","):
        if "signer" in part:
            names = re.findall(r"[A-Za-z_]\w*", part.split(":", 1)[0])
            if names:
                return names[-1]
    return ""


def _dialect_body(body: str, language: str, raw_params: str) -> str:
    """Normalise a Move/Cairo body, resolving borrow aliases and locals."""

    signer = _first_signer(raw_params)
    raw = [part.strip() for part in
           body.replace("{", " ; ").replace("}", " ; ").split(";") if part.strip()]
    aliases: dict[str, str] = {}
    statements: list[str] = []
    for part in raw:
        part = _dialect_expr(part, language, signer)
        declaration = _ALIAS.match(part)
        if declaration:
            name, rhs = declaration.group(1), declaration.group(2).strip()
            if "table::borrow_mut" in rhs:
                key = rhs.split(",")[-1].rstrip(")")
                key = re.sub(r"[^A-Za-z0-9_\[\]]", "", key)
                aliases[name] = _substitute(f"balances[{key}]", aliases)
            else:
                aliases[name] = _substitute(rhs, aliases)
            continue
        part = _substitute(part, aliases)
        if not part:
            continue
        statements.append(part)
    return "; ".join(statements)


def _go_body(body: str, receiver: str) -> str:
    """Normalise a Go method body onto the shared statement grammar.

    ``b.balances[x]`` is the struct's ledger (the receiver is stripped, exactly as
    ``this.``/``self.`` is), ``:=`` declares, and ``if cond { return err }`` is the
    Go spelling of a guard: the handler refuses, so no write it would make is
    committed. Nothing else is guessed -- a statement the grammar cannot read
    marks the method unmodelled.
    """
    if receiver:
        body = re.sub(rf"\b{re.escape(receiver)}\.", "", body)
    body = _GO_GUARD.sub(lambda m: f"if ({m.group('cond').strip()}) throw", body)
    body = re.sub(r"\bpanic\s*\([^)]*\)", "throw", body)
    body = re.sub(r"\breturn\s+[^;}\n]+", "throw", body)
    # Go ends a statement with a newline; the shared grammar splits on ``;``.
    return body.replace("\n", "; ")


def _body_to_js(body: str, language: str, raw_params: str = "") -> str:
    if language == "elixir":
        return _elixir_body(body, raw_params)
    if language in ("move", "cairo", "tact"):
        return _dialect_body(body, language, raw_params)
    if language == "ruby":
        raw = [line.strip() for line in body.splitlines() if line.strip()]
    else:
        raw = [part for part in body.replace("{", " ; ").replace("}", " ; ").split(";")
               if part.strip()]
    statements: list[str] = []
    for part in raw:
        stmt = _statement(part, language)
        if not stmt or stmt.startswith(("return", "emit", "console", "System.out",
                                        "print", "echo", "log", "new ")):
            continue
        if stmt == "throw":
            continue
        statements.append(stmt)
    return "; ".join(statements)


def _iter_files(root: Path, language: str) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    suffix = _SUFFIX[language]
    suffixes = (suffix, ".exs") if language == "elixir" else (suffix,)
    for path in sorted({p for pattern in suffixes for p in root.rglob(f"*{pattern}")}):
        if language == "go" and path.name.endswith("_test.go"):
            # A Go test file is a harness, not the program's accounting.
            continue
        if relative_skipped(root, path, _SKIP_DIRS):
            continue
        yield path


def synthesize_ledger_all(root: str | Path, language: str) -> tuple[LedgerSynthesis, ...]:
    """One synthesis per class in the tree, in walk order.

    A Move package or a Java tree holds several classes; reading the first left
    the rest unmodelled, so a vulnerable class that did not sort first was never
    measured.
    """
    if language not in _SUFFIX:
        raise ValueError(f"no ledger model for {language!r}")
    syntheses: list[LedgerSynthesis] = []
    names: dict[str, int] = {}
    for path in _iter_files(Path(root).expanduser(), language):
        try:
            text = _strip_comments(path.read_text(encoding="utf-8"), language)
        except (OSError, UnicodeDecodeError):
            continue
        if "balances" not in text:
            continue
        found = _class_body(text, language)
        if not found:
            continue
        class_name, body = found
        if class_name in names:
            names[class_name] += 1
            class_name = f"{class_name}@{path.stem}{names[class_name]}"
        else:
            names[class_name] = 1
        synthesis = _synthesise_class(path, class_name, body, language)
        if synthesis is not None:
            syntheses.append(synthesis)
    return tuple(syntheses)


def synthesize_ledger(root: str | Path, language: str) -> LedgerSynthesis:
    """Build a :class:`TokenTarget` from a Java/C#/PHP/Ruby/Move/Cairo tree."""
    found = synthesize_ledger_all(root, language)
    if found:
        return found[0]
    synthesis = LedgerSynthesis()
    synthesis.notes.append(
        f"no {language} class with a balances map and a value-moving method was found")
    return synthesis


_GO_FIELD = re.compile(r"^\s*(?P<name>[A-Za-z_]\w*)\s+(?:map\[|\*?\[|\w)", re.M)


def _go_fixed_fields(body: str) -> dict[str, str]:
    """The struct's non-ledger fields, seeded as third-party values.

    ``admin``/``owner`` is a *configuration* value the deployment set, not an
    argument the caller chooses. Binding it as an input would let the certifier
    make the attacker the admin and then report the guarded mint as reachable --
    a privilege the code never grants. It is seeded to its own name instead, so a
    guard ``owner != admin`` holds for every actor the model can be.
    """
    start = body.find("struct")
    if start < 0:
        return {}
    brace = body.find("{", start)
    if brace < 0:
        return {}
    try:
        end = _match_brace(body, brace)
    except ValueError:
        return {}
    fixed: dict[str, str] = {}
    for match in _GO_FIELD.finditer(body[brace + 1:end]):
        name = match.group("name")
        if name in ("balances", "total"):
            continue
        fixed[name] = f"__{name}__"
    return fixed


def _synthesise_class(path: Path, class_name: str, body: str,
                      language: str) -> Optional[LedgerSynthesis]:
    synthesis = LedgerSynthesis()
    methods: list[tuple[str, str, str]] = []
    receivers: dict[str, str] = {}
    if language == "elixir":
        methods = list(_elixir_methods(body))
    elif language == "ruby":
        methods = [(name, params, "\n".join(block))
                   for name, params, block in _ruby_methods(body)]
    elif language == "go":
        for name, go_params, method_body, receiver in _go_methods(
                body, class_name):
            methods.append((name, go_params, method_body))
            receivers[name] = receiver
    else:
        methods = list(_brace_methods(body, language))
    programs: dict[str, Any] = {}
    ops: list[OpSpec] = []
    modelled: list[str] = []
    unmodelled: list[tuple[str, str]] = []
    for name, raw_params, method_body in methods:
        if language == "go":
            method_body = _go_body(method_body, receivers.get(name, ""))
        body_js = _body_to_js(method_body, language, raw_params)
        if not re.search(r"balances\s*[\[.]|total\s*[-+]?=", body_js):
            if language in ("move", "cairo", "tact") and re.search(
                    r"mint|issue|deposit|withdraw|transfer|burn|join|split",
                    name, re.I):
                unmodelled.append((
                    name,
                    "no modelled accounting statement: value may move through a "
                    "framework call the model does not read"))
            continue
        params = _params(re.split(r"\bwhen\b", raw_params, maxsplit=1)[0], language)
        if language == "elixir" and params and params[0] in ("state", "acc", "s"):
            # The first argument is the ledger the function returns, not an input.
            params = params[1:]
        if language == "move":
            signers = [part.split(":", 1)[0].strip().split()[-1]
                       for part in _split_top(raw_params, ",")
                       if "signer" in part and part.strip()]
            signers = [n for n in signers if n and n != "self"]
            params = params + [f"{n}_addr" for n in signers[1:]]
        try:
            program = _parse_method(
                name, params, body_js,
                fixed=_go_fixed_fields(body) if language == "go" else None)
        except ValueError as exc:
            unmodelled.append((name, str(exc)))
            continue
        domain: dict[str, list[Any]] = {}
        for param in program.params:
            if param not in program.used:
                continue
            domain[param] = (list(ACCOUNTS) if param in program.accounts
                             else list(AMOUNT_DOMAIN))
        programs[name] = program
        ops.append(OpSpec(name, ["attacker"], domain,
                          description=f"{path}:{class_name}.{name}"))
        modelled.append(name)
    if not ops:
        return None
    synthesis.target = TokenTarget(f"{language}:{class_name}", programs,
                                   tuple(ops), unsigned=language in ("move", "cairo", "tact"))
    synthesis.target.source_path = str(path)
    synthesis.modelled = tuple(modelled)
    synthesis.unmodelled = tuple(unmodelled)
    synthesis.notes.append(
        f"reference model of the {language} class's balance accounting; "
        "initial balances are declared (100 per account), not read from storage")
    return synthesis
