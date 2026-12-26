"""Propose an adapter descriptor from documentation, then earn only what it can.

The adapter factory validates descriptors an operator writes; the remaining gap
was *writing* one for an environment nobody has integrated. This module reads the
environment's own documentation and drafts the descriptor from it:

* every fenced code block is a candidate command, and the tool's own name is the
  first token of the command that recurs;
* the draft carries a real **probe** (``<tool> --version``) it can run;
* it does **not** invent an ``execute`` mapping. A command lifted from a prose
  page has no known argv contract, and a fabricated one would be the exact
  mistake the factory exists to prevent. The draft names what it left out, in
  ``limitations`` and in ``unimplemented``.

The honesty rule is the point: a draft can reach ``PROBE_ONLY`` -- "the runtime
exists and answers on this host" -- and that is *not* ``VALIDATED`` and is never
registered. Registration still needs the reference checks, which decide whether
the runtime behaves as documented.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

__all__ = ["CommandLine", "extract_commands", "propose_descriptor", "render_draft"]

_FENCE = re.compile(r"```[^\n]*\n(.*?)```", re.S)
_BLOCK_COMMENT = re.compile(r"<!--.*?-->", re.S)

#: Lines that are documentation rather than a command.
_NOT_A_COMMAND = (
    "$ ", "#", "//", "npm run", "yarn ", "pnpm ", "npx ", "git ", "cd ",
    "pip install", "pip3 install", "cargo install", "apt install", "apt-get",
    "curl ", "wget ", "export ", "source ", "sudo ",
)

#: What a documented command usually *does*, in the order a descriptor needs it.
_INTENT_WORDS = {
    "version": ("--version", "-V", "version"),
    "inspect": ("inspect", "state", "info", "status", "show", "describe"),
    "reproduce": ("test", "run", "exec", "simulate", "trace", "replay"),
    "build": ("build", "compile", "check"),
}


@dataclass(frozen=True)
class CommandLine:
    """One command a documentation page shows, with the line it came from."""

    argv: tuple[str, ...]
    line: str
    source: str = ""

    @property
    def tool(self) -> str:
        return self.argv[0] if self.argv else ""

    @property
    def intent(self) -> str:
        joined = " ".join(self.argv[1:]).casefold()
        for intent, words in _INTENT_WORDS.items():
            if any(word.casefold() in joined for word in words):
                return intent
        return "other"

    def render(self) -> str:
        return " ".join(self.argv)


def extract_commands(text: str, *, source: str = "") -> list[CommandLine]:
    """Every command a document shows, in page order."""
    text = _BLOCK_COMMENT.sub("", text)
    commands: list[CommandLine] = []
    blocks = _FENCE.findall(text) or [text]
    for block in blocks:
        for raw in block.splitlines():
            line = raw.strip()
            if not line or line.startswith(("$", ">", "#")):
                line = line.lstrip("$> ").strip()
            if not line or len(line) > 300:
                continue
            if " " not in line and not line.startswith("./"):
                continue
            if line.startswith(_NOT_A_COMMAND) or "|" in line or "&&" in line:
                continue
            if line.endswith((".md", ":", "{")) or " = " in line:
                continue
            argv = tuple(line.split())
            # A program name is lowercase and bare; prose starts with a capital.
            # Without this, the sentence "This page is prose." becomes a command
            # whose tool is "This" -- and a probe for a tool that cannot exist.
            if not re.fullmatch(r"[a-z0-9_./@+-]+", argv[0]):
                continue
            commands.append(CommandLine(argv=argv, line=line, source=source))
    return commands


def _dominant_tool(commands: list[CommandLine]) -> str:
    counts: dict[str, int] = {}
    for command in commands:
        counts[command.tool] = counts.get(command.tool, 0) + 1
    if not counts:
        return ""
    return max(counts.items(), key=lambda kv: (kv[1], kv[0]))[0]


def propose_descriptor(text: str, *, name: str, ecosystem: str = "unknown",
                       docs_ref: str = "", target_type: str = "test-environment",
                       evidence_tier: str = "static-only") -> dict:
    """A draft descriptor: a real probe, and every omission named."""
    commands = extract_commands(text, source=docs_ref)
    tool = _dominant_tool(commands)
    if not tool:
        raise ValueError(
            "no runnable command appears in this documentation, so no probe can "
            "be derived; point at the page that shows the environment's CLI")
    version = next((c for c in commands if c.intent == "version"
                    and c.tool == tool), None)
    probe = list(version.argv) if version else [tool, "--help"]
    unimplemented = {
        "inspect": ("no documented command's argparse contract is known, so a "
                    "state snapshot cannot be produced from the page alone"),
        "execute": ("a documented run command's arguments are prose, not a "
                    "schema; mapping them would invent an interface"),
        "reproduce": ("same as execute"),
    }
    seen = [c.render() for c in commands[:12]]
    return {
        "name": name,
        "ecosystem": ecosystem,
        "target_type": target_type,
        # No operation is executable yet: the page shows commands, not an
        # argv contract. Claiming one would be the fabrication this layer avoids.
        "operations": [],
        "documented_operations": ["inspect", "execute", "reproduce"],
        "evidence_tier": evidence_tier,
        "network": False,
        "state_control": False,
        "snapshot_rollback": False,
        "status": "DRAFT",
        "generated_from": docs_ref,
        "limitations": [
            f"generated from documentation ({docs_ref or 'text supplied by the operator'})",
            "the probe is real; the execute mapping is not modelled, so this "
            "adapter is PROBE_ONLY at best and is never registered as VALIDATED",
        ],
        "unimplemented": unimplemented,
        "documented_commands": seen,
        "docs": [docs_ref] if docs_ref else [],
        "probe": probe,
        "execute": {},
        "reference": [],
        "tool": tool,
    }


def render_draft(descriptor: dict) -> str:
    lines = [f"draft adapter {descriptor.get('name')}  [{descriptor.get('status')}]",
             f"  tool:  {descriptor.get('tool', '')}",
             f"  probe: {' '.join(descriptor.get('probe', []))}",
             f"  from:  {descriptor.get('generated_from') or 'operator text'}"]
    commands = descriptor.get("documented_commands") or []
    if commands:
        lines.append("  commands the page shows:")
        lines.extend(f"    {c}" for c in commands)
    for operation, reason in (descriptor.get("unimplemented") or {}).items():
        lines.append(f"  not modelled: {operation} -- {reason}")
    return "\n".join(lines)


def read_docs(path_or_url: str, *, text: Optional[str] = None,
              fetch=None) -> tuple[str, str]:
    """Read a documentation source: a file, ``file:``/``http(s):`` URL, or text."""
    if text is not None:
        return text, "text"
    if path_or_url.startswith(("http://", "https://")):
        if fetch is None:
            raise ValueError("no fetcher: pass fetch(url) to read a URL")
        return fetch(path_or_url), path_or_url
    raw = path_or_url[len("file:"):] if path_or_url.startswith("file:") else path_or_url
    path = Path(raw).expanduser()
    if not path.is_file():
        raise ValueError(f"documentation not found: {raw}")
    return path.read_text(encoding="utf-8", errors="replace"), str(path)
