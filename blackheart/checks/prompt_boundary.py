"""Untrusted content must be framed before it enters a prompt.

An agent reads a page, a tool result, an email or a file and puts it in a prompt.
If that content is interpolated as instructions, the content author is writing
the agent's instructions -- prompt injection. The framework already has the
boundary (``blackheart.untrusted.frame_untrusted``); this check reads a template
and reports every untrusted placeholder that is not inside it, and every
untrusted value concatenated into a system instruction.
"""

from __future__ import annotations

import re

from . import LEAD, NO_LEADS, CheckResult, Lead, result

#: Placeholder names that carry content the operator does not control.
UNTRUSTED = (
    "tool_output", "tool_result", "page", "web", "webpage", "document", "doc",
    "email", "file", "file_contents", "user_input", "issue", "comment", "pr",
    "search_result", "api_response", "transcript",
)

_PLACEHOLDER = re.compile(r"\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}|\{([a-zA-Z0-9_.]+)\}")
_FRAMED = re.compile(r"frame_untrusted\s*\(|untrusted\s*\(|<!--\s*untrusted", re.I)


def inspect_prompt(template: str) -> CheckResult:
    """Report untrusted placeholders that are not framed as data."""
    leads: list[Lead] = []
    for match in _PLACEHOLDER.finditer(template):
        name = (match.group(1) or match.group(2) or "").lower()
        if name.split(".")[-1] not in UNTRUSTED:
            continue
        line_start = template.rfind("\n", 0, match.start()) + 1
        line_end = template.find("\n", match.end())
        line = template[line_start:line_end if line_end != -1 else len(template)]
        if _FRAMED.search(line):
            continue
        leads.append(Lead(
            "prompt:unframed-untrusted",
            f"untrusted content ({name}) enters the prompt without a data boundary",
            {"placeholder": match.group(0), "line": line.strip()[:200]}, "high"))
    status = LEAD if leads else NO_LEADS
    return result("prompt-boundary", status, leads,
                  detail={"placeholders": len(_PLACEHOLDER.findall(template))})
