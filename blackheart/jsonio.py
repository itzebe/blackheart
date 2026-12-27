"""One rule for rendering a value JSON does not have.

The model carries byte strings on purpose: an unknown callee's ``bytes32``
return is explored as an empty word and a full one (``_opaque_domain``), which
is how a ``data.length`` guard is made reachable on both sides. A byte string is
not a JSON value, so a report that carries one used to crash the exporter
(``Object of type bytes is not JSON serializable``) *after* the work was done.

A byte string renders as its hex form, because that is what it is; anything else
renders as its string form, which is the convention the rest of the CLI uses.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any

__all__ = ["json_default", "dumps"]


def json_default(value: Any) -> Any:
    """A JSON fallback: bytes as ``0x``-hex, a dataclass as its fields, else ``str``."""
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    return str(value)


def _json_key(key: Any) -> Any:
    """A model stores symbolic addresses as byte-string dict keys; JSON keys must be
    str/int/float/bool/None, so a byte key renders as 0x-hex."""
    if isinstance(key, (bytes, bytearray)):
        return "0x" + bytes(key).hex()
    if isinstance(key, (str, int, float, bool)) or key is None:
        return key
    return str(key)


def _json_keys_ready(value: Any) -> Any:
    if isinstance(value, dict):
        return {_json_key(k): _json_keys_ready(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_keys_ready(v) for v in value]
    return value


def dumps(value: Any, **kwargs: Any) -> str:
    """``json.dumps`` that can render a model value (see :func:`json_default`), including
    a byte-string dict key, which ``default`` cannot reach."""
    kwargs.setdefault("default", json_default)
    return json.dumps(_json_keys_ready(value), **kwargs)
