"""Read a real on-chain object from a contract's event logs.

A synthetic fork probe proves a guard holds on a *fabricated* input. To settle a
lead against *real* state -- a live session, bid, or position -- the object has
to be read from the chain. This module fetches the matching logs (read-only,
bounded) and returns the decoded topics/data, so a fork scenario can replay the
object the protocol actually created.

It is honest by construction: an empty result is a gap, never "no bug", and the
block window and log cap are named so a caller knows what it did not see. No
transaction path exists here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional

from .deployed import ChainClient

DEFAULT_MAX_LOGS = 200


@dataclass
class LiveObject:
    """One real on-chain log, decoded to the fields a scenario needs."""

    address: str
    topics: list[str] = field(default_factory=list)
    data: str = "0x"
    block: Optional[int] = None
    tx: str = ""

    @property
    def topic0(self) -> str:
        return self.topics[0] if self.topics else ""

    def indexed(self) -> list[str]:
        """The indexed event parameters (``topics[1:]``), in declaration order."""
        return list(self.topics[1:])

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "topic0": self.topic0,
            "indexed": self.indexed(),
            "data": self.data,
            "block": self.block,
            "tx": self.tx,
        }


def _hex_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return None


def _block_tag(value: str | int) -> str:
    return hex(value) if isinstance(value, int) else str(value)


def discover_objects(
    rpc_url: str,
    address: str,
    topic0: str,
    *,
    from_block: str | int = "earliest",
    to_block: str | int = "latest",
    max_logs: int = DEFAULT_MAX_LOGS,
    client: Any = None,
) -> list[LiveObject]:
    """Read matching logs (read-only, bounded) and decode them.

    ``max_logs`` bounds the result and the caller owns the block window, because
    a public RPC refuses an unbounded ``eth_getLogs``. An empty list means "no
    matching log in this window", not "no vulnerability".
    """
    client = client or ChainClient(rpc_url)
    query = {
        "address": address,
        "topics": [topic0],
        "fromBlock": _block_tag(from_block),
        "toBlock": _block_tag(to_block),
    }
    raw = client.call("eth_getLogs", [query])
    if not isinstance(raw, list):
        return []
    objects: list[LiveObject] = []
    for entry in raw[:max_logs]:
        if not isinstance(entry, dict):
            continue
        objects.append(LiveObject(
            address=str(entry.get("address", address)),
            topics=[str(t) for t in (entry.get("topics") or [])],
            data=str(entry.get("data", "0x")),
            block=_hex_int(entry.get("blockNumber")),
            tx=str(entry.get("transactionHash", "")),
        ))
    return objects


def fill_scenario(scenario: dict, values: dict[str, str]) -> dict:
    """Substitute ``{{name}}`` placeholders in a scenario's strings.

    ``values`` maps a placeholder name to a 0x-hex value (an indexed topic, a
    data field, an address). A placeholder with no value is left in place, so
    the scenario fails loudly instead of calling with a silently wrong argument.
    """
    text = json.dumps(scenario)
    for name, value in values.items():
        text = text.replace("{{" + name + "}}", str(value))
    return json.loads(text)


def _bare(value: str) -> str:
    return value[2:] if value.startswith(("0x", "0X")) else value


def scenario_values(objects: list[LiveObject], *, index: int = 0) -> dict[str, str]:
    """Map the Nth live object onto placeholder names a scenario can use.

    ``topic0`` is the event signature; ``topic1``.. are the indexed parameters;
    ``data`` is the non-indexed payload. Indexed/data values are stripped of the
    ``0x`` prefix because they are spliced into call data, where a leading
    ``0x`` would corrupt the argument. An out-of-range index is refused rather
    than returning an empty map.
    """
    if not objects:
        raise ValueError("no live objects to seed a scenario with")
    if index < 0 or index >= len(objects):
        raise ValueError(f"index {index} is outside the {len(objects)} live objects")
    obj = objects[index]
    values = {"topic0": obj.topic0, "data": _bare(obj.data), "address": obj.address}
    for position, topic in enumerate(obj.indexed(), start=1):
        values[f"topic{position}"] = _bare(topic)
    return values
