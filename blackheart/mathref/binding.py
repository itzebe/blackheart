"""Bind a numeric witness to the deployment it was proven against.

A ``math`` witness is a statement about *a function's arithmetic*, not about a
contract on a chain. The ladder's ``BOUND`` rung is the claim that the code the
model read is the code that is deployed, and it is only made from evidence: the
record ``blackheart deployment bind`` writes, whose truth step proved the source
recompiles to the deployed runtime.

The rule is fail-closed. A record that is ``BLOCKED``, that never proved
``source_bound``, that binds a different component, or that does not list the
file the model was read from leaves the result ``UNBOUND`` with the reason --
the run still happens and the witness is still reported, but it never claims a
deployment it did not prove.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional


@dataclass(frozen=True)
class MathBinding:
    """The deployment a math witness is bound to, or why it is not."""

    bound: bool
    reason: str = ""
    address: str = ""
    chain_id: Optional[int] = None
    block_number: Optional[int] = None
    code_sha256: str = ""
    component: str = ""
    source_origin: str = ""
    source_fingerprint: str = ""
    record_status: str = ""

    def to_dict(self) -> dict:
        return {
            "bound": self.bound,
            "reason": self.reason,
            "address": self.address,
            "chain_id": self.chain_id,
            "block_number": self.block_number,
            "code_sha256": self.code_sha256,
            "component": self.component,
            "source_origin": self.source_origin,
            "source_fingerprint": self.source_fingerprint,
            "record_status": self.record_status,
        }


def _unbound(reason: str, **fields: Any) -> MathBinding:
    return MathBinding(bound=False, reason=reason, **fields)


def _names_file(source_files: Iterable[str], path: str) -> bool:
    """Whether the record lists the file the model was read from.

    The record carries paths relative to its own root, and the operator names a
    path from wherever they stand, so the comparison is on the file name and on
    a suffix match -- never on an absolute path that only one side knows.
    """
    wanted = str(path).replace("\\", "/").strip("/")
    name = wanted.rsplit("/", 1)[-1]
    for entry in source_files or ():
        candidate = str(entry).replace("\\", "/").strip("/")
        if not candidate:
            continue
        if candidate == wanted or candidate.rsplit("/", 1)[-1] == name:
            return True
    return False


def bind_math_source(record: Any, *, component: str,
                     files: Iterable[str] = ()) -> MathBinding:
    """Validate a ``deployment bind`` record against the model's own source.

    ``component`` is the contract the model was read from and ``files`` are the
    source paths it was read from. Every check is independent and any failure
    leaves the binding ``UNBOUND``: a partial record is not a deployment.
    """
    if not isinstance(record, dict) or not record:
        return _unbound("no deployment record was given")
    status = str(record.get("status") or "")
    truth = record.get("truth") or {}
    common: dict[str, Any] = {
        "address": str(record.get("address") or truth.get("address") or ""),
        "chain_id": record.get("chain_id", truth.get("chain_id")),
        "block_number": truth.get("block_number"),
        "code_sha256": str(truth.get("code_sha256") or ""),
        "component": str(record.get("component") or ""),
        "source_origin": str(record.get("source_origin")
                             or truth.get("source_origin") or ""),
        "source_fingerprint": str(truth.get("source_fingerprint") or ""),
        "record_status": status,
    }
    if not record.get("bound") or status != "BOUND":
        return _unbound(
            f"the record is {status or 'not a deployment binding'}: "
            f"{record.get('reason') or 'it names no bound deployment'}",
            **common)
    if not truth.get("source_bound"):
        return _unbound(
            "the record's truth step did not prove the source is the deployed "
            "runtime (source_bound is false)", **common)
    if component and common["component"] and component != common["component"]:
        return _unbound(
            f"the record binds {common['component']!r}, not {component!r}",
            **common)
    if not common["code_sha256"]:
        return _unbound("the record carries no runtime code hash", **common)
    listed = list(record.get("source_files") or truth.get("source_files") or ())
    for path in files:
        if not _names_file(listed, path):
            return _unbound(
                f"the record does not list {path!r} among the files it bound",
                **common)
    return MathBinding(bound=True, **common)
