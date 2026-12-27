"""A read is only trustworthy when two independent endpoints agree on it.

A lying RPC or indexer is invisible to a check that asks one node: the frontend
shows what its provider says, and the provider is the adversary. The check asks
at least two independent endpoints for the same read and reports a
disagreement; a single endpoint is ``INCOMPLETE``, never clean, because one
source cannot establish truth.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Callable, Sequence

from . import BLOCKED, INCOMPLETE, LEAD, NO_LEADS, CheckResult, Lead, result


def rpc_read(endpoint: str, method: str = "eth_blockNumber",
             params: Sequence[object] | None = None,
             timeout: float = 8.0) -> object:
    """One JSON-RPC read, read-only, over HTTPS."""
    if not endpoint.startswith("https://"):
        raise ValueError("an endpoint must be https")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": list(params or [])}).encode()
    request = urllib.request.Request(
        endpoint, data=body, headers={"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode())
    if "error" in payload:
        raise ValueError(str(payload["error"]))
    return payload.get("result")


def check_chain_truth(endpoints: Sequence[str], method: str = "eth_blockNumber",
                      read: Callable[[str], object] | None = None) -> CheckResult:
    """Compare the same read from independent endpoints; disagreement is a lead."""
    endpoints = list(endpoints)
    if len(endpoints) < 2:
        return result("chain-truth", INCOMPLETE,
                      detail={"reason": "fewer than two endpoints: one source "
                                        "cannot establish truth"})
    reader = read or (lambda url: rpc_read(url, method))
    answers: dict[str, object] = {}
    failures: dict[str, str] = {}
    for endpoint in endpoints:
        try:
            answers[endpoint] = reader(endpoint)
        except (urllib.error.URLError, ValueError, TimeoutError) as exc:
            failures[endpoint] = str(exc)
    if len(answers) < 2:
        return result("chain-truth", BLOCKED,
                      detail={"answers": answers, "failures": failures,
                              "reason": "fewer than two endpoints answered"})
    distinct = {json.dumps(value, sort_keys=True) for value in answers.values()}
    leads: list[Lead] = []
    if len(distinct) > 1:
        leads.append(Lead(
            "chain-truth:disagreement",
            "independent endpoints disagree on the same read",
            {"answers": answers, "failures": failures}, "high"))
    status = LEAD if leads else NO_LEADS
    return result("chain-truth", status, leads,
                  detail={"answers": answers, "failures": failures})
