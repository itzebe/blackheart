"""Every live path refuses without the central gate; the pacer bounds the noise.

The environment adapters run the authorization gate in ``execute``; the loopback
HTTP adapter additionally checks an optional program record before it sends any
request; the noise governor enforces a burst, a rate, and 429/503 backoff.
"""

from __future__ import annotations

import pytest

from blackheart.authz import AuthorizationError, new_record
from blackheart.coverage_engine.fixtures import MultiTenantDocs
from blackheart.environments import (
    AuthorizationDenied,
    ProbeRequest,
    SequenceModelAdapter,
)
from blackheart.noise import NoiseGovernor, NoiseProfile
from blackheart.statespace.model import SystemModel
from blackheart.statespace.runtime.authz import LocalScope
from blackheart.statespace.runtime.http_adapter import HttpExecutionAdapter


def _authorized_record(asset: str):
    rec = new_record(program="P", platform="direct", target_url="https://x",
                     scope_url="https://x/scope")
    rec.assets[asset] = "AUTHORIZED"
    rec.program_active = True
    rec.safe_harbor = True
    rec.zero_cost = True
    rec.nigerian_eligible = True
    rec.payout_feasible = True
    rec.verified = True
    rec.retrieved_scope = {"source_url": "https://x/scope", "text": "in scope"}
    rec.evidence = ["evidence://scope-capture"]
    return rec


def test_environment_adapter_refuses_with_no_authorization():
    adapter = SequenceModelAdapter(MultiTenantDocs())
    assert adapter.probe().ready
    with pytest.raises(AuthorizationDenied):
        adapter.execute(ProbeRequest(
            target="docs", target_type="protocol-implementation",
            operation="sequence"))


def test_environment_adapter_refuses_an_out_of_scope_asset():
    adapter = SequenceModelAdapter(MultiTenantDocs())
    adapter.probe()
    with pytest.raises(AuthorizationDenied):
        adapter.execute(ProbeRequest(
            target="other", target_type="protocol-implementation",
            operation="sequence", authorization=_authorized_record("docs")))


def test_environment_adapter_runs_an_authorized_asset():
    adapter = SequenceModelAdapter(MultiTenantDocs())
    adapter.probe()
    obs = adapter.execute(ProbeRequest(
        target="docs", target_type="protocol-implementation", operation="sequence",
        authorization=_authorized_record("docs"),
        sequence=(("read", {"actor": "alice", "params": {"doc": "bob:secret"}}),)))
    assert obs.ok
    assert "ownership" in obs.facts["violated_invariants"]


def test_http_adapter_refuses_a_non_loopback_host():
    scope = LocalScope(asset="x", authorized=True, reference="operator: test")
    adapter = HttpExecutionAdapter("http://10.0.0.1:80", SystemModel(target="x"), scope)
    with pytest.raises(Exception) as exc:
        adapter.load()
    assert "loopback" in str(exc.value).lower() or "scope" in str(exc.value).lower()


def test_http_adapter_refuses_an_unauthorized_program_record_before_any_request():
    scope = LocalScope(asset="x", authorized=True, reference="operator: test")
    adapter = HttpExecutionAdapter(
        "http://127.0.0.1:9", SystemModel(target="x"), scope,
        authorization=new_record(program="P", platform="direct",
                                 target_url="http://127.0.0.1:9",
                                 scope_url="http://127.0.0.1:9/scope"),
        asset="x")
    with pytest.raises(AuthorizationError):
        adapter.load()


class _Clock:
    def __init__(self) -> None:
        self.t = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


def test_noise_governor_allows_a_burst_then_paces():
    clock = _Clock()
    gov = NoiseGovernor(NoiseProfile.AGGRESSIVE, clock=clock, sleep=clock.sleep)
    for _ in range(10):  # the aggressive burst
        with gov.acquire("host") as slot:
            slot.report(200)
    assert clock.sleeps == []
    with gov.acquire("host") as slot:
        slot.report(200)
    assert clock.sleeps and clock.sleeps[0] >= 0.04  # waited for the next token


def test_noise_governor_backs_off_on_429_then_recovers():
    clock = _Clock()
    gov = NoiseGovernor(NoiseProfile.AGGRESSIVE, clock=clock, sleep=clock.sleep)
    with gov.acquire("host") as slot:
        slot.report(429)
    before = len(clock.sleeps)
    with gov.acquire("host") as slot:
        slot.report(200)
    assert clock.sleeps[before:] and clock.sleeps[before] >= 0.9  # 1s base backoff
    before = len(clock.sleeps)
    with gov.acquire("host") as slot:  # a healthy response relaxed the backoff
        slot.report(200)
    assert clock.sleeps[before:] == []
