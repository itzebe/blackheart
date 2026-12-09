"""Acceptance bar for the target noise governor."""

from __future__ import annotations

from blackheart.noise import PROFILES, NoiseGovernor, NoiseProfile


class FakeClock:
    """A clock that only advances when the governor sleeps."""

    def __init__(self) -> None:
        self.now = 0.0

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += max(0.0, seconds)


def _governor(profile: NoiseProfile) -> tuple[NoiseGovernor, FakeClock]:
    fc = FakeClock()
    return NoiseGovernor(profile, clock=fc.clock, sleep=fc.sleep), fc


def test_burst_is_immediate_then_rate_paces():
    # AGGRESSIVE has jitter 0, so the burst is exactly free (no jitter drift)
    gov, fc = _governor(NoiseProfile.AGGRESSIVE)  # burst 10 @ 20 req/s
    burst = PROFILES[NoiseProfile.AGGRESSIVE].burst
    start = fc.now
    for _ in range(burst):
        with gov.acquire("h"):
            pass
    assert fc.now == start  # whole burst is free
    # next request must wait ~1/rate before a token is available
    start = fc.now
    with gov.acquire("h"):
        pass
    assert fc.now > start


def test_backoff_on_429_after_release():
    gov, fc = _governor(NoiseProfile.AGGRESSIVE)  # jitter 0, base backoff 1s
    with gov.acquire("h") as slot:
        slot.report(429)
    # after a 429 the governor must hold off for at least the backoff
    start = fc.now
    with gov.acquire("h"):
        pass
    assert fc.now - start >= PROFILES[NoiseProfile.AGGRESSIVE].base_backoff


def test_hosts_are_independent():
    gov, fc = _governor(NoiseProfile.AGGRESSIVE)  # jitter 0
    burst = PROFILES[NoiseProfile.AGGRESSIVE].burst
    for _ in range(burst):
        with gov.acquire("a"):
            pass
    # host "a" is now drained; host "b" still has its full burst
    start = fc.now
    with gov.acquire("b"):
        pass
    assert fc.now == start


def test_profile_resolution_from_string():
    gov = NoiseGovernor("aggressive")
    assert gov.profile is NoiseProfile.AGGRESSIVE


def test_the_global_pacer_is_opt_in(monkeypatch):
    from contextlib import nullcontext

    from blackheart.noise import default_governor, paced

    monkeypatch.delenv("BLACKHEART_NOISE_PROFILE", raising=False)
    assert default_governor() is None
    assert isinstance(paced("example.test"), nullcontext)
    monkeypatch.setenv("BLACKHEART_NOISE_PROFILE", "quiet")
    governor = default_governor()
    assert governor is not None and governor.profile.value == "quiet"
    assert default_governor() is governor
    assert not isinstance(paced("example.test"), nullcontext)


def test_the_rpc_client_uses_the_pacer(monkeypatch):
    from contextlib import contextmanager

    import blackheart.deployed as deployed

    seen: list = []

    @contextmanager
    def fake_paced(host):
        seen.append(host)

        class Slot:
            def report(self, status):
                seen.append(status)

        yield Slot()

    class Resp:
        status = 200

        def __init__(self, body):
            self._body = body

        def read(self):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(deployed, "paced", fake_paced)
    monkeypatch.setattr(
        deployed.urllib.request, "urlopen",
        lambda req, timeout=0: Resp(b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'))
    client = deployed.ChainClient("https://rpc.example")
    assert client.call("eth_chainId", []) == "0x1"
    assert seen[0] == "rpc.example" and 200 in seen
