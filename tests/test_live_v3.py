"""Live V3 reconstruction is read-only, bounded and honest about truncation."""

from __future__ import annotations

import json

import pytest

from blackheart.value.live_v3 import (
    LiveV3Pool, V3Tick,
    DECIMALS, FEE, LIQUIDITY, MAX_SQRT_RATIO, MAX_TICK, MIN_SQRT_RATIO, Q96,
    SLOT0, TICK_BITMAP, TICK_SPACING, TICKS, TOKEN0, TOKEN1, fetch_live_v3_pool,
    live_v3_sandwich, search_live_v3_sandwich, sqrt_ratio_at_tick,
)

POOL = "0xpool"
TOKEN_A = "0x" + "11" * 20
TOKEN_B = "0x" + "22" * 20


def _word(value: int) -> str:
    return f"{value & ((1 << 256) - 1):064x}"


def _signed_arg(data: str) -> int:
    raw = int(data[10:], 16)
    return raw - (1 << 256) if raw >= (1 << 255) else raw


class FakeV3Client:
    def __init__(self, *, tick: int = 0, spacing: int = 60,
                 active: int = 2 * 10**18, fee: int = 3000,
                 ticks: dict[int, tuple[int, int]] | None = None,
                 sqrt_price: int = Q96):
        self.tick = tick
        self.spacing = spacing
        self.active = active
        self.fee = fee
        self.sqrt_price = sqrt_price
        self.ticks = ticks or {}
        self.bitmap: dict[int, int] = {}
        for found in self.ticks:
            compressed = found // spacing if found >= 0 else -((-found) // spacing)
            word = compressed // 256
            bit = compressed % 256
            self.bitmap[word] = self.bitmap.get(word, 0) | (1 << bit)
        self.calls = []

    def call(self, method, params):
        self.calls.append((method, params))
        if method == "eth_blockNumber":
            return "0x10"
        target = params[0]["to"]
        data = params[0]["data"]
        selector = data[:10]
        if target == TOKEN_A and selector == DECIMALS:
            return "0x" + _word(18)
        if target == TOKEN_B and selector == DECIMALS:
            return "0x" + _word(6)
        if target != POOL:
            raise AssertionError(f"unexpected target {target}")
        if selector == SLOT0:
            return "0x" + _word(self.sqrt_price) + _word(self.tick) + _word(0) * 6
        if selector == LIQUIDITY:
            return "0x" + _word(self.active)
        if selector == TICK_SPACING:
            return "0x" + _word(self.spacing)
        if selector == FEE:
            return "0x" + _word(self.fee)
        if selector == TOKEN0:
            return "0x" + _word(int(TOKEN_A, 16))
        if selector == TOKEN1:
            return "0x" + _word(int(TOKEN_B, 16))
        if selector == TICK_BITMAP:
            return "0x" + _word(self.bitmap.get(_signed_arg(data), 0))
        if selector == TICKS:
            gross, net = self.ticks[_signed_arg(data)]
            return "0x" + _word(gross) + _word(net) + _word(0) * 6
        raise AssertionError(f"unexpected selector {selector}")


def _two_range_client():
    return FakeV3Client(ticks={
        -120: (10**18, 10**18),
        0: (10**18, 10**18),
        120: (2 * 10**18, -2 * 10**18),
    })


def test_sqrt_ratio_is_exact_at_zero_and_ordered():
    assert sqrt_ratio_at_tick(0) == Q96
    assert sqrt_ratio_at_tick(-60) < sqrt_ratio_at_tick(0) < sqrt_ratio_at_tick(60)
    assert sqrt_ratio_at_tick(-887272) >= MIN_SQRT_RATIO - 1
    assert sqrt_ratio_at_tick(887272) <= MAX_SQRT_RATIO + 1
    with pytest.raises(ValueError):
        sqrt_ratio_at_tick(MAX_TICK + 1)


def test_fetch_reconstructs_initialized_ranges_and_active_liquidity():
    pool = fetch_live_v3_pool("", POOL, client=_two_range_client(), max_words=4)
    assert pool.status == "LIVE"
    assert pool.truncated is False
    assert pool.block == 16
    assert pool.tick_spacing == 60
    assert pool.fee_pips == 3000
    assert pool.token0 == TOKEN_A
    assert pool.decimals1 == 6
    ranges = pool.ranges()
    assert [(r.liquidity) for r in ranges] == [10**18, 2 * 10**18]
    assert pool.model().active_liquidity() == 2 * 10**18


def test_a_boundary_word_with_bits_marks_the_snapshot_incomplete():
    pool = fetch_live_v3_pool("", POOL, client=_two_range_client(), max_words=0)
    assert pool.truncated is True
    assert pool.status == "INCOMPLETE"
    assert "increase --max-words" in pool.reason


def test_an_empty_pool_does_not_invent_a_range():
    pool = fetch_live_v3_pool("", POOL, client=FakeV3Client(active=0), max_words=2)
    assert pool.ranges() == ()
    assert pool.status == "INCOMPLETE"
    with pytest.raises(ValueError):
        pool.model()


def test_live_v3_sandwich_uses_the_reconstructed_ranges():
    pool = fetch_live_v3_pool("", POOL, client=_two_range_client(), max_words=4)
    result = live_v3_sandwich(pool, "token1->token0",
                              victim_amount_in=10**20, attacker_amount_in=10**19)
    assert result.attacker_spent <= result.attacker_in
    assert result.victim_loss >= 0


def test_a_malformed_slot0_payload_is_an_error():
    class Bad(FakeV3Client):
        def call(self, method, params):
            if method == "eth_call" and params[0]["data"][:10] == SLOT0:
                return "0x1234"
            return super().call(method, params)

    with pytest.raises(ValueError):
        fetch_live_v3_pool("", POOL, client=Bad(), max_words=1)


def test_no_endpoint_is_an_error_not_a_fabricated_snapshot():
    with pytest.raises(ValueError):
        fetch_live_v3_pool("", POOL, client=None)


def test_live_v3_is_reachable_from_the_cli(monkeypatch, capsys):
    from blackheart import cli

    pool = LiveV3Pool(
        address=POOL, sqrt_price_x96=Q96, tick=0, active_liquidity=2 * 10**18,
        tick_spacing=60, fee_pips=3000,
        ticks=(V3Tick(-120, 10**18, 10**18), V3Tick(0, 10**18, 10**18),
               V3Tick(120, 2 * 10**18, -2 * 10**18)),
        label="test")
    monkeypatch.setattr("blackheart.value.live_v3.fetch_live_v3_pool",
                        lambda *a, **k: pool)
    rc = cli.main(["closure", "market", "--model", "live-v3",
                   "--rpc", "http://fake", "--pair", POOL + ":test",
                   "--victim", "1000",
                   "--attacker", "100", "--direction", "token1->token0"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "LIVE"
    assert payload["ranges"]
    assert "sandwich" in payload


def test_live_v3_without_rpc_is_unavailable_not_a_fabricated_pool(capsys):
    from blackheart import cli

    rc = cli.main(["closure", "market", "--model", "live-v3", "--pair", POOL])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "UNAVAILABLE"
    assert payload["reason"] == "no RPC endpoint was supplied"


def test_fetch_uses_the_batch_path_when_the_client_supports_it():
    class BatchFake(FakeV3Client):
        def __init__(self):
            super().__init__(ticks={
                -120: (10**18, 10**18), 0: (10**18, 10**18),
                120: (2 * 10**18, -2 * 10**18),
            })
            self.batches = []

        def batch_call(self, calls):
            self.batches.append(len(calls))
            return [self.call(method, params) for method, params in calls]

    client = BatchFake()
    pool = fetch_live_v3_pool("", POOL, client=client, max_words=4)
    assert client.batches
    assert max(client.batches) <= 50
    assert [r.liquidity for r in pool.ranges()] == [10**18, 2 * 10**18]


def test_exact_tick_boundary_price_does_not_select_the_wrong_range():
    pool = LiveV3Pool(
        address=POOL, sqrt_price_x96=Q96 - 1, tick=0, active_liquidity=2 * 10**18,
        tick_spacing=60, fee_pips=3000,
        ticks=(V3Tick(-120, 10**18, 10**18), V3Tick(0, 10**18, 10**18),
               V3Tick(120, 2 * 10**18, -2 * 10**18)))
    assert pool.model().active_liquidity() == 2 * 10**18


def test_chain_client_batch_call_preserves_order(monkeypatch):
    from blackheart.deployed import ChainClient

    class Response:
        def __init__(self, payload):
            self.payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return json.dumps(self.payload).encode()

    def fake_urlopen(request, timeout):
        calls = json.loads(request.data)
        return Response([{"jsonrpc": "2.0", "id": item["id"],
                          "result": f"r{item['id']}"} for item in reversed(calls)])

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = ChainClient("http://fake")
    assert client.batch_call([("eth_chainId", []), ("eth_blockNumber", [])]) == [
        "r1", "r2"]


def test_a_batch_limit_falls_back_to_three_call_batches():
    from blackheart.deployed import RpcUnavailable

    class LimitedBatch(FakeV3Client):
        def __init__(self):
            super().__init__(ticks={
                -120: (10**18, 10**18), 0: (10**18, 10**18),
                120: (2 * 10**18, -2 * 10**18),
            })
            self.sizes = []

        def batch_call(self, calls):
            self.sizes.append(len(calls))
            if len(calls) > 3:
                raise RpcUnavailable("batch limit")
            return [self.call(method, params) for method, params in calls]

    client = LimitedBatch()
    pool = fetch_live_v3_pool("", POOL, client=client, max_words=4)
    assert max(client.sizes) > 3
    assert min(client.sizes) <= 3
    assert [r.liquidity for r in pool.ranges()] == [10**18, 2 * 10**18]


def test_sandwich_search_reports_the_best_measured_size():
    pool = fetch_live_v3_pool("", POOL, client=_two_range_client(), max_words=4)
    search = search_live_v3_sandwich(
        pool, "token1->token0", victim_amount_in=10**20, samples=8)
    assert search.tested >= 3
    assert search.best is not None
    assert search.to_dict()["tested"] == search.tested


def test_optimize_is_reachable_from_the_cli(monkeypatch, capsys):
    from blackheart import cli

    pool = fetch_live_v3_pool("", POOL, client=_two_range_client(), max_words=4)
    monkeypatch.setattr("blackheart.value.live_v3.fetch_live_v3_pool",
                        lambda *a, **k: pool)
    rc = cli.main(["closure", "market", "--model", "live-v3",
                   "--rpc", "http://fake", "--pair", POOL,
                   "--victim", str(10**20), "--optimize"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["sandwich_search"]["tested"] >= 3
    assert payload["sandwich"]["attacker_in"] > 0
