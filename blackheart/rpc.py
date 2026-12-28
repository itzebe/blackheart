"""Universal RPC resolution: find a *usable* endpoint, don't hardcode one.

BLACKHEART had several hardcoded mainnet RPC URLs (``targets``, ``adversarial``,
the ``deployed`` CLI). A hardcoded endpoint is a single point of failure -- when
it dies the fork tests are silently skipped -- and it silently pins every run to
one provider. This module resolves an endpoint honestly and in a fixed order:

  1. an explicit ``--rpc`` / ``BLACKHEART_ETH_RPC`` value (the operator's choice
     always wins, and is used verbatim, never overridden);
  2. a **cached** endpoint that was proven usable for this chain while its entry
     is fresh (``BLACKHEART_RPC_CACHE``, ``BLACKHEART_RPC_CACHE_TTL``);
  3. the curated **free public endpoints** for the chain
     (:data:`PUBLIC_ENDPOINTS`), probed in parallel in listed order;
  4. the keyless ``chainid.network`` registry
     (:mod:`blackheart.intelligence.discover`), which needs no API key;
  5. **keyless search** discovery (public providers), as a lead source.

Every candidate is probed with a *deep read-only health check*, not only
``eth_chainId``: a node that answers the chain id but refuses state reads
(``eth_getBlockByNumber`` / ``eth_getBalance``) is rejected. That distinction is
load-bearing -- a registry entry answered ``eth_chainId`` and then returned an
internal error for ``eth_getCode``, so every deployment read became
``UNAVAILABLE`` while the resolver reported a live endpoint.

When nothing usable answers, the resolver returns ``ok=False`` with the
per-endpoint trail: it never returns an endpoint it did not see serve a request.

A **fork at a pinned block** needs more than a live head: it needs *archive*
state at that block, which a free endpoint may refuse while serving ``latest``
happily (allnodes answers ``Archive requests require a personal token``). The
caller that knows the block passes ``at_block``, and the probe then requires a
block and a balance read *at that block*, so a head-only endpoint is rejected
before anvil is asked to fork from it and fails with "did not become ready".
"""

from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from .models import utcnow

#: The operator's explicit override. Always honoured first, never replaced.
ENV_VAR = "BLACKHEART_ETH_RPC"

#: Where a proven endpoint is remembered between processes.
CACHE_ENV = "BLACKHEART_RPC_CACHE"
CACHE_TTL_ENV = "BLACKHEART_RPC_CACHE_TTL"
DEFAULT_CACHE = "~/.blackheart/rpc-cache.json"
DEFAULT_CACHE_TTL = 3600

#: Read-only, chain-agnostic liveness calls. ``eth_chainId`` alone is not enough:
#: a node can answer it and refuse state, which makes every later read fail.
HEALTH_METHODS: tuple[tuple[str, list[Any]], ...] = (
    ("eth_blockNumber", []),
    ("eth_getBlockByNumber", ["latest", False]),
    ("eth_getBalance", ["0x0000000000000000000000000000000000000000", "latest"]),
)

#: Curated keyless public endpoints, in preference order, per chain. Each is
#: still probed; a provider that starts requiring a key or that breaks simply
#: drops out of the rotation. Free endpoints move, so this is data, not a promise.
PUBLIC_ENDPOINTS: dict[int, tuple[str, ...]] = {
    1: (
        "https://ethereum-rpc.publicnode.com",
        "https://eth.drpc.org",
        "https://1rpc.io/eth",
        "https://gateway.tenderly.co/public/mainnet",
        "https://mainnet.gateway.tenderly.co",
        "https://eth-mainnet.public.blastapi.io",
        "https://cloudflare-eth.com",
        "https://eth.llamarpc.com",
    ),
    10: (
        "https://mainnet.optimism.io",
        "https://optimism-rpc.publicnode.com",
        "https://1rpc.io/op",
    ),
    56: (
        "https://bsc-rpc.publicnode.com",
        "https://bsc-dataseed.binance.org",
    ),
    137: (
        "https://polygon-rpc.com",
        "https://polygon-bor-rpc.publicnode.com",
        "https://1rpc.io/matic",
    ),
    8453: (
        "https://mainnet.base.org",
        "https://base-rpc.publicnode.com",
        "https://1rpc.io/base",
    ),
    42161: (
        "https://arb1.arbitrum.io/rpc",
        "https://arbitrum-one-rpc.publicnode.com",
        "https://1rpc.io/arb",
    ),
    43114: (
        "https://avalanche-c-chain-rpc.publicnode.com",
        "https://api.avax.network/ext/bc/C/rpc",
    ),
    11155111: (
        "https://ethereum-sepolia-rpc.publicnode.com",
        "https://1rpc.io/sepolia",
    ),
}

#: Mainnet's curated list, kept under the historical name for callers that used it.
FALLBACKS: tuple[str, ...] = PUBLIC_ENDPOINTS[1]

#: The mainnet chain id, for the default resolution.
MAINNET_CHAIN_ID = 1

CHAIN_NAMES: dict[str, int] = {
    "mainnet": 1, "ethereum": 1, "eth": 1,
    "optimism": 10, "op": 10,
    "bsc": 56, "bnb": 56,
    "polygon": 137, "matic": 137,
    "base": 8453,
    "arbitrum": 42161, "arb": 42161,
    "avalanche": 43114, "avax": 43114,
    "sepolia": 11155111,
}


def chain_id_for(chain: str | int | None) -> int:
    """The numeric chain id for a name or number; ``0`` when unknown."""
    if isinstance(chain, int):
        return chain
    text = str(chain or "").strip()
    if text.isdigit():
        return int(text)
    return CHAIN_NAMES.get(text.lower(), 0)


@dataclass
class RpcResolution:
    """The resolved endpoint and the honest trail of how it was found."""

    url: str = ""
    ok: bool = False
    chain_id: int = 0
    source: str = ""
    tried: list[dict] = field(default_factory=list)
    error: str = ""
    block_number: int = 0

    def to_dict(self) -> dict:
        return {"url": self.url, "ok": self.ok, "chain_id": self.chain_id,
                "source": self.source, "tried": list(self.tried),
                "error": self.error, "block_number": self.block_number}


def resolve_rpc(
    chain: str = "mainnet",
    *,
    explicit: Optional[str] = None,
    expect_chain_id: Optional[int] = None,
    use_search: bool = True,
    use_registry: bool = True,
    use_public: bool = True,
    use_cache: bool = True,
    deep: bool = True,
    timeout: int = 15,
    at_block: Optional[int] = None,
) -> RpcResolution:
    """Resolve one usable RPC endpoint for ``chain``, or ``None`` with a reason.

    ``chain`` may be a name or a numeric id; a numeric id is also enforced as the
    expected chain id, so an endpoint for another chain is never returned as if it
    were the requested one.

    ``deep`` runs the full read-only health check (:data:`HEALTH_METHODS`); a
    chain-id-only probe is available for callers that only need the id.
    ``at_block`` requires archive state at that height -- pass the block a fork
    will pin, so an endpoint that serves only the head is not chosen.
    """
    if expect_chain_id is None:
        numeric = chain_id_for(chain) or None
        if numeric:
            expect_chain_id = numeric
    res = RpcResolution()
    chosen = explicit or os.environ.get(ENV_VAR)
    extra: dict[str, Any] = {"at_block": at_block} if at_block else {}

    # 1) The operator's explicit choice wins and is used verbatim.
    if chosen:
        ok, cid, err, block = probe_rpc(chosen, timeout=timeout, deep=deep, **extra)
        res.tried.append({"url": chosen, "source": "explicit", "ok": ok,
                          "error": err, "block_number": block})
        if ok and _id_ok(cid, expect_chain_id):
            res.url, res.ok, res.chain_id, res.source = chosen, True, cid, "explicit"
            res.block_number = block
            return res
        res.error = (
            f"explicit endpoint {chosen} did not answer"
            + (f": {err}" if err else f" on chain {expect_chain_id} (got {cid})"))
        return res

    # 2) A previously proven endpoint, while it is fresh and still answers.
    if use_cache and _ttl() > 0:
        cached = _read_cache(expect_chain_id)
        if cached:
            url = str(cached.get("url", ""))
            ok, cid, err, block = probe_rpc(url, timeout=timeout, deep=deep, **extra)
            res.tried.append({"url": url, "source": "cache", "ok": ok,
                              "error": err, "block_number": block})
            if ok and _id_ok(cid, expect_chain_id):
                res.url, res.ok, res.chain_id, res.source = url, True, cid, "cache"
                res.block_number = block
                _write_cache(expect_chain_id, url, cid, block)
                return res

    # 3) Curated free public endpoints, probed in parallel in listed order.
    if use_public:
        urls = PUBLIC_ENDPOINTS.get(expect_chain_id or MAINNET_CHAIN_ID, ())
        for url, ok, cid, err, block in _probe_parallel(urls, timeout, deep, at_block):
            res.tried.append({"url": url, "source": "public", "ok": ok,
                              "error": err, "block_number": block})
            if ok and _id_ok(cid, expect_chain_id):
                res.url, res.ok, res.chain_id, res.source = url, True, cid, "public"
                res.block_number = block
                if use_cache:
                    _write_cache(expect_chain_id, url, cid, block)
                return res

    # 4) The keyless registry -- deterministic, no spend, still deep-probed.
    if use_registry:
        from .intelligence.discover import _registry_rpc_urls

        registry = list(_registry_rpc_urls(chain, timeout=timeout))
        for url, ok, cid, err, block in _probe_parallel(registry, timeout, deep, at_block):
            res.tried.append({"url": url, "source": "registry", "ok": ok,
                              "error": err, "block_number": block})
            if ok and _id_ok(cid, expect_chain_id):
                res.url, res.ok, res.chain_id, res.source = url, True, cid, "registry"
                res.block_number = block
                if use_cache:
                    _write_cache(expect_chain_id, url, cid, block)
                return res

    # 5) Keyless discovery -- public search providers, as a lead source.
    if use_search:
        try:
            from .intelligence.discover import discover_rpc_endpoints

            found = discover_rpc_endpoints(
                chain, expect_chain_id=expect_chain_id, count=10,
                probe=True, timeout=timeout)
            for ep in found.verified:
                res.tried.append({"url": ep["url"], "source": "keyless-search",
                                  "ok": True, "error": "",
                                  "block_number": ep.get("block_number", 0)})
                res.url, res.ok, res.chain_id, res.source = (
                    ep["url"], True, ep.get("chain_id", 0), "keyless-search")
                if use_cache:
                    _write_cache(expect_chain_id, res.url, res.chain_id,
                                 res.block_number)
                return res
            for cand in found.candidates:
                res.tried.append({"url": cand["url"], "source": "keyless-search",
                                  "ok": False, "error": cand.get("error", ""),
                                  "block_number": 0})
        except Exception as exc:  # noqa: BLE001 -- a search failure is a recorded miss
            res.tried.append({"url": "", "source": "keyless-search", "ok": False,
                              "error": f"{type(exc).__name__}: {exc}",
                              "block_number": 0})

    failed = sum(1 for t in res.tried if not t.get("ok"))
    res.error = res.error or (
        "no endpoint served a read-only health check"
        + (f" ({failed} candidate(s) tried)" if failed else ""))
    return res


#: The zero address, used for a read that costs nothing on any node.
_ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"


def probe_rpc(url: str, *, timeout: int = 15, deep: bool = True,
              at_block: Optional[int] = None) -> tuple[bool, int, str, int]:
    """Probe ``url`` with a real read-only check. Never raises.

    Returns ``(ok, chain_id, error, block_number)``. ``deep`` requires a latest
    block with a number and hash and a parseable balance read, so an endpoint that
    answers only ``eth_chainId`` is rejected before it is handed to a caller.

    ``at_block`` additionally requires **archive** state at that height, because
    that is what a fork at a pinned block will ask for. A free endpoint can serve
    the head and refuse history ("Archive requests require a personal token"), so
    a head-only probe is not evidence that a fork will start.
    """
    from .deployed import ChainClient, RpcUnavailable

    try:
        client = ChainClient(url, timeout=timeout)
        raw = client.call("eth_chainId", [])
    except RpcUnavailable as exc:
        return False, 0, str(exc), 0
    except Exception as exc:  # noqa: BLE001 -- an unreachable endpoint is a result
        return False, 0, f"{type(exc).__name__}: {exc}", 0
    try:
        cid = int(str(raw), 16) if str(raw).startswith("0x") else int(raw)
    except (TypeError, ValueError):
        return False, 0, f"unparseable chain id: {raw!r}", 0
    if not deep:
        return True, cid, "", 0
    block = 0
    for method, params in HEALTH_METHODS:
        try:
            result = client.call(method, params)
        except RpcUnavailable as exc:
            return False, cid, f"{method} refused: {exc}", 0
        except Exception as exc:  # noqa: BLE001
            return False, cid, f"{method} failed: {type(exc).__name__}: {exc}", 0
        if method == "eth_blockNumber":
            try:
                block = int(str(result), 16) if str(result).startswith("0x") else int(result)
            except (TypeError, ValueError):
                return False, cid, f"unparseable block number: {result!r}", 0
        elif method == "eth_getBlockByNumber":
            if not isinstance(result, dict) or not result.get("number"):
                return False, cid, "no latest block returned", 0
            if not result.get("hash"):
                return False, cid, "latest block has no hash", 0
        else:
            if not isinstance(result, str) or not result.startswith("0x"):
                return False, cid, f"{method} returned {result!r}", 0
            try:
                int(result, 16)
            except ValueError:
                return False, cid, f"{method} returned a non-hex value: {result!r}", 0
    if at_block:
        tag = hex(int(at_block))
        for method, params in (("eth_getBlockByNumber", [tag, False]),
                               ("eth_getBalance", [_ZERO_ADDRESS, tag])):
            try:
                result = client.call(method, params)
            except RpcUnavailable as exc:
                return False, cid, (
                    f"no archive state at block {at_block}: {method} refused: {exc}"), block
            except Exception as exc:  # noqa: BLE001
                return False, cid, (
                    f"no archive state at block {at_block}: "
                    f"{method} failed: {type(exc).__name__}: {exc}"), block
            if method == "eth_getBlockByNumber":
                if not isinstance(result, dict) or not result.get("number"):
                    return False, cid, (
                        f"no archive state at block {at_block}: the block was not returned"), block
            elif not isinstance(result, str) or not result.startswith("0x"):
                return False, cid, (
                    f"no archive state at block {at_block}: balance read returned {result!r}"), block
    return True, cid, "", block


def _probe_parallel(urls: Iterable[str], timeout: int, deep: bool,
                    at_block: Optional[int] = None
                    ) -> list[tuple[str, bool, int, str, int]]:
    """Probe every URL concurrently, returning results in the input order.

    Concurrency is why a slow provider does not eat the whole budget; the input
    order is why the resolution stays deterministic (the first usable candidate
    in preference order wins, not the first to answer).
    """
    candidates = [u for u in urls if u]
    if not candidates:
        return []
    results: dict[str, tuple[bool, int, str, int]] = {}

    def _one(url: str) -> None:
        try:
            results[url] = probe_rpc(url, timeout=timeout, deep=deep,
                                     **({"at_block": at_block} if at_block else {}))
        except Exception as exc:  # noqa: BLE001 -- a probe never aborts resolution
            results[url] = (False, 0, f"{type(exc).__name__}: {exc}", 0)

    with ThreadPoolExecutor(max_workers=min(8, len(candidates))) as pool:
        list(pool.map(_one, candidates))
    return [(url, *results.get(url, (False, 0, "not probed", 0)))
            for url in candidates]


def probe_chain(chain: str | int = "mainnet", *, timeout: int = 10,
                deep: bool = True) -> list[dict]:
    """Probe every known candidate for ``chain`` and report each one.

    This is the diagnostic behind ``blackheart rpc --all``: it says which free
    endpoints this host can actually use, instead of assuming any of them work.
    """
    chain_id = chain_id_for(chain) or MAINNET_CHAIN_ID
    urls = list(PUBLIC_ENDPOINTS.get(chain_id, PUBLIC_ENDPOINTS[MAINNET_CHAIN_ID]))
    try:
        from .intelligence.discover import _registry_rpc_urls

        for url in _registry_rpc_urls(str(chain_id), timeout=timeout):
            if url not in urls:
                urls.append(url)
    except Exception:  # noqa: BLE001 -- the registry is optional in a diagnostic
        pass
    out = []
    for url, ok, cid, err, block in _probe_parallel(urls, timeout, deep):
        out.append({"url": url, "ok": ok, "chain_id": cid, "block_number": block,
                    "matches": ok and cid == chain_id, "error": err})
    return out


def _id_ok(chain_id: int, expect: Optional[int]) -> bool:
    return expect is None or chain_id == expect


# --------------------------------------------------------------------------- #
# Cache: remember a proven endpoint, never trust a stale one.
# --------------------------------------------------------------------------- #

def _ttl() -> int:
    raw = os.environ.get(CACHE_TTL_ENV, "")
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            return DEFAULT_CACHE_TTL
    return DEFAULT_CACHE_TTL


def _cache_path() -> Path:
    raw = os.environ.get(CACHE_ENV) or DEFAULT_CACHE
    return Path(os.path.expanduser(raw))


def _read_cache(chain_id: Optional[int]) -> dict:
    if not chain_id:
        return {}
    try:
        payload = json.loads(_cache_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    entry = payload.get(str(chain_id))
    if not isinstance(entry, dict) or not entry.get("url"):
        return {}
    try:
        saved = float(entry.get("saved_at", 0))
    except (TypeError, ValueError):
        return {}
    if time.time() - saved > _ttl():
        return {}
    return entry


def _write_cache(chain_id: Optional[int], url: str, resolved_chain: int,
                 block: int) -> None:
    if not chain_id or _ttl() <= 0:
        return
    path = _cache_path()
    payload: dict[str, Any] = {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            payload = {}
    except (OSError, ValueError):
        payload = {}
    payload[str(chain_id)] = {"url": url, "chain_id": resolved_chain,
                              "block_number": int(block or 0),
                              "saved_at": time.time(), "saved": utcnow()}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def resolve_mainnet_rpc(explicit: Optional[str] = None, *, timeout: int = 15) -> str:
    """A usable mainnet RPC URL, or ``""`` when none answered.

    Convenience for callers that just want a URL string; the empty string means
    "none resolved" and must be treated as unavailable, never replaced by a guess.
    """
    return resolve_rpc("mainnet", explicit=explicit, expect_chain_id=MAINNET_CHAIN_ID,
                       timeout=timeout).url
