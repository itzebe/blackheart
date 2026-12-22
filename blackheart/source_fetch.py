"""Universal verified-source fetching: Sourcify, Blockscout, and Etherscan-family.

The research loop's strongest path is *source -> derived invariant -> bounded
search*, so it needs the source. Sourcify alone misses any contract that is
verified only on a block explorer. This module tries, in order:

1. **Sourcify v2** (keyless, free) -- the same client the rest of the tree uses;
2. the chain's **Blockscout** instance (keyless, free), which many chains run;
3. the **Etherscan V2 multichain API** (needs ``ETHERSCAN_API_KEY``), which
   covers Etherscan/Basescan/Arbiscan/... from one key.

The first source that returns real files wins and the bundle names it. If every
source says "not verified" the answer is ``not_verified`` -- a gap, never a clean
claim. If a source *errored* (a transport failure) the answer is ``error``,
because "not verified anywhere" cannot be claimed while a source was unreachable.
Nothing here sends a transaction; every path is a read-only GET.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Optional, cast

from .watch.fetch import ErrorKind, HttpFetcher
from .watch.source import SourceBundle, SourceClient

#: Etherscan V2 serves every supported chain from one host with a ``chainid``.
ETHERSCAN_V2 = "https://api.etherscan.io/v2/api"


@dataclass(frozen=True)
class Explorer:
    """Where a chain's source can be fetched besides Sourcify."""

    chain_id: int
    name: str
    blockscout: str = ""   # base URL of the chain's Blockscout instance, if any
    etherscan: bool = True  # Etherscan V2 covers this chain id


#: The chain registry. Adding a chain is one line; a chain absent here is still
#: served by Sourcify, just not by Blockscout/Etherscan.
EXPLORERS: dict[int, Explorer] = {
    1: Explorer(1, "ethereum", "https://eth.blockscout.com"),
    8453: Explorer(8453, "base", "https://base.blockscout.com"),
    10: Explorer(10, "optimism", "https://optimism.blockscout.com"),
    42161: Explorer(42161, "arbitrum", "https://arbitrum.blockscout.com"),
    137: Explorer(137, "polygon", "https://polygon.blockscout.com"),
    100: Explorer(100, "gnosis", "https://gnosis.blockscout.com"),
    56: Explorer(56, "bsc", ""),
    43114: Explorer(43114, "avalanche", ""),
    324: Explorer(324, "zksync", "https://zksync.blockscout.com"),
    534352: Explorer(534352, "scroll", "https://scroll.blockscout.com"),
    59144: Explorer(59144, "linea", "https://linea.blockscout.com"),
    84532: Explorer(84532, "base-sepolia", "https://base-sepolia.blockscout.com"),
    11155111: Explorer(11155111, "sepolia", "https://eth-sepolia.blockscout.com"),
}


def explorer_for(chain_id: int) -> Optional[Explorer]:
    return EXPLORERS.get(int(chain_id))


def _api_key(explicit: Optional[str]) -> str:
    if explicit is not None:
        return explicit.strip()
    for name in ("ETHERSCAN_API_KEY", "EXPLORER_API_KEY", "BASESCAN_API_KEY"):
        value = os.environ.get(name)
        if value and value.strip():
            return value.strip()
    return ""


def _not_verified(bundle: SourceBundle, error: str) -> SourceBundle:
    bundle.status = "not_verified"
    bundle.error = error
    return bundle


def _transport(bundle: SourceBundle, result) -> Optional[SourceBundle]:
    """Turn a non-OK transport result into a bundle, or ``None`` when it was OK."""
    if result.ok:
        return None
    # 400/404 is "this source does not have it", a gap; anything else is an outage.
    if result.status in (400, 404):
        return _not_verified(bundle, result.error or f"HTTP {result.status}")
    bundle.status = "error"
    bundle.error = result.error or f"HTTP {result.status}"
    bundle.error_kind = result.error_kind
    return bundle


def _etherscan_files(source: str, name: str) -> dict[str, str]:
    """Decode Etherscan's ``SourceCode``: single file, or a (double-braced) JSON."""
    if not isinstance(source, str) or not source.strip():
        return {}
    text = source.strip()
    if text.startswith("{{") and text.endswith("}}"):
        text = text[1:-1]  # Etherscan wraps standard-JSON in an extra brace pair
    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except ValueError:
            return {f"{name}.sol": source}
        files: dict[str, str] = {}
        for path, value in (payload.get("sources") or {}).items():
            if isinstance(value, dict) and isinstance(value.get("content"), str):
                files[str(path)] = value["content"]
        return files or {f"{name}.sol": source}
    return {f"{name}.sol": source}


class UniversalSourceClient:
    """Fetch verified source from Sourcify, then Blockscout, then Etherscan V2."""

    def __init__(
        self,
        *,
        fetcher: Optional[HttpFetcher] = None,
        timeout: int = 25,
        api_key: Optional[str] = None,
    ) -> None:
        self.fetcher = fetcher or HttpFetcher(timeout=timeout, retries=1)
        self.sourcify = SourceClient(fetcher=self.fetcher, timeout=timeout)
        self.api_key = _api_key(api_key)

    def fetch(self, chain_id: int, address: str) -> SourceBundle:
        chain_id = int(chain_id)
        address = address.lower()

        # 1. Sourcify (keyless, authoritative). A verified hit is canonical.
        bundle = self.sourcify.fetch(chain_id, address)
        if bundle.ok:
            return bundle
        errors = [] if bundle.status == "not_verified" else [f"sourcify: {bundle.error}"]
        notes: list[str] = []

        explorer = explorer_for(chain_id)
        # 2. Blockscout (keyless, BEST-EFFORT). Public instances sit behind a
        #    Cloudflare bot-challenge that refuses scripted clients (HTTP 403), so
        #    a block is a *note* ("not checked"), never a hard error, and never a
        #    reason to claim "not verified".
        if explorer and explorer.blockscout:
            result = self._blockscout(explorer, address)
            if result.ok:
                return result
            if result.status == "error" and result.error_kind in (
                    ErrorKind.BLOCKED, ErrorKind.RATE_LIMITED):
                notes.append(f"blockscout blocked ({result.error})")
            elif result.status == "error":
                errors.append(f"blockscout: {result.error}")
        # 3. Etherscan V2 (authoritative when a key is present).
        if explorer and explorer.etherscan and self.api_key:
            result = self._etherscan(explorer, address)
            if result.ok:
                return result
            if result.status != "not_verified":
                errors.append(f"etherscan: {result.error}")

        if errors:
            out = SourceBundle(chain_id=chain_id, address=address)
            out.status = "error"
            out.error = "; ".join(errors)
            out.error_kind = ErrorKind.NETWORK
            return out
        reason = "not verified at Sourcify" + (
            " or Etherscan" if self.api_key else "")
        if notes:
            reason += f"; {', '.join(notes)} not checked"
        return _not_verified(SourceBundle(chain_id=chain_id, address=address), reason)

    def _blockscout(self, explorer: Explorer, address: str) -> SourceBundle:
        url = f"{explorer.blockscout}/api/v2/smart-contracts/{address}"
        bundle = SourceBundle(chain_id=explorer.chain_id, address=address, url=url)
        result = self.fetcher.fetch(url, accept="application/json")
        short = _transport(bundle, result)
        if short is not None:
            return short
        try:
            payload = json.loads(cast(bytes, result.body or b"").decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            bundle.status = "error"
            bundle.error = f"unparseable JSON: {exc}"
            bundle.error_kind = ErrorKind.PARSE
            return bundle
        if not isinstance(payload, dict) or not payload.get("is_verified"):
            return _not_verified(bundle, "blockscout: contract not verified")

        name = str(payload.get("name") or "main")
        files: dict[str, str] = {}
        main = payload.get("source_code")
        if isinstance(main, str) and main.strip():
            files[f"{name}.sol"] = main
        for extra in payload.get("additional_sources") or []:
            if not isinstance(extra, dict):
                continue
            path = str(extra.get("file_path") or "")
            content = extra.get("source_code")
            if path and isinstance(content, str) and content.strip() and path not in files:
                files[path] = content
        if not files:
            return _not_verified(bundle, "blockscout: no source content")

        bundle.files = files
        bundle.ok = True
        bundle.status = "verified"
        bundle.match = "blockscout"
        bundle.compiler_version = str(payload.get("compiler_version") or "")
        bundle.compiler = bundle.compiler_version
        if payload.get("optimization_enabled") is not None:
            bundle.optimizer = bool(payload["optimization_enabled"])
        runs = payload.get("optimization_runs")
        if runs is not None:
            try:
                bundle.optimizer_runs = int(runs)
            except (TypeError, ValueError):
                pass
        evm = payload.get("evm_version")
        if isinstance(evm, str):
            bundle.evm_version = evm
        return bundle

    def _etherscan(self, explorer: Explorer, address: str) -> SourceBundle:
        url = (
            f"{ETHERSCAN_V2}?chainid={explorer.chain_id}&module=contract"
            f"&action=getsourcecode&address={address}&apikey={self.api_key}"
        )
        bundle = SourceBundle(chain_id=explorer.chain_id, address=address, url=url)
        result = self.fetcher.fetch(url, accept="application/json")
        short = _transport(bundle, result)
        if short is not None:
            return short
        try:
            payload = json.loads(cast(bytes, result.body or b"").decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            bundle.status = "error"
            bundle.error = f"unparseable JSON: {exc}"
            bundle.error_kind = ErrorKind.PARSE
            return bundle
        if not isinstance(payload, dict):
            bundle.status = "error"
            bundle.error = "etherscan: unexpected payload"
            return bundle
        if str(payload.get("status")) != "1":
            message = str(payload.get("message") or payload.get("result") or "")
            # Etherscan says "NOTOK" in `message` and "not verified" in `result`;
            # scan both so an unverified contract is a gap, not an outage.
            lowered = f"{payload.get('message') or ''} {payload.get('result') or ''}".lower()
            if "not verified" in lowered or "no source" in lowered:
                return _not_verified(bundle, f"etherscan: {message[:200]}")
            bundle.status = "error"
            bundle.error = f"etherscan: {message[:200] or 'status != 1'}"
            return bundle

        results = payload.get("result")
        item = None
        if isinstance(results, list) and results:
            item = results[0]
        elif isinstance(results, dict):
            item = results
        if not isinstance(item, dict):
            return _not_verified(bundle, "etherscan: empty result")

        name = str(item.get("ContractName") or "main")
        files = _etherscan_files(item.get("SourceCode") or "", name)
        if not files:
            return _not_verified(bundle, "etherscan: no source content")

        bundle.files = files
        bundle.ok = True
        bundle.status = "verified"
        bundle.match = "etherscan"
        bundle.compiler_version = str(item.get("CompilerVersion") or "")
        bundle.compiler = bundle.compiler_version
        if str(item.get("OptimizationUsed")) in ("0", "1"):
            bundle.optimizer = item["OptimizationUsed"] == "1"
        runs = str(item.get("Runs") or "")
        if runs.isdigit():
            try:
                bundle.optimizer_runs = int(runs)
            except (TypeError, ValueError):
                pass
        evm = item.get("EVMVersion")
        if isinstance(evm, str) and evm:
            bundle.evm_version = evm
        return bundle
