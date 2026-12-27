"""A JSON-RPC client with no dependencies, and no power to change anything.

Every method here is read-only: ``getAccountInfo``, ``getLatestBlockhash`` and
``simulateTransaction``. There is no ``sendTransaction`` in this module and
there must never be one -- a probe observes a chain, it does not touch it.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from ..noise import paced

DEFAULT_TIMEOUT = 40


class SvmRpcError(RuntimeError):
    """The endpoint could not answer."""


@dataclass
class SvmRpc:
    url: str
    timeout: int = DEFAULT_TIMEOUT

    def call(self, method: str, params: list) -> dict:
        if method in {"sendTransaction", "sendRawTransaction"}:
            raise SvmRpcError("refusing to send a transaction: probes are read-only")
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                           "params": params}).encode()
        request = urllib.request.Request(
            self.url, data=body, headers={"Content-Type": "application/json"})
        host = urllib.parse.urlparse(self.url).netloc or self.url
        try:
            with paced(host), urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise SvmRpcError(f"{self.url}: {exc}") from exc
        if "error" in payload:
            raise SvmRpcError(f"{method}: {payload['error']}")
        return payload.get("result", {})

    def account(self, pubkey: str) -> dict | None:
        value = self.call("getAccountInfo", [pubkey, {"encoding": "base64"}]).get("value")
        return value

    def account_bytes(self, pubkey: str) -> bytes:
        import base64

        value = self.account(pubkey)
        if not value:
            raise SvmRpcError(f"{pubkey}: no such account")
        return base64.b64decode(value["data"][0])

    def blockhash(self) -> str:
        return self.call("getLatestBlockhash", [{"commitment": "confirmed"}])[
            "value"]["blockhash"]

    def simulate(self, transaction: bytes, *, sig_verify: bool = False) -> dict:
        from .wire import b58encode

        result = self.call("simulateTransaction", [
            b58encode(transaction),
            {"encoding": "base58", "sigVerify": sig_verify,
             "replaceRecentBlockhash": True, "commitment": "confirmed"},
        ])
        return result.get("value", {})
