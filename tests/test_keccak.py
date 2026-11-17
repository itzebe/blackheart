"""Keccak-256 correctness and selector derivation (stdlib-only implementation).

The whole point of :mod:`blackheart.statespace.runtime.keccak` is that the
package has no crypto dependency, so a wrong hash would silently mis-decode every
custom error. These tests pin the implementation to the published Keccak-256 test
vectors and to selectors that are independently verifiable (a selector is the
first four bytes of the keccak of the signature).
"""

from __future__ import annotations

import pytest

from blackheart.statespace.runtime.keccak import keccak256, selector


# Published Keccak-256 vectors (Ethereum's hash, NOT NIST SHA3-256).
_VECTORS = (
    (b"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
    (b"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
    (b"testing", "5f16f4c7f149ac4f9510d9cf8cf384038ad348b3bcdc01915f95de12df9d1b02"),
    (b"hello", "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8"),
)


@pytest.mark.parametrize("data,digest", _VECTORS)
def test_keccak256_vectors(data: bytes, digest: str) -> None:
    assert keccak256(data).hex() == digest


def test_keccak256_is_not_sha3() -> None:
    # The classic trap: NIST SHA3-256 of b"" differs from Keccak-256. If someone
    # swaps in hashlib.sha3_256, this test fails.
    import hashlib
    assert keccak256(b"").hex() != hashlib.sha3_256(b"").hexdigest()


def test_selector_known_functions() -> None:
    # ERC-20 transfer and approval selectors are canonical.
    assert selector("transfer(address,uint256)") == "0xa9059cbb"
    assert selector("approve(address,uint256)") == "0x095ea7b3"
    assert selector("balanceOf(address)") == "0x70a08231"


def test_selector_sol_fraxs_custom_errors() -> None:
    # Selectors for the live frxETH V2 errors, cross-checked against `cast sig`.
    assert selector("NotTimelockOrOperator()") == "0x559bf54c"
    assert selector("NotAllowedLiquidator()") == "0xaca8b572"
    assert selector("InsufficientEth(uint120,uint120)") == "0x4332a042"
    assert selector("ExceedsMaxFrxEthPerNFT()") == "0x8839da5b"


def test_selector_length_and_prefix() -> None:
    s = selector("DepositFinalized(address,bytes,uint256,uint96)")
    assert s.startswith("0x")
    assert len(s) == 10
    assert s == "0x1f93dcd6"
