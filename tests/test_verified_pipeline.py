"""The verified-source pipeline must bind, model, and certify honestly."""

from __future__ import annotations

from blackheart.ingest.verified import build_verified_model
from blackheart.watch.source import SourceBundle

VULNERABLE = """
contract Vault {
    mapping(address => uint) balance;
    uint totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""

CLEAN = """
contract Vault {
    mapping(address => uint) balance;
    uint totalSupply;
    function deposit(uint amount) external { balance[msg.sender] += amount; totalSupply += amount; }
}
"""

UNMODELLED = """
contract Vault {
    function f() external { assembly { } }
}
"""


class FakeClient:
    def __init__(self, bundles):
        self.bundles = bundles

    def fetch(self, chain_id, address):
        bundle = self.bundles.get(address.lower())
        if bundle is not None:
            return bundle
        return SourceBundle(chain_id=chain_id, address=address.lower(),
                            status="not_verified", ok=False, error="not found")


def _bundle(address, source, *, status="verified"):
    return SourceBundle(
        chain_id=1,
        address=address.lower(),
        status=status,
        ok=status == "verified",
        files={"Vault.sol": source} if source is not None else {},
        compiler="solc",
        compiler_version="0.8.20",
        error="" if status == "verified" else "not found",
    )


def test_a_verified_deployment_becomes_a_certified_model():
    address = "0xAbCdEf01234567890123456789012345678901234"
    client = FakeClient({address.lower(): _bundle(address, VULNERABLE)})
    result = build_verified_model(1, address, client=client)
    assert result.status == "CERTIFIED"
    assert result.certified
    assert result.certificate["proven"]
    assert result.binding["address"] == address.lower()
    assert result.binding["source_fingerprint"]
    assert result.report is not None


def test_an_unverified_address_is_not_a_model():
    address = "0x0000000000000000000000000000000000000000"
    client = FakeClient({})
    result = build_verified_model(1, address, client=client)
    assert result.status == "NOT_VERIFIED"
    assert result.target is None
    assert result.certificate == {}
    assert result.to_dict()["status"] == "NOT_VERIFIED"


def test_a_verified_bundle_without_solidity_is_unmodelled():
    address = "0x1111111111111111111111111111111111111111"
    client = FakeClient({address.lower(): _bundle(address, None)})
    result = build_verified_model(1, address, client=client)
    assert result.status == "UNMODELLED"


def test_an_unreadable_contract_is_unmodelled_not_clean():
    address = "0x2222222222222222222222222222222222222222"
    client = FakeClient({address.lower(): _bundle(address, UNMODELLED)})
    result = build_verified_model(1, address, client=client)
    assert result.status == "UNMODELLED"


def test_a_clean_contract_reports_the_bound_not_safety():
    address = "0x3333333333333333333333333333333333333333"
    client = FakeClient({address.lower(): _bundle(address, CLEAN)})
    result = build_verified_model(1, address, client=client)
    assert result.status == "NO_VIOLATION"
    assert any("bound" in reason for reason in result.reasons)
    assert not result.certificate.get("proven")
