"""value_lead: an unprivileged actor receives native ETH it did not put in (real EVM)."""

from blackheart.evmworld import Account, World
from blackheart.probe import SUCCESS, UNPRIVILEGED, probe_world

_ADDR = 0xD00D
_OTHER = 0xBEEF
_DRAIN = bytes([0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x47, 0x33, 0x5A, 0xF1, 0x00])
_PAY_OTHER = (bytes([0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x47, 0x73])
              + _OTHER.to_bytes(20, "big") + bytes([0x5A, 0xF1, 0x00]))


def test_value_lead_true_when_caller_drains_contract_eth():
    w = World({_ADDR: Account(code=_DRAIN, balance=5)})
    r = probe_world(w, _ADDR, "0x00000000", sender=UNPRIVILEGED)
    assert r.outcome == SUCCESS and r.value_lead is True


def test_value_lead_false_when_contract_pays_someone_else():
    w = World({_ADDR: Account(code=_PAY_OTHER, balance=5)})
    r = probe_world(w, _ADDR, "0x00000000", sender=UNPRIVILEGED)
    assert r.outcome == SUCCESS and r.value_lead is False


def test_value_lead_false_on_noop():
    w = World({_ADDR: Account(code=bytes([0x00]), balance=5)})
    r = probe_world(w, _ADDR, "0x00000000", sender=UNPRIVILEGED)
    assert r.outcome == SUCCESS and r.value_lead is False
