"""Acceptance bar: the full hunt runs on a TON model derived from source."""

from __future__ import annotations

from blackheart.hunt.orchestrator import HuntConfig, hunt
from blackheart.toolchain.enforce import self_test_record
from blackheart.ton.derive import derive_target
from blackheart.ton.func import scan_func

FUNC = '''\
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    int op = in_msg_body~load_uint(32);
    if (op == op::mint()) {
        set_data(begin_cell().store_coins(in_msg_body~load_coins()).end_cell());
    }
}
'''


def _derive(tmp_path):
    (tmp_path / "jetton.fc").write_text(FUNC, encoding="utf-8")

    def factory():
        target = derive_target(scan_func(str(tmp_path)))
        target.repository = "blackheart"
        return target

    return factory


def test_ton_hunt_certifies_a_lead_and_does_not_claim_independence(tmp_path):
    factory = _derive(tmp_path)
    result = hunt(factory(), HuntConfig(
        stages=("search", "certify", "verify"),
        certify_depth=2, certify_max_sequences=20_000, target_factory=factory,
    ), compatibility=self_test_record())
    data = result.to_dict()
    assert "ton:admin-only-mint" in {c["invariant_id"] for c in data["certified"]}

    verify = next(s for s in data["stages"] if s["stage"] == "verify")
    assert verify["ran"] and not verify["error"]
    assert "VERIFY_ERROR" not in verify["summary"]

    # No guarded control and no declared scope: a lead, never an independent proof.
    assert "NOT YET CONTROLLED" in data["verdict"]
    assert "INDEPENDENTLY_VERIFIED" not in data["verdict"]
