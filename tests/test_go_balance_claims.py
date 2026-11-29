"""Balance-field overflow/underflow claims, with guarded twins.

FB-04 and FB-05 are decimal/uint128 balance panics the narrow-cast claim did not
reach. A claim must fire on the unguarded field and survive when the *same*
field is bounded; a guard on a sibling field is not a guard.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.interrogate import FALSIFIED, SURVIVED, interrogate

UNGUARDED_ADD = """package swap

type Balance struct {
        ReadyToWithdrawAmount uint128.Decimal
}

func (g *Indexer) ProcessInscribeWithdraw(b *Balance, amt uint128.Decimal) {
        b.ReadyToWithdrawAmount = b.ReadyToWithdrawAmount.Add(amt)
}
"""

GUARDED_ADD = """package swap

func (g *Indexer) ProcessInscribeWithdraw(b *Balance, amt uint128.Decimal) {
        if b.ReadyToWithdrawAmount.Cmp(max) > 0 {
                return
        }
        b.ReadyToWithdrawAmount = b.ReadyToWithdrawAmount.Add(amt)
}
"""

SIBLING_GUARD = """package swap

func (g *Indexer) ProcessCommitFunctionDecreaseApproval(b *Balance, amt uint128.Decimal) {
        if b.SwapAccountBalance.Cmp(amt) < 0 {
                return
        }
        b.SwapAccountBalance = b.SwapAccountBalance.Sub(amt)
        b.SwapAccountBalanceSafe = b.SwapAccountBalanceSafe.Sub(amt)
}
"""

ADMIN = """package api

import "github.com/gin-gonic/gin"

var brc20Enable bool

func SetAdminFlag(ctx *gin.Context) {
        key := ctx.Param("key")
        brc20Enable = (key == "brc20")
}
"""

READ = """package api

import "github.com/gin-gonic/gin"

func GetThing(ctx *gin.Context) {
        endHeight, err := strconv.Atoi(ctx.Query("end"))
        if err != nil {
                return
        }
        endHeight = endHeight + 1
        _ = endHeight
}
"""


def _verdicts(src: str, tmp_path: Path):
    (tmp_path / "main.go").write_text(src)
    verdicts, _, _ = interrogate(str(tmp_path), language="go")
    return verdicts


def _statuses(src: str, tmp_path: Path) -> dict[str, str]:
    return {v.claim.key: v.status for v in _verdicts(src, tmp_path)}


def test_an_unguarded_addition_is_falsified(tmp_path: Path):
    key = "addition-overflow:Indexer.ProcessInscribeWithdraw"
    assert _statuses(UNGUARDED_ADD, tmp_path)[key] == FALSIFIED


def test_a_same_field_bound_survives(tmp_path: Path):
    key = "addition-overflow:Indexer.ProcessInscribeWithdraw"
    assert _statuses(GUARDED_ADD, tmp_path)[key] == SURVIVED


def test_a_guard_on_a_sibling_field_does_not_clear_the_safe_field(tmp_path: Path):
    verdicts = _verdicts(SIBLING_GUARD, tmp_path)
    sub = next(v for v in verdicts
               if v.claim.key ==
               "subtraction-underflow:Indexer.ProcessCommitFunctionDecreaseApproval")
    assert sub.status == FALSIFIED
    assert "SwapAccountBalanceSafe" in sub.evidence


def test_a_direct_global_write_is_an_unauthenticated_handler(tmp_path: Path):
    assert _statuses(ADMIN, tmp_path)["http-auth:SetAdminFlag"] == FALSIFIED


def test_a_local_reassignment_is_not_a_state_write(tmp_path: Path):
    assert _statuses(READ, tmp_path)["http-auth:GetThing"] == SURVIVED
