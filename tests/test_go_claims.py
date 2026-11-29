"""The Go claim model reaches arithmetic panics and unauthenticated handlers.

These are the two classes the past-bounty sweep showed were invisible: Fractal
FB-01/FB-04/FB-05 (divide-by-zero and uint128 panics in indexer code) and FB-02
(an unauthenticated admin endpoint). A fired claim is a lead; the guarded twin
must survive.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.interrogate import FALSIFIED, SURVIVED, interrogate

UNSAFE = """package swap

import "github.com/gin-gonic/gin"

func ProcessCommitFunctionSwap(rIn, rOut, out, fee uint64) uint64 {
	amountIn := rIn * out * 1000 / ((rOut - out) * (1000 - fee)) + 1
	return amountIn
}

func AdminHandler(c *gin.Context) {
	db.Save(c.Param("id"))
}

func Withdraw(bal uint128, amt uint128) uint128 {
	bal -= amt
	return bal
}
"""

SAFE = """package swap

import "github.com/gin-gonic/gin"

func ProcessCommitFunctionSwap(rIn, rOut, out, fee uint64) uint64 {
	if rOut == out {
		return 0
	}
	amountIn := rIn * out * 1000 / ((rOut - out) * (1000 - fee)) + 1
	return amountIn
}

func AdminHandler(c *gin.Context) {
	if !auth(c) {
		return
	}
	db.Save(c.Param("id"))
}

func Withdraw(bal uint128, amt uint128) uint128 {
	if bal < amt {
		return 0
	}
	bal -= amt
	return bal
}
"""


def _statuses(source: str, tmp_path: Path) -> dict[str, str]:
    root = tmp_path / ("safe" if source == SAFE else "unsafe")
    root.mkdir()
    (root / "swap.go").write_text(source, encoding="utf-8")
    verdicts, language, errors = interrogate(str(root), "go")
    assert language == "go"
    assert not errors, errors
    return {v.claim.key: v.status for v in verdicts}


def test_the_unsafe_go_surface_fires_the_three_new_claims(tmp_path: Path):
    statuses = _statuses(UNSAFE, tmp_path)
    assert statuses["divide-by-zero:ProcessCommitFunctionSwap"] == FALSIFIED
    assert statuses["uint-bound:Withdraw"] == FALSIFIED
    assert statuses["http-auth:AdminHandler"] == FALSIFIED


def test_the_guarded_go_twin_survives_every_new_claim(tmp_path: Path):
    statuses = _statuses(SAFE, tmp_path)
    assert statuses["divide-by-zero:ProcessCommitFunctionSwap"] == SURVIVED
    assert statuses["uint-bound:Withdraw"] == SURVIVED
    assert statuses["http-auth:AdminHandler"] == SURVIVED
