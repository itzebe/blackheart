"""Regression tests for the BLACKHEART engine core.

Runs with plain ``python3 -m pytest`` or ``python3 tests/test_engine.py``.
These exercise real code paths; nothing under test is mocked.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from blackheart import authz, attack_chains, findings, invariants, objectives  # noqa: E402


def _isolated():
    """Point the engine at a throwaway state root and return its path."""
    d = tempfile.mkdtemp(prefix="bh-test-")
    os.environ["BLACKHEART_HOME"] = d
    return d


def _program(name, **kw):
    p = authz.Program(name=name, **kw)
    authz.save_program(p)
    return p


# --- authorization gate (regression tests for the gate itself) --------------

def test_gate_blocks_unknown_asset():
    _isolated()
    p = _program("p1", active=True, safe_harbor=True,
                 researcher_eligible=True, payout_available=True)
    p.assets.append(authz.Asset("a.example", authz.UNKNOWN, "domain"))
    authz.save_program(p)
    d = authz.gate(authz.load_program("p1"), "a.example")
    assert d.allowed is False and d.classification == authz.UNKNOWN


def test_gate_allows_authorized_asset():
    _isolated()
    p = _program("p2", active=True, safe_harbor=True,
                 researcher_eligible=True, payout_available=True)
    p.assets.append(authz.Asset("ok.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p2"), "ok.example").allowed is True


def test_gate_blocks_passive_only_for_active():
    _isolated()
    p = _program("p3", active=True, safe_harbor=True,
                 researcher_eligible=True, payout_available=True)
    p.assets.append(authz.Asset("po.example", authz.PASSIVE_ONLY, "domain"))
    authz.save_program(p)
    prog = authz.load_program("p3")
    assert authz.gate(prog, "po.example", action="active").allowed is False
    assert authz.gate(prog, "po.example", action="passive").allowed is True


def test_gate_blocks_inactive_program():
    _isolated()
    p = _program("p4", active=False, safe_harbor=True,
                 researcher_eligible=True, payout_available=True)
    p.assets.append(authz.Asset("x.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p4"), "x.example").allowed is False


def test_gate_blocks_stale_verification():
    _isolated()
    p = _program("p5", active=True, safe_harbor=True, researcher_eligible=True,
                 payout_available=True, verified_at="2000-01-01")
    p.assets.append(authz.Asset("s.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p5"), "s.example").allowed is False


def test_gate_blocks_missing_eligibility():
    """Even an authorized asset is blocked if eligibility/payout is unconfirmed."""
    _isolated()
    p = _program("p6", active=True, safe_harbor=True)
    p.assets.append(authz.Asset("e.example", authz.AUTHORIZED, "domain"))
    authz.save_program(p)
    assert authz.gate(authz.load_program("p6"), "e.example").allowed is False


def test_gate_fails_closed_for_missing_program():
    _isolated()
    assert authz.load_program("does-not-exist") is None


def test_require_authorization_raises_when_blocked():
    _isolated()
    p = _program("p7", active=True, safe_harbor=True,
                 researcher_eligible=True, payout_available=True)
    p.assets.append(authz.Asset("u.example", authz.UNKNOWN, "domain"))
    authz.save_program(p)
    try:
        authz.require_authorization(authz.load_program("p7"), "u.example")
    except authz.AuthorizationError:
        return
    raise AssertionError("require_authorization should have raised")


def test_cli_gate_blocks_unknown_asset_exit_code():
    d = _isolated()
    env = dict(os.environ, BLACKHEART_HOME=d, PYTHONPATH=str(ROOT))
    subprocess.run([sys.executable, str(ROOT / "bin" / "blackheart"), "authz", "record", "cli-prog",
                    "--url", "https://example.test", "--active", "--safe-harbor",
                    "--eligible", "--payout"], env=env, check=True, capture_output=True, text=True)
    r = subprocess.run([sys.executable, str(ROOT / "bin" / "blackheart"),
                        "authz", "check", "cli-prog", "never-classified"],
                       env=env, capture_output=True, text=True)
    assert r.returncode != 0, r.stdout + r.stderr


# --- finding gates ----------------------------------------------------------

def test_finding_needs_all_gates_to_confirm():
    f = findings.Finding(id="F-1", title="t", asset="a")
    f.set_gate("reachability", True, "ev")
    findings.evaluate(f)
    assert f.classification == findings.NEEDS_MORE_EVIDENCE


def test_finding_confirmed_only_with_verifier():
    f = findings.Finding(id="F-2", title="t", asset="a")
    for key, _ in findings.GATES:
        f.set_gate(key, True, "ev")
    findings.evaluate(f)
    assert f.classification == findings.NEEDS_MORE_EVIDENCE, "no verifier yet"
    f.verified_by = "blackheart-verifier"
    findings.evaluate(f)
    assert f.classification == findings.CONFIRMED


# --- objectives and chains --------------------------------------------------

def test_objectives_are_structured():
    objs = objectives.generate("a lending protocol")
    assert objs, "expected objectives"
    for o in objs:
        d = o.to_dict()
        for field_name in ("attacker_capabilities", "preconditions", "assets_at_risk",
                           "entry_points", "trust_boundaries", "invariant",
                           "attack_sequence", "safe_environment"):
            assert field_name in d, field_name


def test_chains_are_ranked():
    chains = attack_chains.generate()
    assert chains
    pri = [c.priority() for c in chains]
    assert pri == sorted(pri, reverse=True), "chains must be ranked by priority"


# --- invariant engine -------------------------------------------------------

class _BuggyVault:
    def __init__(self):
        self._actors = ["a", "b"]
        self.bal = {a: 0 for a in self._actors}
        self.total = 0

    def actors(self):
        return list(self._actors)

    def operations(self):
        return ["donate", "withdraw"]

    def apply(self, op, actor):
        if op == "donate":
            self.total += 1
        elif op == "withdraw" and self.bal[actor] > 0:
            self.bal[actor] -= 1
            self.total -= 1
        return op

    def snapshot(self):
        return (dict(self.bal), self.total)

    def restore(self, s):
        self.bal, self.total = s


def test_invariant_engine_finds_minimises_and_reproduces():
    inv = invariants.Invariant(
        "consistency", "total equals sum of balances",
        lambda m: None if m.total == sum(m.bal.values())
        else f"total={m.total} sum={sum(m.bal.values())}",
    )
    h = invariants.StatefulHarness(_BuggyVault(), [inv], seed=1337)
    v = h.run(runs=200, steps=6)
    assert v is not None, "harness should find the violation"
    assert v.seed == 1337
    assert v.minimized and len(v.minimized) <= len(v.sequence)
    assert h.reproduce(v.minimized) is not None, "minimised sequence must reproduce"
    assert "def test" in h.regression_test(v)


def test_invariant_engine_reports_clean_run_honestly():
    inv = invariants.Invariant("always-true", "holds", lambda m: None)
    h = invariants.StatefulHarness(_BuggyVault(), [inv], seed=1)
    assert h.run(runs=20, steps=4) is None


if __name__ == "__main__":
    failures = 0
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {t.__name__}: {e!r}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
