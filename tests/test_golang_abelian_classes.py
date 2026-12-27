"""Acceptance bar for the Go deserialization / verification rule family.

These rules encode classes found on a real post-quantum node (Abelian):

* a length decoded from the wire handed straight to ``make`` -- the shape that
  panics with ``makeslice: len out of range`` or forces a multi-GB allocation;
* a parser that selects a layout by the input length with no type tag, so two
  layouts that share a length are ambiguous;
* a discarded deserialization error, so a malformed blob is used as if it parsed;
* a discarded signature/proof verification, so an invalid input is accepted.

Each rule must fire on the vulnerable function and stay silent on its guarded
twin. A flag is a lead, never a finding.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.ingest import evaluate_go, ingest_go


VULNERABLE = '''package fixture

import "bytes"

func deserializeVulnerable(b []byte) ([]int, error) {
	r := bytes.NewReader(b)
	count, err := ReadVarInt(r)
	if err != nil {
		return nil, err
	}
	items := make([]int, count)
	return items, nil
}

func dispatchVulnerable(b []byte) ([]byte, error) {
	n := len(b)
	if n == TxoSDNSerializeSize() {
		return deserializeSDN(b)
	} else if n == TxoRCTSerializeSize() {
		return deserializeRCT(b)
	}
	return nil, nil
}

func ignoredErrorVulnerable(b []byte) {
	txo, _ := DeserializeTxo(b)
	_ = txo
}

func uncheckedVerifyVulnerable(sig, msg, pk []byte) {
	_ = VerifySignature(pk, msg, sig)
}
'''


GUARDED = '''package fixture

import "bytes"

func deserializeGuarded(b []byte) ([]int, error) {
	r := bytes.NewReader(b)
	count, err := ReadVarInt(r)
	if err != nil {
		return nil, err
	}
	if count > MaxAllowedSliceLen {
		return nil, ErrTooLarge
	}
	items := make([]int, count)
	return items, nil
}

func dispatchGuarded(b []byte) ([]byte, error) {
	r := bytes.NewReader(b)
	tag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	n := len(b)
	if n == TxoSDNSerializeSize() {
		return deserializeByTag(tag, b)
	} else if n == TxoRCTSerializeSize() {
		return deserializeByTag(tag, b)
	}
	return nil, nil
}

func checkedErrorGuarded(b []byte) error {
	txo, err := DeserializeTxo(b)
	if err != nil {
		return err
	}
	_ = txo
	return nil
}

func checkedVerifyGuarded(sig, msg, pk []byte) error {
	if !VerifySignature(pk, msg, sig) {
		return ErrBadSignature
	}
	return nil
}
'''


def _report(tmp_path: Path):
    (tmp_path / "go.mod").write_text("module example.com/abelian\n\ngo 1.23\n", encoding="utf-8")
    (tmp_path / "vulnerable.go").write_text(VULNERABLE, encoding="utf-8")
    (tmp_path / "guarded.go").write_text(GUARDED, encoding="utf-8")
    return ingest_go(tmp_path)


def _fired_by_rule(report) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for flag in evaluate_go(report):
        out.setdefault(flag.rule, set()).add(flag.function)
    return out


def test_each_rule_fires_on_its_vulnerable_function_and_not_the_guarded_twin(tmp_path):
    fired = _fired_by_rule(_report(tmp_path))
    cases = {
        "go-unbounded-varint-make": ("deserializeVulnerable", "deserializeGuarded"),
        "go-length-dispatched-deserialize": ("dispatchVulnerable", "dispatchGuarded"),
        "go-ignored-deserialize-error": ("ignoredErrorVulnerable", "checkedErrorGuarded"),
        "go-unchecked-verify-return": ("uncheckedVerifyVulnerable", "checkedVerifyGuarded"),
    }
    for rule, (vuln, guarded) in cases.items():
        names = fired.get(rule, set())
        assert vuln in names, f"{rule} did not fire on {vuln} (fired: {sorted(names)})"
        assert guarded not in names, f"{rule} wrongly fired on {guarded}"


def test_the_rules_are_category_linked_and_known():
    from blackheart.ingest.golang_flags import GO_RULES
    from blackheart.objectives import _OBJECTIVE_CATALOG

    names = {r.name for r in GO_RULES}
    for rule in (
        "go-unbounded-varint-make",
        "go-length-dispatched-deserialize",
        "go-ignored-deserialize-error",
        "go-unchecked-verify-return",
    ):
        assert rule in names
    assert {r.category for r in GO_RULES} <= set(_OBJECTIVE_CATALOG)


_ABELIAN = Path("/workspace/targets/abelian/pqringctx")


def test_scanner_recovers_a_body_after_an_interface_return_type(tmp_path):
    """A return type with ``interface{}`` must not be mistaken for the body."""
    src = '''package fixture

func dispatchVulnerable(b []byte) (interface{}, error) {
	n := len(b)
	if n == TxoSDNSerializeSize() {
		return deserializeSDN(b)
	}
	return nil, nil
}
'''
    (tmp_path / "go.mod").write_text("module example.com/abelian\n\ngo 1.23\n", encoding="utf-8")
    (tmp_path / "v.go").write_text(src, encoding="utf-8")
    report = ingest_go(tmp_path)
    fn = next(f for f in report.functions if f.name == "dispatchVulnerable")
    assert fn.body.strip(), "the body after an interface{} return type was not recovered"
    assert "go-length-dispatched-deserialize" in {f.rule for f in evaluate_go(report)}


@pytest.mark.skipif(not _ABELIAN.exists(), reason="Abelian source not present")
def test_unbounded_varint_make_fires_on_the_real_pqringctx_deserializer():
    """The rule reproduces the H1 class on the real library it was derived from."""
    fired = {f.function for f in evaluate_go(ingest_go(_ABELIAN))
             if f.rule == "go-unbounded-varint-make"}
    assert "DeserializeTrTxWitness" in fired
