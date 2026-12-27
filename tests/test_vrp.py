"""Acceptance bar for the Google VRP layer: routing, exclusions, fail-closed."""

from __future__ import annotations

from blackheart import vrp
from blackheart.vrp import PROGRAMS, Routing, classify


def test_a_chrome_web_store_asset_routes_to_the_extensions_program() -> None:
    r = classify("https://chromewebstore.google.com/detail/abcdef")
    assert r.kind == "extensions"
    assert r.program_id == "chrome-extensions"


def test_an_android_package_routes_to_android() -> None:
    assert classify("com.google.android.gms").program_id == "android"


def test_a_googleapis_host_routes_to_cloud() -> None:
    assert classify("https://storage.googleapis.com/my-bucket").program_id == "google-cloud"


def test_a_google_repository_routes_to_oss() -> None:
    assert classify("github.com/google/boringssl").program_id == "google-oss"


def test_a_first_party_host_routes_to_alphabet() -> None:
    assert classify("https://www.google.com/account").program_id == "alphabet"


def test_an_excluded_host_is_refused_even_though_its_domain_matches() -> None:
    r = classify("https://support.google.com/faqs")
    assert r.program_id == "alphabet"
    assert r.authorized is False
    assert r.exclusions_matched


def test_an_unknown_asset_is_not_in_scope_and_names_no_program() -> None:
    r = classify("example.com")
    assert r.program_id is None
    assert r.authorized is False
    assert "not in scope" in r.reasons[-1]


def test_an_empty_asset_is_refused() -> None:
    r = classify("   ")
    assert r.program_id is None and r.authorized is False


def test_routing_is_never_authorized_without_a_verified_policy_snapshot() -> None:
    r = classify("github.com/google/boringssl")
    assert r.authorized is False
    assert any("not verified" in reason for reason in r.reasons)


def test_a_verified_snapshot_with_a_reference_authorises_the_program() -> None:
    r = classify(
        "github.com/google/boringssl",
        policy_verified=True,
        policy_reference="program_intel:google-oss:2026-12-27",
    )
    assert r.authorized is True
    assert r.evidence_required  # the program's proof bar travels with the decision


def test_a_verified_flag_without_a_reference_is_still_refused() -> None:
    assert classify("github.com/google/boringssl", policy_verified=True).authorized is False


def test_every_program_names_an_https_policy_and_a_proof_bar() -> None:
    for p in PROGRAMS:
        assert p.policy_url.startswith("https://"), p.id
        assert p.proof, p.id
        assert p.kinds and p.assets, p.id


def test_program_ids_are_unique_and_the_programs_are_listed() -> None:
    ids = [p.id for p in PROGRAMS]
    assert len(ids) == len(set(ids))
    assert {p.id for p in vrp.programs()} == set(ids)


def test_a_routing_serialises_without_losing_its_reasons() -> None:
    r = classify("com.google.android.gms")
    payload = r.to_dict()
    assert payload["program"] == "android"
    assert payload["authorized"] is False
    assert payload["reasons"]


# --- verified policy snapshots -------------------------------------------------

import hashlib
import json

import pytest

from blackheart.vrp import policy as policy_store


def test_every_program_names_its_own_policy_document() -> None:
    """Nine programs citing one URL is a claim, not a citation."""
    urls = [p.policy_url for p in vrp.programs()]
    assert all(u.startswith("https://") for u in urls)
    assert len(urls) == len(set(urls))


def test_a_typed_reference_with_no_snapshot_is_not_verification(tmp_path) -> None:
    ok, why = policy_store.verify_reference("chrome-vrp:deadbeef", store=tmp_path)
    assert not ok
    assert "no snapshot" in why


def test_a_stored_snapshot_verifies_and_tampering_with_it_fails(tmp_path) -> None:
    text = "Chrome rules: in scope; out of scope; reward; report; vulnerability"
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    payload = {"program": "chrome-vrp", "retrieved_at": "2026-01-01T00:00:00Z",
               "sha256": digest, "text": text, "substantive": True}
    (tmp_path / "chrome-vrp.json").write_text(json.dumps(payload), encoding="utf-8")

    ok, why = policy_store.verify_reference(f"chrome-vrp:{digest[:16]}", store=tmp_path)
    assert ok and "rule text present: yes" in why

    payload["text"] = text + " edited"
    (tmp_path / "chrome-vrp.json").write_text(json.dumps(payload), encoding="utf-8")
    ok2, why2 = policy_store.verify_reference(f"chrome-vrp:{digest[:16]}", store=tmp_path)
    assert not ok2 and "does not match its recorded digest" in why2


def test_a_frozen_snapshot_stays_verifiable_after_a_later_fetch(tmp_path) -> None:
    old = "old rules: in scope, reward, report"
    old_digest = hashlib.sha256(old.encode("utf-8")).hexdigest()
    (tmp_path / f"chrome-vrp-{old_digest[:16]}.json").write_text(
        json.dumps({"program": "chrome-vrp", "sha256": old_digest, "text": old}),
        encoding="utf-8")
    new = "the page changed"
    (tmp_path / "chrome-vrp.json").write_text(
        json.dumps({"program": "chrome-vrp", "sha256": hashlib.sha256(new.encode()).hexdigest(),
                    "text": new}), encoding="utf-8")

    ok, why = policy_store.verify_reference(f"chrome-vrp:{old_digest[:16]}", store=tmp_path)
    assert ok, why


def test_fetch_refuses_a_non_https_policy_url(tmp_path) -> None:
    with pytest.raises(ValueError):
        policy_store.fetch_policy("chrome-vrp", "http://example.com/rules", store=tmp_path)
