"""Acceptance bar for the Google VRP layer: routing, exclusions, fail-closed."""

from __future__ import annotations

import hashlib
import json

import pytest

from blackheart import vrp
from blackheart.vrp import PROGRAMS, classify
from blackheart.vrp import policy as policy_store


def test_a_chrome_web_store_asset_routes_to_the_extensions_program() -> None:
    r = classify("https://chromewebstore.google.com/detail/abcdef")
    assert r.kind == "extensions"
    assert r.program_id == "chrome-extensions"


def test_an_android_package_routes_to_android() -> None:
    assert classify("com.google.android.gms").program_id == "android"


def test_a_googleapis_host_routes_to_cloud() -> None:
    assert classify("https://storage.googleapis.com/my-bucket").program_id == "google-cloud"


def test_the_gemini_api_host_routes_to_the_ai_program() -> None:
    """AI Studio is a Standard-tier product of the AI VRP, and this is its API host.

    Routing it to ``google-cloud`` sent an operator at the wrong program's scope,
    exclusions and reward table.
    """
    r = classify("https://generativelanguage.googleapis.com/v1beta/models")
    assert r.kind == "ai"
    assert r.program_id == "ai-vrp"


def test_vertex_ai_stays_with_the_cloud_program() -> None:
    """The AI VRP excludes Vertex AI and other Cloud products in its own words."""
    r = classify("us-central1-aiplatform.googleapis.com")
    assert r.kind == "cloud"
    assert r.program_id == "google-cloud"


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

#: A rules document a person could read: enough prose to be one, prose-dominated
#: rather than markup, and carrying the vocabulary a rule uses.
_RULES_DOCUMENT = "<html><body>\n" + "\n".join(
    "<p>Any vulnerability in scope for this program must be reported through the "
    "official form. Out of scope are issues that require a compromised device, and "
    "a report without a reproduction is closed as informational. Reward amounts "
    "depend on impact and are decided by the panel.</p>" for _ in range(6)
) + "\n</body></html>"

#: The shape all nine official Google VRP pages had when measured: a title, a
#: meta description that says "in scope" and "reward", and no rule text at all.
_RENDERED_SHELL = (
    '<!doctype html><html lang="en-US"><head>'
    "<title>AI Vulnerability Reward Program Rules | Google Bug Hunters</title>"
    '<meta name="description" content="Get an overview of the rules governing the '
    "Google VRP and related programs, including what\u2019s in scope and potential "
    'reward amounts." />'
    '<base href="/" /><script>window.dataLayer=[];function gtag(){}</script>'
    "</head><body><app-root></app-root></body></html>"
)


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
    text = _RULES_DOCUMENT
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


# --- an integrity proof is not a readability proof ------------------------------


def test_a_client_rendered_shell_does_not_claim_readable_rules() -> None:
    """The meta description says "in scope" and "reward"; no rule is in the page.

    Measured 2027-01-02: all nine official Google VRP pages fetch as this shape,
    and judging the raw bytes reported eight of them as carrying rule text.
    """
    snapshot = policy_store.PolicySnapshot(
        program="ai-vrp", policy_url="https://example.com/rules",
        final_url="https://example.com/rules", retrieved_at="2026-01-01T00:00:00Z",
        status=200, sha256="0" * 64, size=len(_RENDERED_SHELL), text=_RENDERED_SHELL)

    assert snapshot.substantive is False
    assert snapshot.visible_text == "AI Vulnerability Reward Program Rules | Google Bug Hunters"


def test_a_rules_document_a_person_could_read_is_substantive() -> None:
    assert policy_store.is_substantive(_RULES_DOCUMENT)


def test_rule_words_inside_markup_do_not_make_a_document_readable() -> None:
    """Markers in a script or a comment are not prose a reader can read."""
    padded = (
        "<html><head><title>Rules</title><script>"
        + "in scope out of scope reward report vulnerability " * 80
        + "</script><!-- in scope out of scope reward report vulnerability "
        + "vulnerability " * 200 + "--></head><body></body></html>"
    )
    assert policy_store.is_substantive(padded) is False


def test_a_stored_flag_cannot_certify_readable_rules_over_a_shell(tmp_path) -> None:
    """A snapshot written before this check was honest still has to be judged.

    ``verify_reference`` recomputes readability from the stored text, so a
    ``substantive: true`` written by an older build (or by hand) cannot make a
    routing claim a policy was read when the page carries no rule.
    """
    digest = hashlib.sha256(_RENDERED_SHELL.encode("utf-8")).hexdigest()
    (tmp_path / "ai-vrp.json").write_text(json.dumps({
        "program": "ai-vrp", "retrieved_at": "2026-01-01T00:00:00Z",
        "sha256": digest, "text": _RENDERED_SHELL, "substantive": True,
    }), encoding="utf-8")

    ok, why = policy_store.verify_reference(f"ai-vrp:{digest[:16]}", store=tmp_path)
    assert ok, why
    assert "rule text present: yes" not in why
    assert "rule text present: no" in why
    assert "read the rules in a browser" in why


def test_an_unreadable_snapshot_still_verifies_its_integrity(tmp_path) -> None:
    """Integrity and readability are separate answers, and neither fakes the other."""
    digest = hashlib.sha256(_RENDERED_SHELL.encode("utf-8")).hexdigest()
    (tmp_path / "ai-vrp.json").write_text(json.dumps({
        "program": "ai-vrp", "retrieved_at": "2026-01-01T00:00:00Z",
        "sha256": digest, "text": _RENDERED_SHELL,
    }), encoding="utf-8")

    ok, why = policy_store.verify_reference(f"ai-vrp:{digest[:16]}", store=tmp_path)
    assert ok and "ai-vrp.json" in why
    assert "rule text present: no" in why

    (tmp_path / "ai-vrp.json").write_text(json.dumps({
        "program": "ai-vrp", "sha256": digest, "text": _RENDERED_SHELL + " edited",
    }), encoding="utf-8")
    ok2, why2 = policy_store.verify_reference(f"ai-vrp:{digest[:16]}", store=tmp_path)
    assert not ok2 and "does not match its recorded digest" in why2


# --- a rendered reading is what makes a client-rendered policy usable ----------


class _FakeResponse:
    status = 200

    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self, _n: int = -1) -> bytes:
        return self._body

    def geturl(self) -> str:
        return "https://bughunters.google.com/about/rules/google-friends/ai-vulnerability-reward-program-rules"

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_exc: object) -> bool:
        return False


def _rendered_rules() -> str:
    """The prose a browser reads from the AI VRP page, as visible text."""
    return policy_store.visible_text(_RULES_DOCUMENT)


def test_a_rendered_reading_makes_a_shell_readable() -> None:
    """The fetch is a shell; the reading through a browser is the policy."""
    snapshot = policy_store.PolicySnapshot(
        program="ai-vrp", policy_url="https://example.com/rules",
        final_url="https://example.com/rules", retrieved_at="2026-01-01T00:00:00Z",
        status=200, sha256="0" * 64, size=len(_RENDERED_SHELL), text=_RENDERED_SHELL,
        rendered_text=_rendered_rules(), render_detail="rendered 1 bytes of DOM")

    assert snapshot.rendered is True
    assert snapshot.substantive is True
    assert "in scope" in snapshot.visible_text


def test_the_rendered_reading_travels_with_the_stored_snapshot(tmp_path) -> None:
    """A verification that cannot see the reading reports readable rules as unreadable."""
    snapshot = policy_store.PolicySnapshot(
        program="ai-vrp", policy_url="https://example.com/rules",
        final_url="https://example.com/rules", retrieved_at="2026-01-01T00:00:00Z",
        status=200, sha256=hashlib.sha256(_RENDERED_SHELL.encode()).hexdigest(),
        size=len(_RENDERED_SHELL), text=_RENDERED_SHELL,
        rendered_text=_rendered_rules(), render_detail="rendered")

    dumped = snapshot.to_dict()
    assert dumped["rendered_text"] == _rendered_rules()

    (tmp_path / "ai-vrp.json").write_text(json.dumps(dumped), encoding="utf-8")
    ok, why = policy_store.verify_reference(
        f"ai-vrp:{snapshot.sha256[:16]}", store=tmp_path)
    assert ok and "rule text present: yes" in why


def test_fetch_renders_only_when_the_fetch_is_a_shell(monkeypatch, tmp_path) -> None:
    calls: list[str] = []

    def _dump(url: str, **_kw: object) -> tuple[str, str]:
        calls.append(url)
        return _RULES_DOCUMENT, "rendered"

    monkeypatch.setattr("blackheart.web.js_runtime.dump_dom", _dump)
    monkeypatch.setattr(policy_store.urllib.request, "urlopen",
                        lambda *_a, **_kw: _FakeResponse(_RENDERED_SHELL.encode()))

    shell = policy_store.fetch_policy("ai-vrp", "https://example.com/rules",
                                      store=tmp_path, render=True)
    assert calls == ["https://bughunters.google.com/about/rules/google-friends/ai-vulnerability-reward-program-rules"]
    assert shell.substantive is True and shell.rendered is True

    # A page that already carries readable rules is not rendered again.
    calls.clear()
    monkeypatch.setattr(policy_store.urllib.request, "urlopen",
                        lambda *_a, **_kw: _FakeResponse(_RULES_DOCUMENT.encode()))
    plain = policy_store.fetch_policy("ai-vrp", "https://example.com/rules",
                                      store=tmp_path, render=True)
    assert calls == [] and plain.substantive is True and plain.rendered is False


def test_a_render_that_cannot_run_is_recorded_not_silent(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr("blackheart.web.js_runtime.dump_dom",
                        lambda *_a, **_kw: ("", "no browser to render the page: none"))
    monkeypatch.setattr(policy_store.urllib.request, "urlopen",
                        lambda *_a, **_kw: _FakeResponse(_RENDERED_SHELL.encode()))

    snapshot = policy_store.fetch_policy("ai-vrp", "https://example.com/rules",
                                         store=tmp_path, render=True)
    assert snapshot.substantive is False
    assert "no browser" in snapshot.render_detail


def test_dump_dom_refuses_without_a_browser(monkeypatch) -> None:
    from blackheart.web import js_runtime

    monkeypatch.setattr(js_runtime, "chromium_ready", lambda *_a, **_kw: (False, "absent"))
    dom, why = js_runtime.dump_dom("https://example.com")
    assert dom == "" and "no browser to render the page" in why
