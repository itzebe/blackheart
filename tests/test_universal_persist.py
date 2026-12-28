"""The persistent layer: record integrity, version chaining, scope, transfer.

Every test here runs the real code path. The only injection is a *resolver*,
because whether a tool is installed is a property of the host, not of the code.
"""

from __future__ import annotations

import json
import tarfile
from dataclasses import replace
from pathlib import Path


from blackheart.universal import IngestBundle, ingest_bundle
from blackheart.universal.record import EngagementRecord, ScopeItem
from blackheart.universal.store import CapabilityStore
from blackheart.universal.transfer import export_store, import_store, verify_store

ROOT = Path(__file__).resolve().parents[1]
BUNDLES = ROOT / "tests" / "fixtures" / "universal_bundles"


def _raw(name: str = "evm_synthetic") -> dict:
    return json.loads((BUNDLES / f"{name}.json").read_text())


def _bundle(name: str = "evm_synthetic") -> IngestBundle:
    return IngestBundle.from_dict(_raw(name))


# -- the record's own integrity ----------------------------------------- #

def test_a_sealed_record_verifies_and_a_tampered_one_does_not():
    record = EngagementRecord(engagement_id="x", program="acme").seal()
    assert record.verify()
    tampered = replace(record, program="someone-else")
    assert not tampered.verify()


def test_a_record_survives_a_sorted_json_round_trip(tmp_path):
    """The store writes with ``sort_keys=True``; the digest must not notice."""
    record, _ = ingest_bundle(_bundle())
    path = tmp_path / "engagement.json"
    path.write_text(json.dumps(record.to_dict(), indent=2, sort_keys=True))
    back = EngagementRecord.from_dict(json.loads(path.read_text()))
    assert back.verify()
    assert back.digest == record.digest


def test_an_observation_time_is_not_content():
    """Re-reading the same policy must not change the content-addressed digest."""
    first = EngagementRecord(engagement_id="x", program="acme").seal()
    second = replace(first, created_at="2099-01-01T00:00:00+00:00").seal()
    assert first.digest == second.digest


def test_a_changed_policy_evolves_the_record_and_names_what_moved():
    record = EngagementRecord(engagement_id="x", program="acme").seal()
    evolved = record.evolve(program="acme-two")
    assert evolved.version == record.version + 1
    assert evolved.previous_digest == record.digest
    assert evolved.changes == ("program",)
    assert evolved.verify()
    assert evolved.digest != record.digest


def test_reingesting_a_changed_bundle_chains_to_the_previous_record():
    first, _ = ingest_bundle(_bundle())
    changed = _raw("evm_synthetic")
    # The programme keeps its identity; the *policy* moved (a function was excluded).
    changed["exclusions"] = list(changed.get("exclusions") or []) + ["Vault.claim"]
    second, _ = ingest_bundle(IngestBundle.from_dict(changed), previous=first)
    assert second.engagement_id == first.engagement_id
    assert second.version == first.version + 1
    assert second.previous_digest == first.digest
    assert "exclusions" in second.changes
    assert "Vault.claim" in second.exclusions


def test_reingesting_an_unchanged_bundle_keeps_the_same_digest():
    first, _ = ingest_bundle(_bundle())
    second, _ = ingest_bundle(_bundle(), previous=first)
    assert second.digest == first.digest
    assert second.version == first.version


def test_a_renamed_programme_is_a_different_engagement_not_a_new_version():
    first, _ = ingest_bundle(_bundle())
    renamed = _raw("evm_synthetic")
    renamed["program"] = f"{first.program} (rebranded)"
    second, _ = ingest_bundle(IngestBundle.from_dict(renamed), previous=first)
    assert second.engagement_id != first.engagement_id
    assert second.version == 1


# -- asset-level scope: contract *and* function -------------------------- #

def _runner():
    from blackheart.universal.run import UniversalRunner

    return UniversalRunner.__new__(UniversalRunner)


class _Record:
    def __init__(self, exclusions=(), scope=()):
        self.exclusions = tuple(exclusions)
        self.scope = tuple(scope)


def _research(*actions: str) -> dict:
    return {"violated": "Vault:ether:solvency:rewards",
            "pipeline": {"certificate": {"minimal_sequence": [
                {"action": a} for a in actions]}}}


def test_a_whole_contract_exclusion_applies_to_any_witness_there():
    asset, why = _runner()._excluded_asset(_research("Vault.fund"), _Record(("Vault",)))
    assert asset == "Vault" and "excluded by the programme" in why


def test_a_function_exclusion_applies_only_when_the_witness_calls_it():
    record = _Record(("Vault.claim",))
    used, why = _runner()._excluded_asset(
        _research("Vault.fund", "Vault.claim"), record)
    assert used == "Vault.claim" and "the witness calls it" in why
    unused, _ = _runner()._excluded_asset(_research("Vault.fund"), record)
    assert unused == ""


def test_an_out_of_scope_scope_item_is_an_exclusion_too():
    record = _Record(scope=(ScopeItem(asset="Vault", in_scope=False),))
    asset, _ = _runner()._excluded_asset(_research("Vault.fund"), record)
    assert asset == "Vault"


# -- store transfer ------------------------------------------------------ #

def _store_with_engagement(tmp_path: Path) -> Path:
    root = tmp_path / "store"
    record, _ = ingest_bundle(_bundle())
    engagement = root / "engagements" / record.engagement_id
    engagement.mkdir(parents=True)
    (engagement / "engagement.json").write_text(json.dumps(record.to_dict()))
    CapabilityStore(root).record_engagement(record.to_dict())
    return root


def test_verify_store_accepts_an_untampered_store(tmp_path):
    report = verify_store(_store_with_engagement(tmp_path))
    assert report["ok"], report["problems"]
    assert report["engagements"][0]["logged_versions"] >= 1


def test_verify_store_names_a_tampered_engagement(tmp_path):
    root = _store_with_engagement(tmp_path)
    path = next((root / "engagements").glob("*/engagement.json"))
    payload = json.loads(path.read_text())
    payload["program"] = "not-what-was-hashed"
    path.write_text(json.dumps(payload))
    report = verify_store(root)
    assert not report["ok"]
    assert any("does not match its body" in p for p in report["problems"])


def test_verify_store_refuses_an_empty_store(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    report = verify_store(empty)
    assert not report["ok"]
    assert any("no chain to verify" in p for p in report["problems"])


def test_export_then_import_restores_every_byte(tmp_path):
    root = _store_with_engagement(tmp_path)
    exported = export_store(root, tmp_path / "bundle.tar.gz")
    assert exported["manifest"]["verified"]
    restored = import_store(exported["archive"], tmp_path / "restored")
    assert restored["imported"], restored["reason"]
    original = {p.relative_to(root).as_posix(): p.read_bytes()
                for p in root.rglob("*") if p.is_file()}
    copied = {p.relative_to(tmp_path / "restored").as_posix(): p.read_bytes()
              for p in (tmp_path / "restored").rglob("*") if p.is_file()}
    assert copied == original


def test_import_refuses_an_archive_whose_pin_does_not_match(tmp_path):
    root = _store_with_engagement(tmp_path)
    exported = export_store(root, tmp_path / "bundle.tar.gz")
    refused = import_store(exported["archive"], tmp_path / "restored",
                           expected_sha256="0" * 64)
    assert not refused["imported"]
    assert "does not match the expected" in refused["reason"]
    assert not (tmp_path / "restored").exists()


def test_import_refuses_an_archive_whose_contents_were_edited(tmp_path):
    root = _store_with_engagement(tmp_path)
    exported = export_store(root, tmp_path / "bundle.tar.gz")
    # Re-pack the archive with one member's content changed but the manifest kept,
    # which is exactly what a hand-edited bundle looks like.
    source = tmp_path / "extract"
    source.mkdir()
    with tarfile.open(exported["archive"]) as archive:
        archive.extractall(source, filter="data")
    target = next(p for p in source.rglob("engagement.json"))
    payload = json.loads(target.read_text())
    payload["program"] = "edited-after-export"
    target.write_text(json.dumps(payload))
    tampered = tmp_path / "tampered.tar.gz"
    with tarfile.open(tampered, "w:gz") as archive:
        for path in source.rglob("*"):
            if path.is_file():
                archive.add(path, arcname=path.relative_to(source).as_posix())
    refused = import_store(tampered, tmp_path / "restored2")
    assert not refused["imported"]
    assert "manifest mismatch" in refused["reason"]


def test_import_names_the_tools_this_host_still_lacks(tmp_path):
    root = _store_with_engagement(tmp_path)
    (root / "tools").mkdir(exist_ok=True)
    (root / "tools" / "registry.json").write_text(json.dumps({
        "forge": {"status": "READY", "version": "1.10.1"},
        "definitely-not-installed": {"status": "READY", "version": "0.0.1"},
    }))
    exported = export_store(root, tmp_path / "bundle.tar.gz")
    restored = import_store(exported["archive"], tmp_path / "restored",
                            resolver=lambda name: (None if name.startswith(
                                "definitely") else "/usr/bin/" + name))
    assert restored["imported"]
    assert restored["missing_tools"] == ["definitely-not-installed"]
    assert "still need installing" in restored["reason"]


def test_import_refuses_an_archive_member_that_escapes_the_root(tmp_path):
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        member = tarfile.TarInfo("../escape.json")
        payload = b"{}"
        member.size = len(payload)
        import io

        handle.addfile(member, io.BytesIO(payload))
    refused = import_store(archive, tmp_path / "restored")
    assert not refused["imported"]
    assert "unsafe member" in refused["reason"]


def _store_confirmed(repo, record):
    """Write the state event a confirmed finding leaves in the store.

    ``repo.save`` re-applies the evidence gate, and a local fixture tree has no
    live deployment truth, so the event is written with the store's own hashes.
    The demotion path is what this test is about, not the confirmation gate.
    """
    from blackheart.integrity import chain_hash, content_hash

    payload = record.to_dict()
    payload["status"] = "CONFIRMED"
    seq, prev = repo._head()
    ch = content_hash(payload)
    repo._append({"type": "state", "id": record.finding_id, "content": payload,
                  "seq": seq, "prev": prev, "content_sha256": ch,
                  "chain_sha256": chain_hash(seq, prev, ch)})


def test_an_excluded_contract_demotes_the_finding_it_recorded(tmp_path):
    """A finding recorded before the scope decision must not stay CONFIRMED.

    The demotion used to write ``record.notes`` and read ``record.id``, neither of
    which a ``FindingRecord`` carries: on a real exclusion the loop raised instead
    of downgrading, leaving a permanent CONFIRMED record for an out-of-scope
    contract. The reason is now recorded in a field the record actually has.
    """
    from blackheart.findings import FindingRecord, FindingRepository, FindingVerdict
    from blackheart.universal.run import UniversalRunner

    repo = FindingRepository(tmp_path / "evidence" / "findings")
    _store_confirmed(repo, FindingRecord(
        finding_id="x", title="unbacked payout", target="local",
        component="Bank:conservation", status=FindingVerdict.CONFIRMED.value,
        evidence_ids=["ev-1"], verification_result="INDEPENDENTLY_VERIFIED",
        reviewer="reviewer-model"))
    assert repo.get("x").status == FindingVerdict.CONFIRMED.value

    demoted = UniversalRunner._demote_findings(tmp_path, "Bank")

    assert demoted == ["x"]
    saved = repo.get("x")
    assert saved.status == FindingVerdict.STRONGLY_SUPPORTED.value
    assert "Bank" in saved.remaining_uncertainty
    assert "excluded" in saved.remaining_uncertainty


def test_a_finding_outside_the_exclusion_is_left_alone(tmp_path):
    from blackheart.findings import FindingRecord, FindingRepository, FindingVerdict
    from blackheart.universal.run import UniversalRunner

    repo = FindingRepository(tmp_path / "evidence" / "findings")
    _store_confirmed(repo, FindingRecord(
        finding_id="y", title="other", target="local", component="Vault:solvency",
        status=FindingVerdict.CONFIRMED.value, evidence_ids=["ev-2"],
        verification_result="INDEPENDENTLY_VERIFIED", reviewer="reviewer-model"))

    assert UniversalRunner._demote_findings(tmp_path, "Bank") == []
    assert repo.get("y").status == FindingVerdict.CONFIRMED.value
