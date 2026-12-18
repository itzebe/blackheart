"""A client binary's deployment truth is the identity of the artifact that ran.

A CLI has no chain and no address, so the contract-shaped binding cannot describe
it. The gate must still be able to say the tested software *is* the published
release -- and must still fail closed on a local path, an unhashed archive, or a
claim that the behaviour was observed somewhere else.
"""

from __future__ import annotations

from blackheart.ingest.truth import validate_deployment_truth

SHA_A = "09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e"
SHA_B = "2b97bfda7384af0f6015b4dbe90e5179e85d875e0f074d83b29a38c62ac11bba"
COMMIT = "2f28d66fec4786d7e0fe6e549407932b73435b81"


def _record(**over) -> dict:
    base = {
        "kind": "release-artifact",
        "status": "ARTIFACT_VERIFIED",
        "artifact_url": "https://github.com/cli/cli/releases/download/v2.108.0/gh.tgz",
        "artifact_sha256": SHA_A,
        "binary_sha256": SHA_B,
        "version": "2.108.0",
        "tag": "v2.108.0",
        "commit": COMMIT,
        "observed_on_artifact": True,
        "observed": "the enterprise token reached a Link-named second origin",
    }
    base.update(over)
    return base


def test_a_published_artifact_with_its_hashes_and_source_revision_is_accepted():
    ok, reason = validate_deployment_truth(_record())
    assert ok, reason
    assert "2.108.0" in reason and "not a reproducible build" in reason


def test_a_local_path_is_not_a_published_release():
    ok, reason = validate_deployment_truth(_record(artifact_url="file:///tmp/gh.tgz"))
    assert not ok and "not https" in reason


def test_an_archive_without_a_recorded_hash_fails_closed():
    ok, reason = validate_deployment_truth(_record(artifact_sha256=""))
    assert not ok and "artifact_sha256" in reason


def test_the_executable_that_ran_must_be_hashed_too():
    ok, reason = validate_deployment_truth(_record(binary_sha256="deadbeef"))
    assert not ok and "binary_sha256" in reason


def test_a_release_that_names_no_source_revision_fails_closed():
    ok, reason = validate_deployment_truth(_record(commit=""))
    assert not ok and "source commit" in reason


def test_a_behaviour_observed_elsewhere_is_not_this_artifact():
    ok, reason = validate_deployment_truth(_record(observed_on_artifact=False))
    assert not ok and "not observed on the published artifact" in reason


def test_a_record_that_does_not_say_what_was_observed_fails_closed():
    ok, reason = validate_deployment_truth(_record(observed=""))
    assert not ok and "does not say what was observed" in reason


def test_an_unrecognised_artifact_status_fails_closed():
    ok, reason = validate_deployment_truth(_record(status="SOURCE_VERIFIED"))
    assert not ok and "ARTIFACT_VERIFIED" in reason


def test_a_contract_record_still_takes_the_contract_path():
    # No ``kind``: the old validator, which demands an address and a chain.
    ok, reason = validate_deployment_truth({"status": "SOURCE_VERIFIED",
                                            "chain_id": 1, "source_bound": True})
    assert not ok and "no address" in reason
