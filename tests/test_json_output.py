"""A report that carries a model value must still export.

An unknown callee's ``bytes32`` return is explored as an empty word and a full
one, so the model deliberately holds byte strings. ``json.dumps`` has no bytes
value, and the hunt exporter crashed *after* the search had done its work --
the worst moment to lose the answer.
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart.jsonio import json_default

FIXTURE = Path(__file__).parent / "fixtures" / "opaque_bytes"


def test_a_model_value_json_cannot_encode_renders_as_hex():
    payload = {"domain": (b"", bytes(32))}

    rendered = json.loads(json.dumps(payload, default=json_default))

    assert rendered == {"domain": ["0x", "0x" + "00" * 32]}


def test_the_model_actually_carries_a_byte_string():
    from blackheart.ingest.source_model import derive_model_target, source_authority

    with source_authority():
        model = derive_model_target(str(FIXTURE), contract="BlobVault")
    target = model.target.targets["BlobVault"]
    domains = [d for op in target._callables.values() for _key, d in op.opaque_domains]
    assert any(isinstance(v, bytes) for d in domains for v in d), domains


def test_the_hunt_export_survives_a_bytes_domain():
    from blackheart.hunt import hunt
    from blackheart.hunt.orchestrator import HuntConfig
    from blackheart.ingest.source_model import derive_model_target, source_authority

    with source_authority():
        model = derive_model_target(str(FIXTURE), contract="BlobVault")
        result = hunt(model.target, HuntConfig(
            certify_depth=2, certify_max_sequences=500))

    payload = json.loads(json.dumps(result.to_dict(), default=json_default))
    assert "model_coverage" in payload


def test_the_pipeline_export_survives_a_creation_binding():
    """The pipeline report carries a ``CreationBinding`` -- the child a creation
    deployed -- which ``json.dumps`` cannot encode.

    Measured on trust-ethos/ethos-smart-contracts@cb19ddf: `pipeline --source src
    --contract EthosMarket --protocol --json` died with "Object of type
    CreationBinding is not JSON serializable" AFTER the search had finished, and
    `--out` could not write the artifact either. Both go through `jsonio` now.
    """
    from blackheart.jsonio import dumps
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    fixture = Path(__file__).parent / "fixtures" / "factory_vault"
    result = run_source_pipeline(PipelineConfig(
        source_path=str(fixture), contract_name="FactoryVault", protocol=True,
        max_depth=2, certify_max_sequences=2000))
    payload = result.to_dict()

    # The payload really does carry a value json.dumps rejects, so the test is not
    # vacuous: without the sanitiser this raise is the defect.
    try:
        json.dumps(payload)
    except TypeError:
        pass
    else:  # pragma: no cover - the fixture stopped producing a creation binding
        raise AssertionError("payload no longer carries a non-JSON model value")

    rendered = json.loads(dumps(payload))
    assert rendered["status"] == result.status

    # And the emitter must use the sanitiser. Asserting only on the payload would
    # leave the CLI free to regress to json.dumps with the suite still green, which
    # is exactly what was measured: with the emit reverted the payload test passed.
    import inspect

    from blackheart import cli as cli_module

    source = inspect.getsource(cli_module.cmd_pipeline)
    assert "_jsonio.dumps(payload" in source
    assert "json.dumps(payload" not in source
