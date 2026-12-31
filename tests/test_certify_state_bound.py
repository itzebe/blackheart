"""A search that runs out of memory is not a bound -- it is no verdict at all.

The state-dedup certifier keeps a deep copy of every new state, so a composed
target with a wide alphabet grows the frontier until the host kills the process
(measured on the live Twyne tree, where the whole-tree pipeline restarted the
runtime). The sequence budget does not bound it: 128 226 states were reached
before 1 000 000 sequences on a three-contract fixture. The run now carries a
state bound, and reaching it is a truncation with its reason named.
"""

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source, tree_registry
from blackheart.pipeline import PipelineConfig, _conditioned_certify_config

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "reserve_claim"
ROOTS = ("VulnerableClaimVault", "DerivedGuardedVault", "MidBodyClaimVault")


def _target():
    text = (FIXTURE / "ReserveClaim.sol").read_text(encoding="utf-8")
    registry = tree_registry(scan_source(text, "ReserveClaim.sol"))
    target, _ = build_protocol(registry, infer_links=True, roots=ROOTS)
    return target


def test_a_wide_state_space_is_bounded_with_its_reason():
    cert = certify(_target(), CertifyConfig(
        max_depth=4, max_sequences=1_000_000, max_states=15,
        price_findings=False))
    assert cert.states_reached == 15
    assert cert.truncated_reason.startswith("state bound 15 reached")
    assert cert.exhaustive is False


def test_the_bound_is_opt_in_and_a_direct_caller_is_unchanged():
    cert = certify(_target(), CertifyConfig(
        max_depth=4, max_sequences=1_000_000, price_findings=False))
    assert CertifyConfig().max_states == 0
    assert cert.states_reached > 15
    assert "state bound" not in (cert.truncated_reason or "")


def test_the_pipeline_passes_a_state_bound_to_the_certifier():
    config = PipelineConfig()
    assert config.certify_max_states > 0
    built, _ = _conditioned_certify_config(config, _target())
    assert built.max_states == config.certify_max_states
