"""A finding signed with a broken-once-a-quantum-computer scheme is a finding with
an expiry date. The signing path offers ML-DSA-65 and refuses everything else.

The library is optional, so the tests skip when it is absent -- and a skip is not
a pass: `status()` reports BLOCKED with the install remedy.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.pqc import artifact_sig

ROOT = Path(__file__).resolve().parent.parent
AVAILABLE = artifact_sig.status()["available"] == "True"

pytestmark = pytest.mark.skipif(
    not AVAILABLE, reason="pqcrypto (ML-DSA-65) is not installed")


def test_the_scheme_is_pinned_to_fips_204_sizes():
    assert artifact_sig.ML_DSA_65_SIZES == {
        "PUBLIC_KEY_SIZE": 1952, "SECRET_KEY_SIZE": 4032, "SIGNATURE_SIZE": 3309}
    module, reason = artifact_sig.library()
    assert module is not None, reason


def test_a_signature_verifies_and_a_changed_byte_does_not():
    key = artifact_sig.generate_keypair()
    sig = artifact_sig.sign(b"finding", key)
    assert sig.algorithm == "ML-DSA-65"
    assert len(sig.signature) == 3309
    assert artifact_sig.verify(b"finding", sig)
    assert not artifact_sig.verify(b"findinG", sig)


def test_another_key_does_not_verify():
    key = artifact_sig.generate_keypair()
    other = artifact_sig.generate_keypair()
    sig = artifact_sig.sign(b"finding", key)
    forged = artifact_sig.Signature(sig.algorithm, sig.signature,
                                    other.public_key, sig.digest)
    assert not artifact_sig.verify(b"finding", forged)


def test_a_non_post_quantum_scheme_is_refused_on_load():
    with pytest.raises(ValueError, match="non-post-quantum"):
        artifact_sig.Signature.from_dict(
            {"algorithm": "ecdsa", "signature": "00", "public_key": "00"})


def test_a_sidecar_with_a_different_digest_is_refused(tmp_path):
    key = artifact_sig.generate_keypair()
    target = tmp_path / "report.md"
    target.write_text("authentic")
    _, payload = artifact_sig.sign_file(str(target), key)
    sidecar = tmp_path / "report.md.sig.json"
    sidecar.write_text(payload)
    assert artifact_sig.verify_sidecar(str(target), str(sidecar))[0]
    target.write_text("tampered")
    ok, reason = artifact_sig.verify_sidecar(str(target), str(sidecar))
    assert not ok and "digest" in reason


def test_the_cli_signs_and_verifies_a_file(tmp_path):
    keyfile = tmp_path / "key.json"
    target = tmp_path / "artifact.json"
    target.write_text('{"finding": "x"}')
    gen = subprocess.run([sys.executable, "-m", "blackheart", "artifact", "keygen",
                          "--out", str(keyfile)], cwd=ROOT, capture_output=True,
                         text=True)
    assert gen.returncode == 0, gen.stderr
    signed = subprocess.run([sys.executable, "-m", "blackheart", "artifact", "sign",
                             "--file", str(target), "--key", str(keyfile)],
                            cwd=ROOT, capture_output=True, text=True)
    assert signed.returncode == 0, signed.stderr
    sidecar = Path(str(target) + ".sig.json")
    assert json.loads(sidecar.read_text())["algorithm"] == "ML-DSA-65"
    verify = subprocess.run([sys.executable, "-m", "blackheart", "artifact", "verify",
                             "--file", str(target), "--signature", str(sidecar)],
                            cwd=ROOT, capture_output=True, text=True)
    assert verify.returncode == 0, verify.stdout + verify.stderr
