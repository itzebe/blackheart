"""Sign a produced artifact with a post-quantum signature, never ECDSA.

BLACKHEART emits findings, PoCs, evidence and reports that a third party may have
to trust years from now. An ECDSA signature over that material is a claim with a
known expiry: a recorded signature can be forged once the curve falls, and a
harvest-now-decrypt-later attacker has all the time it needs. So the signing path
has exactly one algorithm family -- ML-DSA (FIPS 204) -- and no fallback:

* the library is optional (this package has no runtime dependencies), and
* when it is absent the answer is ``BLOCKED``, never a weaker signature.

The signature proves integrity and authenticity of the bytes. It is not a
vulnerability claim, and it does not make the artifact true.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional

ALGORITHM = "ML-DSA-65"
#: FIPS 204 ML-DSA-65 parameter sizes. A library that claims the scheme but not
#: these sizes is not the scheme, whatever its name says.
ML_DSA_65_SIZES = {"PUBLIC_KEY_SIZE": 1952, "SECRET_KEY_SIZE": 4032,
                   "SIGNATURE_SIZE": 3309}
#: Schemes this module will never produce. Present so a caller cannot ask for one.
REFUSED_SCHEMES = ("ecdsa", "secp256k1", "ed25519", "rsa", "secp256r1")


def library() -> tuple[Any, str]:
    """Return the ML-DSA module, or ``(None, reason)``. Never raises."""
    try:
        from pqcrypto.sign import ml_dsa_65
    except Exception as exc:  # noqa: BLE001 - absence is a named blocker
        return None, (f"no post-quantum library: install `pqcrypto` "
                      f"({type(exc).__name__}: {exc})")
    sizes = {name: getattr(ml_dsa_65, name, None) for name in ML_DSA_65_SIZES}
    if sizes != ML_DSA_65_SIZES:
        return None, (f"the installed module is {getattr(ml_dsa_65, 'ALGORITHM', '?')} "
                      f"with sizes {sizes}, not FIPS 204 ML-DSA-65")
    return ml_dsa_65, ""


@dataclass(frozen=True)
class KeyPair:
    public_key: bytes
    secret_key: bytes
    algorithm: str = ALGORITHM

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "public_key": self.public_key.hex(),
            "public_key_sha256": hashlib.sha256(self.public_key).hexdigest(),
        }


@dataclass(frozen=True)
class Signature:
    algorithm: str
    signature: bytes
    public_key: bytes
    digest: str

    @property
    def public_key_sha256(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "signature": self.signature.hex(),
            "public_key": self.public_key.hex(),
            "public_key_sha256": self.public_key_sha256,
            "signed_sha256": self.digest,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Signature":
        scheme = str(data.get("algorithm", ""))
        if scheme in REFUSED_SCHEMES:
            raise ValueError(f"refusing a non-post-quantum scheme: {scheme}")
        if scheme != ALGORITHM:
            raise ValueError(f"unknown signature scheme {scheme!r}")
        return cls(scheme, bytes.fromhex(str(data["signature"])),
                   bytes.fromhex(str(data["public_key"])),
                   str(data.get("signed_sha256", "")))


def generate_keypair() -> KeyPair:
    module, reason = library()
    if module is None:
        raise RuntimeError(f"BLOCKED: {reason}")
    public_key, secret_key = module.keygen()
    return KeyPair(public_key, secret_key)


def sign(data: bytes, key: KeyPair) -> Signature:
    module, reason = library()
    if module is None:
        raise RuntimeError(f"BLOCKED: {reason}")
    if key.algorithm != ALGORITHM:
        raise ValueError(f"refusing to sign with {key.algorithm!r}")
    signature = module.sign(key.secret_key, data)
    return Signature(ALGORITHM, signature, key.public_key,
                     hashlib.sha256(data).hexdigest())


def verify(data: bytes, signature: Signature) -> bool:
    module, reason = library()
    if module is None:
        raise RuntimeError(f"BLOCKED: {reason}")
    if signature.algorithm != ALGORITHM:
        return False
    if signature.digest and signature.digest != hashlib.sha256(data).hexdigest():
        return False
    # pqcrypto's contract is verify(public_key, message, signature) -> None, and
    # it raises InvalidSignatureError on failure. A raise is a failed signature.
    try:
        module.verify(signature.public_key, data, signature.signature)
    except Exception:  # noqa: BLE001 - a malformed signature is a failed one
        return False
    return True


def sign_file(path: str, key: KeyPair) -> tuple[Signature, str]:
    """Sign a file and return the signature plus the sidecar payload."""
    from pathlib import Path

    data = Path(path).read_bytes()
    signature = sign(data, key)
    payload = json.dumps(signature.to_dict(), indent=2) + "\n"
    return signature, payload


def verify_sidecar(path: str, sidecar: str) -> tuple[bool, str]:
    from pathlib import Path

    try:
        signature = Signature.from_dict(json.loads(Path(sidecar).read_text()))
    except (ValueError, KeyError, OSError) as exc:
        return False, f"the sidecar is not a usable signature: {exc}"
    module, reason = library()
    if module is None:
        return False, f"BLOCKED: {reason}"
    data = Path(path).read_bytes()
    if signature.digest != hashlib.sha256(data).hexdigest():
        return False, "the file digest does not match the signed digest"
    if not verify(data, signature):
        return False, "the ML-DSA signature does not verify"
    return True, f"ML-DSA-65 signature verifies ({signature.public_key_sha256[:16]}...)"


def status() -> dict[str, Optional[str]]:
    module, reason = library()
    return {"algorithm": ALGORITHM if module is not None else None,
            "available": str(module is not None), "reason": reason or
            ""}
