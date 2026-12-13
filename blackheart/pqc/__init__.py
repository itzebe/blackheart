"""Post-quantum signature misuse, executable.

The primitives here are deliberately small and hash-only, so a claim about them
can be *run* rather than asserted. XMSS and LMS are built from hash chains, which
means their one failure mode -- reusing a one-time key -- is fully reproducible
with nothing but ``hashlib``.

Nothing here is a production implementation, and nothing here is a claim that a
primitive is broken. The subject is misuse.
"""

from .wots import (
    WOTSError,
    WotsKeyPair,
    forge_from_reuse,
    disclosed_floor,
    sign,
    verify,
)
from .migration import (
    RULES as MIGRATION_RULES,
    MigrationLead,
    MigrationReport,
    scan_migration,
)

__all__ = [
    "WOTSError",
    "WotsKeyPair",
    "forge_from_reuse",
    "disclosed_floor",
    "sign",
    "verify",
    "MIGRATION_RULES",
    "MigrationLead",
    "MigrationReport",
    "scan_migration",
]
