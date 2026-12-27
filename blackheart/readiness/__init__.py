"""Readiness checks for a real research run.

The doctrine already says a mission does not start until the target is
understood. This package makes the *environment* part of that statement: a
compiler, an executor, a scope map and a way to reproduce a witness are
prerequisites, not post-install niceties. Every check here is live -- a stale
registry entry never counts as an installed tool.
"""

from .report import ReadinessReport, build_report
from .toolchain import (
    REQUIRED_FOR_SOURCE,
    ToolchainReadiness,
    check_toolchain,
)

__all__ = [
    "REQUIRED_FOR_SOURCE", "ToolchainReadiness", "check_toolchain",
    "ReadinessReport", "build_report",
]
