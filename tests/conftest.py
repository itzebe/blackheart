"""Shared pytest configuration.

``blackheart.paths`` resolves the engine root from the ``BLACKHEART_HOME``
environment variable on every call. Some tests point it at a throwaway directory
to isolate state; without a guard that leaks into every test that runs afterwards
in the same process. This fixture snapshots and restores it around each test so
test order cannot change a result.
"""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _restore_blackheart_home():
    original = os.environ.get("BLACKHEART_HOME")
    try:
        yield
    finally:
        if original is None:
            os.environ.pop("BLACKHEART_HOME", None)
        else:
            os.environ["BLACKHEART_HOME"] = original
