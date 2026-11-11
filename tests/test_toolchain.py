"""The toolchain registry must be honest about what it ships.

These tests do not require the tools to be installed: they assert the *registry*
is well-formed and that the live-protocol set is wired into verification. A
missing tool must be reported `missing`, never `functional`.
"""

from __future__ import annotations

from blackheart.tools import (
    DEFAULT_TOOLCHAIN,
    LIVE_TOOLCHAIN,
    ISOLATED_TOOLS,
    ToolRegistry,
    ToolSpec,
)


def _all_specs() -> list[ToolSpec]:
    return list(DEFAULT_TOOLCHAIN) + list(LIVE_TOOLCHAIN) + list(ISOLATED_TOOLS)


def test_registry_has_no_duplicate_names() -> None:
    names = [s.name for s in _all_specs()]
    assert len(names) == len(set(names)), f"duplicate tool names: {names}"


def test_every_spec_is_well_formed() -> None:
    for spec in _all_specs():
        assert spec.name, spec
        assert spec.category, spec
        assert spec.version_cmd, spec
        assert spec.functional_cmd, spec
        assert spec.functional_expect, spec


def test_live_toolchain_covers_the_live_attack_surfaces() -> None:
    cats = {s.category for s in LIVE_TOOLCHAIN}
    # web/API/infra/recon/secrets are the surfaces PART E asks us to research.
    assert {"web", "api", "recon", "infra", "secrets"} <= cats

    # Required scanners may live in either set; check the union.
    names = {s.name for s in _all_specs()}
    for required in ("ffuf", "gobuster", "dalfox", "sqlmap", "nuclei",
                     "httpx", "subfinder", "katana", "dnsx", "naabu",
                     "gitleaks", "trivy"):
        assert required in names, f"{required} missing from the toolchain"


def test_verify_all_includes_live_toolchain() -> None:
    # verify_all must iterate the live tools; a missing binary is `missing`,
    # never `functional`. We check the spec set, not the host's tool state.
    spec_names = {s.name for s in ToolRegistry.specs()}
    live_names = {s.name for s in LIVE_TOOLCHAIN}
    assert live_names <= spec_names


def test_default_toolchain_covers_the_solidity_engines() -> None:
    # The mission names these engines explicitly; each must be a registered,
    # version-pinned spec so a fresh runtime verifies them honestly.
    by_name = {s.name: s for s in DEFAULT_TOOLCHAIN}
    for required in ("forge", "cast", "anvil", "echidna", "medusa",
                     "halmos", "slither", "aderyn", "wake"):
        assert required in by_name, f"{required} missing from DEFAULT_TOOLCHAIN"
        assert by_name[required].pinned, f"{required} has no pinned version"
