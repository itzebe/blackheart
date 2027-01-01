"""The toolchain registry must be honest about what it ships.

These tests do not require the tools to be installed: they assert the *registry*
is well-formed and that the live-protocol set is wired into verification. A
missing tool must be reported `missing`, never `functional`.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from blackheart.engines.solidity.base import _candidate_dirs
from blackheart.tools import (
    DEFAULT_TOOLCHAIN,
    ISOLATED_TOOLS,
    LIVE_TOOLCHAIN,
    RUST_TOOLCHAIN,
    ToolRegistry,
    ToolSpec,
)


def _all_specs() -> list[ToolSpec]:
    return (
        list(DEFAULT_TOOLCHAIN)
        + list(LIVE_TOOLCHAIN)
        + list(RUST_TOOLCHAIN)
        + list(ISOLATED_TOOLS)
    )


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
                     "halmos", "slither", "wake"):
        assert required in by_name, f"{required} missing from DEFAULT_TOOLCHAIN"
        assert by_name[required].pinned, f"{required} has no pinned version"


def test_retired_upstream_tools_are_not_pinned() -> None:
    """A registry entry nobody can install is a lie about the toolchain.

    aderyn was removed after upstream retired it and withdrew every download
    (`aderyn-installer.sh` in the 0.6.8 release now only prints that message and
    exits 1), which left `install.sh` fetching a 404 and `tools verify` reporting
    a permanent MISSING for a tool that will never come back.
    """
    names = {s.name for s in ToolRegistry.specs()}
    assert "aderyn" not in names


def test_a_tool_installed_only_in_an_engine_venv_is_found(monkeypatch, tmp_path) -> None:
    """`engines bootstrap` installs into venvs that are deliberately off PATH.

    Resolving with `shutil.which` alone reported those engines as MISSING while
    the engine layer ran them happily -- two subsystems disagreeing about what
    "installed" means.
    """
    venv_bin = tmp_path / "venvs" / "wake" / "bin"
    venv_bin.mkdir(parents=True)
    tool = venv_bin / "wake"
    tool.write_text("#!/bin/sh\necho 'wake 4.22.2'\n")
    tool.chmod(0o755)

    monkeypatch.setattr("shutil.which", lambda _name: None)
    monkeypatch.setattr(
        "blackheart.engines.solidity.base._candidate_dirs",
        lambda name: [(venv_bin, "venv")] if name == "wake" else [],
        raising=True,
    )
    assert ToolRegistry._resolve("wake") == str(tool)


def test_resolution_of_an_absolute_tool_path_is_verbatim(tmp_path) -> None:
    """Mythril's spec carries `{venv}/bin/myth`; that must not be re-resolved."""
    tool = tmp_path / "myth"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    assert ToolRegistry._resolve(str(tool)) == str(tool)
    assert ToolRegistry._resolve(str(tmp_path / "absent")) == ""


def test_rust_toolchain_is_registered() -> None:
    """A Polkadot-SDK / runtime target is unreadable without these.

    The EVM engines cannot consume Rust, so the registry has to name the tools
    the Rust compatibility entry promises; otherwise `compat check` can be
    satisfied on paper while nothing on the host can compile the target.
    """
    names = {s.name for s in RUST_TOOLCHAIN}
    assert {"rustc", "cargo", "cargo-fuzz", "cargo-audit", "cargo-deny"} <= names
    for spec in RUST_TOOLCHAIN:
        assert spec.version_cmd and spec.functional_cmd
        assert spec.functional_expect, f"{spec.name} has no functional expectation"


def test_venv_expansion_is_per_tool_not_mythrils(monkeypatch) -> None:
    """`{venv}` used to expand to mythril's directory for *every* tool.

    A second isolated tool would then have been pointed at mythril's interpreter
    and reported either missing or -- worse -- verified against the wrong venv.
    """
    monkeypatch.delenv("BLACKHEART_ARJUN_VENV", raising=False)
    monkeypatch.delenv("BLACKHEART_MYTHRIL_VENV", raising=False)
    arjun = ToolRegistry._venv_for(ToolSpec("arjun", "api", ["x"], ["x"], "x"))
    myth = ToolRegistry._venv_for(
        ToolSpec("myth", "solidity", ["x"], ["x"], "x", venv="mythril"))
    assert arjun.endswith("/venvs/arjun")
    assert myth.endswith("/venvs/mythril")

    monkeypatch.setenv("BLACKHEART_MYTHRIL_VENV", "/opt/mythril")
    assert ToolRegistry._venv_for(
        ToolSpec("myth", "solidity", ["x"], ["x"], "x", venv="mythril")) == "/opt/mythril"


def test_resolver_searches_the_language_install_roots() -> None:
    """forge lives in ~/.foundry/bin and the go tools in ~/go/bin, neither on PATH.

    Resolving only through PATH made `anvil` report missing on a host where it was
    installed, which is the same defect class that hid every engine earlier.
    """
    dirs = [str(d) for d, _ in _candidate_dirs("rustc")]
    assert any(d.endswith("/.cargo/bin") for d in dirs)
    assert any(d.endswith("/go/bin") for d in dirs)
    assert any(d.endswith("/.foundry/bin") for d in dirs)


def test_bootstrap_check_reports_the_gap_without_installing(capsys):
    import json

    from blackheart.cli import main

    code = main(["engines", "bootstrap", "--check", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert "required" in payload and "missing" in payload
    assert payload["install"] == ("./install.sh --core" if payload["missing"] else "")
    assert code == (0 if payload["ready"] else 2)


def test_a_pinned_binary_is_not_shadowed_by_a_path_binary(monkeypatch, tmp_path):
    """A newer tool on PATH must not hide the pinned ``~/.blackheart/bin`` copy.

    ``solc-select``'s current-version ``solc`` on PATH once made a pinned 0.8.26
    install read as a 0.9.0 mismatch. Explicit install locations win over PATH.
    """
    from blackheart.engines import toolchain as tc

    bin_root = tmp_path / "bin"
    bin_root.mkdir()
    pinned = bin_root / "solc"
    pinned.write_text("#!/bin/sh\n")
    pinned.chmod(0o755)
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(tc, "BIN_ROOT", bin_root)
    monkeypatch.setattr(tc, "VENV_ROOT", empty)
    monkeypatch.setattr(tc.Path, "home", classmethod(lambda cls: empty))
    path_solc = tmp_path / "path-solc"
    path_solc.write_text("#!/bin/sh\n")
    path_solc.chmod(0o755)
    monkeypatch.setattr(
        tc.shutil, "which", lambda name: str(path_solc) if name == "solc" else None)

    assert tc._resolve("solc", "") == pinned


# --- pinned download URLs -------------------------------------------------- #
#
# A registry entry nobody can install is a lie about the toolchain. These tests
# check the manifest itself (offline) and, with `-m live`, that every pinned
# asset actually resolves. A 404 is a failure; a network outage is a skip with
# its reason, never a pass.

def _pinned_releases():
    import json
    from pathlib import Path

    from blackheart.engines.toolchain import release_url

    manifest = json.loads(
        (Path(__file__).resolve().parents[1]
         / "blackheart" / "engines" / "toolchain.json").read_text(encoding="utf-8"))
    for group in ("engines", "toolchain", "bytecode_tools"):
        for name, spec in (manifest.get(group) or {}).items():
            if not isinstance(spec, dict) or spec.get("kind") != "github-release":
                continue
            yield group, name, spec, release_url(spec)


def test_every_pinned_release_url_is_well_formed() -> None:
    seen = set()
    for group, name, spec, url in _pinned_releases():
        assert url.startswith("https://github.com/"), (group, name, url)
        assert "{" not in url and "}" not in url, (group, name, url)
        assert str(spec.get("version") or "").strip(), (group, name)
        digest = str(spec.get("sha256") or "")
        per_arch = spec.get("sha256_by_arch") or {}
        if digest:
            assert len(digest) == 64, (group, name, digest)
        for arch, value in per_arch.items():
            assert value == "" or len(value) == 64, (group, name, arch, value)
        seen.add((group, name))
    assert ("toolchain", "solc") in seen


def test_the_solc_pin_names_the_asset_that_exists() -> None:
    # 0.8.26 ships one bare `solc-static-linux`, not the older versioned
    # tarball; the wrong template 404s and every fresh install fails.
    for group, name, spec, url in _pinned_releases():
        if name != "solc":
            continue
        assert url.endswith("/v0.8.26/solc-static-linux"), url
        assert spec.get("asset_is_binary") is True
        return
    raise AssertionError("solc is not pinned")


@pytest.mark.live
def test_every_pinned_release_asset_resolves() -> None:
    import urllib.error
    import urllib.request

    failures = []
    for group, name, spec, url in _pinned_releases():
        request = urllib.request.Request(url, method="HEAD")
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                if response.status >= 400:
                    failures.append(f"{name}: HTTP {response.status} {url}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                failures.append(f"{name}: 404 {url}")
            else:
                pytest.skip(f"{name}: HTTP {exc.code} (not a missing asset)")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            pytest.skip(f"network unavailable while checking {name}: {exc}")
    assert not failures, "pinned assets that do not exist:\n" + "\n".join(failures)



def test_every_registry_pin_is_a_concrete_version() -> None:
    """A pin of `0.24.x` is not a pin: it cannot be installed reproducibly."""
    concrete = re.compile(r"^\d+(\.\d+)+")
    for spec in ToolRegistry.specs():
        assert concrete.match(spec.pinned), (
            f"{spec.name} pin {spec.pinned!r} is not a concrete version")


def test_install_sh_pins_what_it_installs() -> None:
    """The installer must install the versions the registry claims it pins.

    Every scanner used to be installed from `@latest` or an unpinned package
    name, so `tools verify` could report a version the registry never named.
    """
    root = Path(__file__).resolve().parents[1]
    script = (root / "install.sh").read_text(encoding="utf-8")
    assert "@latest" not in script
    by_name = {s.name: s for s in ToolRegistry.specs()}
    for name in ("semgrep", "sqlmap", "wafw00f", "arjun", "bandit",
                 "pip-audit", "njsscan"):
        assert f"{name}=={by_name[name].pinned}" in script, name
    assert f"mythril=={by_name['myth'].pinned}" in script
    assert f"retire@{by_name['retire'].pinned}" in script
    for name in ("cargo-fuzz", "cargo-audit", "cargo-deny"):
        assert f"{name}@{by_name[name].pinned}" in script, name


def test_the_installer_covers_every_registered_tool() -> None:
    """A registered tool with no installer step is missing on a clean host.

    There are two legitimate installation routes: ``install.sh`` names the tool
    directly (pip venv, Go module, release tarball, npm), or
    ``blackheart engines bootstrap`` installs it from the pinned engine manifest.
    A tool on neither route would make ``tools verify`` fail on a clean machine
    while passing on the machine where it was installed by hand, which is the
    defect this test exists to prevent.
    """
    import json

    root = Path(__file__).resolve().parents[1]
    script = (root / "install.sh").read_text(encoding="utf-8")
    manifest = json.loads(
        (root / "blackheart" / "engines" / "toolchain.json").read_text(encoding="utf-8"))
    bootstrapped = set(manifest.get("engines", {}))
    specs = {s.name: s for s in ToolRegistry.specs()}

    # Every bootstrapped engine must be a registered tool, so its pin is checked
    # by ``tools verify`` and never drifts into an unchecked install.
    assert bootstrapped <= set(specs), sorted(bootstrapped - set(specs))
    from blackheart.tools import LICENCE_GATED_INSTALL

    orphan = [name for name in specs
              if name not in script and name not in bootstrapped
              and name not in LICENCE_GATED_INSTALL]
    assert orphan == [], (
        "registered tools no installer installs: " + ", ".join(sorted(orphan)))
    # A licence-gated tool is exempt from installation only because fetching it
    # *is* accepting a licence. That is legitimate only when the installer says
    # so: the tool and its download location must both be printed, so a
    # hand-installed tool can never become an undocumented gap on a clean host.
    for name, reason in LICENCE_GATED_INSTALL.items():
        assert name in specs, f"{name} is exempt but not registered"
        assert name in script, f"install.sh never names {name} ({reason})"
        url = reason.split("https://", 1)[-1].split()[0]
        assert url.split("/")[0] in script, (
            f"install.sh names {name} but never its download location {url}")


def test_the_installer_bounds_every_network_step_that_can_hang() -> None:
    """A slow mirror must not hang the install with no message.

    Observed on a clean host: `sudo apt-get install` sat waiting on an
    unreachable mirror for the whole timeout window, so every later tool was
    never installed and nothing said why. Each apt call is bounded now and a
    timeout is a named WARN that leaves `tools verify` to report what is left.
    """
    root = Path(__file__).resolve().parents[1]
    script = (root / "install.sh").read_text(encoding="utf-8")
    for call in ("sudo apt-get update", "sudo apt-get install"):
        lines = [line for line in script.splitlines() if call in line]
        assert lines, call
        assert all(line.lstrip().startswith("timeout ") for line in lines), lines


def test_every_pinned_release_resolves_a_digest_for_this_host() -> None:
    """A pin keyed in one arch namespace must be found from the other.

    solc's digest was keyed ``x86_64`` while the asset is named ``amd64``, so the
    lookup missed it and the download was installed **unverified** -- the pin
    looked present and did nothing. Every release must resolve a digest here.
    """
    from blackheart.engines.toolchain import host_arch, pinned_sha256

    missing = []
    for group, name, spec, _url in _pinned_releases():
        digest = pinned_sha256(spec, host_arch())
        if len(digest) != 64:
            missing.append((group, name, host_arch(), digest))
    assert missing == [], missing


def test_no_pinned_digest_is_declared_empty() -> None:
    """An empty entry is not a pin; it is a pin-shaped hole."""
    empties = []
    for group, name, spec, _url in _pinned_releases():
        per_arch = spec.get("sha256_by_arch") or {}
        for arch, value in per_arch.items():
            if not value:
                empties.append((group, name, arch))
        if not str(spec.get("sha256") or "") and not per_arch:
            empties.append((group, name, "no digest at all"))
    assert empties == [], empties


def test_an_unpinned_arch_is_refused_before_any_download(monkeypatch) -> None:
    """Fail closed: refuse, and do not even fetch, when the arch has no digest."""
    from blackheart.engines import toolchain as tc

    spec = {
        "version": "1.2.3",
        "kind": "github-release",
        "repo": "example/thing",
        "asset_template": "thing-{version}-{arch}",
        "asset_arch": {"x86_64": "amd64"},
        "sha256_by_arch": {"aarch64": "0" * 64},
        "asset_is_binary": True,
        "binary": "thing",
    }

    def _no_network(*_a, **_k):
        raise AssertionError("an unpinned asset must not be downloaded")

    monkeypatch.setattr(tc.urllib.request, "urlopen", _no_network)
    monkeypatch.setattr(tc, "host_arch", lambda: "x86_64")
    with pytest.raises(RuntimeError) as excinfo:
        tc._download_release(spec, Path("/tmp/blackheart-unpinned"))
    assert "no pinned sha256" in str(excinfo.value)


def test_a_download_with_no_digest_is_refused_not_trusted(tmp_path) -> None:
    from blackheart.engines import toolchain as tc

    asset = tmp_path / "thing"
    asset.write_bytes(b"unverified")
    with pytest.raises(RuntimeError) as excinfo:
        tc._verify_sha256(asset, "", "thing")
    assert "refusing to install an unverified binary" in str(excinfo.value)


def test_a_mismatched_digest_is_refused(tmp_path) -> None:
    from blackheart.engines import toolchain as tc

    asset = tmp_path / "thing"
    asset.write_bytes(b"tampered")
    with pytest.raises(RuntimeError) as excinfo:
        tc._verify_sha256(asset, "0" * 64, "thing")
    assert "does not match" in str(excinfo.value)


def test_a_transient_download_failure_is_retried(monkeypatch) -> None:
    """One lost TLS handshake must not cost a pinned tool.

    CI lost a release download to `_ssl.c:994: The handshake operation timed
    out`, and that single failure aborted every tool installed after it.
    """
    import urllib.error

    from blackheart.engines import toolchain as tc

    calls: list[str] = []

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    def _flaky(url, timeout=120):
        calls.append(url)
        if len(calls) < 3:
            raise urllib.error.URLError(TimeoutError("handshake operation timed out"))
        return _Response()

    sleeps: list[float] = []
    monkeypatch.setattr(tc.urllib.request, "urlopen", _flaky)
    with tc._fetch("https://example.invalid/thing.tar.gz",
                   sleep=lambda s: sleeps.append(s)):
        pass
    assert len(calls) == 3
    assert sleeps == [1.0, 2.0]          # bounded, doubling, no sleep on success


def test_a_withdrawn_release_is_not_retried(monkeypatch) -> None:
    """A 404 stays 404: retrying it would only delay the honest failure."""
    import urllib.error

    from blackheart.engines import toolchain as tc

    calls: list[str] = []

    def _gone(url, timeout=120):
        calls.append(url)
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(tc.urllib.request, "urlopen", _gone)
    with pytest.raises(RuntimeError) as excinfo:
        tc._fetch("https://example.invalid/thing.tar.gz", sleep=lambda _s: None)
    assert len(calls) == 1
    assert "404" in str(excinfo.value)


def test_a_server_error_is_retried_and_then_reported(monkeypatch) -> None:
    import urllib.error

    from blackheart.engines import toolchain as tc

    calls: list[str] = []

    def _down(url, timeout=120):
        calls.append(url)
        raise urllib.error.HTTPError(url, 503, "Service Unavailable", {}, None)

    monkeypatch.setattr(tc.urllib.request, "urlopen", _down)
    with pytest.raises(RuntimeError) as excinfo:
        tc._fetch("https://example.invalid/thing.tar.gz",
                  sleep=lambda _s: None, attempts=2)
    assert len(calls) == 2
    assert "503" in str(excinfo.value)


def test_one_failed_tool_does_not_stop_the_rest(monkeypatch) -> None:
    """`bootstrap` reports the failed tool and installs the others."""
    from blackheart.engines import toolchain as tc

    manifest = {
        "engines": {
            "broken": {"version": "1", "kind": "github-release",
                       "repo": "example/broken", "asset_template": "b",
                       "sha256_by_arch": {"x86_64": "0" * 64},
                       "asset_is_binary": True, "binary": "broken"},
            "fine": {"version": "1", "kind": "github-release",
                     "repo": "example/fine", "asset_template": "f",
                     "sha256_by_arch": {"x86_64": "0" * 64},
                     "asset_is_binary": True, "binary": "fine"},
        },
        "toolchain": {},
    }
    installed: list[str] = []

    def _fake_download(spec, _dest):
        if "broken" in str(spec.get("repo")):
            raise RuntimeError("could not download https://example.invalid/b: timed out")
        installed.append(str(spec["repo"]))

    monkeypatch.setattr(tc, "_download_release", _fake_download)
    monkeypatch.setattr(tc, "host_arch", lambda: "x86_64")
    logs: list[str] = []
    tc.bootstrap(manifest=manifest, log=logs.append)
    assert installed == ["example/fine"]
    assert any("broken: install failed" in line for line in logs)


# --------------------------------------------------------------------------- #
# Every consumer of the toolchain resolves it the same way
# --------------------------------------------------------------------------- #

def test_the_forge_environment_carries_every_toolchain_directory():
    """A forge subprocess must find forge *and* solc, wherever they were installed.

    ``forge_env`` hardcoded ``~/.foundry/bin``, which is not where
    ``engines bootstrap`` installs, so ``shutil.which("forge", path=...)``
    reported "forge not available" on a host where it had just been installed and
    every DVDF/external-harness test skipped. The PATH now comes from the same
    list the engine resolver searches.
    """
    import os

    from blackheart.dvdf import forge_env
    from blackheart.engines.solidity.base import toolchain_bin_dirs

    path_entries = forge_env()["PATH"].split(os.pathsep)
    for directory in toolchain_bin_dirs():
        assert directory in path_entries


def test_the_statespace_evm_resolves_foundry_through_the_engine_resolver(monkeypatch):
    """``_foundry_bin`` must not be a ``which``-plus-one-guess lookup."""
    from blackheart.engines.solidity.base import ToolPaths
    from blackheart.statespace.runtime import evm

    calls: list[str] = []

    def resolve(name: str):
        calls.append(name)
        return ToolPaths(f"/opt/toolchain/{name}", "/opt/toolchain", source="venv")

    monkeypatch.setattr("blackheart.engines.solidity.base.resolve_tool", resolve)
    monkeypatch.setattr("shutil.which", lambda *_a, **_k: None)
    assert evm._foundry_bin("anvil") == "/opt/toolchain/anvil"
    assert calls == ["anvil"]


def test_the_installer_and_the_verifier_name_the_same_venv() -> None:
    """A tool installed into one directory and looked for in another is missing.

    The installer named the venv after the tool (`venvs/myth`) while the registry
    resolved its declared `venv` (`venvs/mythril`), so a working `myth` was
    reported missing and every engine run over Solidity lost it.
    """
    from blackheart.toolchain.ensure import VENV_ROOT, venv_path
    from blackheart.tools import ISOLATED_TOOLS

    for spec in ISOLATED_TOOLS:
        assert venv_path(spec.name) == VENV_ROOT / spec.venv
    assert venv_path("not-isolated") == VENV_ROOT / "not-isolated"


def test_a_pip_venv_bootstraps_a_setuptools_that_still_has_pkg_resources() -> None:
    """`setuptools` 81 removed `pkg_resources`, and mythril's `eth` imports it."""
    from blackheart.toolchain.ensure import PIP_BOOTSTRAP

    pinned = [item for item in PIP_BOOTSTRAP if item.startswith("setuptools")]
    assert pinned == ["setuptools<81"], PIP_BOOTSTRAP


def test_a_plan_step_is_ensured_by_its_binary_not_its_label() -> None:
    """`ensure_tool("Foundry")` can never resolve: the binary is `forge`.

    The plan names the tool the way the language registry does ("Foundry"), so
    the installer installed a tool that already existed, failed to resolve it,
    cached that failure for an hour and reported a working Foundry as missing in
    the pipeline's verdict. `wanted_tools` expands each step to its binaries.
    """
    from blackheart.toolchain.ensure import wanted_tools
    from blackheart.toolchain.provision import plan_provision

    plan = plan_provision("tests/fixtures/solvency", resolver=lambda _binary: False)
    wanted = wanted_tools(plan)
    assert wanted, "the false resolver makes every binary-checkable step missing"
    assert all(name == name.casefold() for name in wanted), wanted
    assert "forge" in wanted and "Foundry" not in wanted


def test_an_isolated_venv_never_shadows_the_host_interpreter(tmp_path) -> None:
    """`BIN_ROOT` is searched first, so a linked `python` breaks every child run.

    A venv's `bin` holds its own `python`, `pip` and `activate`; linking them
    into the toolchain path shadowed the host interpreter, so a `pip install
    --user` wrote into a tool's venv and nothing behaved as it read.
    """
    from blackheart.toolchain import ensure

    venv_bin = tmp_path / "bin"
    venv_bin.mkdir()
    for name in ("python", "python3", "pip", "activate", "tool"):
        path = venv_bin / name
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
    root = tmp_path / "links"
    original = ensure.BIN_ROOT
    ensure.BIN_ROOT = root
    try:
        ensure._link_binaries(venv_bin)
        assert (root / "tool").is_symlink()
        for name in ("python", "python3", "pip", "activate"):
            assert not (root / name).exists(), name
    finally:
        ensure.BIN_ROOT = original


# --------------------------------------------------------------------------- #
# A pip engine's build failure must be named and repaired, and must not take the
# rest of the bootstrap down with it.
#
# Measured on the execution machine (2027-01-01): `engines bootstrap --engine
# wake` exited 1 with *nothing on stdout*, because `_pip_install` raised
# `CalledProcessError` (which `_attempt` did not catch) and pip's message was on
# stderr. The cause was a missing `Python.h`, while gcc, make and rustc were all
# present.
# --------------------------------------------------------------------------- #

def test_a_pip_engine_names_the_build_failure_instead_of_a_traceback(monkeypatch, tmp_path):
    from blackheart.engines import toolchain as engines_toolchain

    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("")

    class _Done:
        def __init__(self, code, out="", err=""):
            self.returncode, self.stdout, self.stderr = code, out, err

    def fake_run(command, **kwargs):
        if "--upgrade" in command:
            return _Done(0)
        return _Done(1, "", "ERROR: no matching distribution found for eth-wake")

    monkeypatch.setattr(engines_toolchain.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError) as exc:
        engines_toolchain._pip_install(venv, ["eth-wake==4.22.2"])
    message = str(exc.value)
    assert "eth-wake==4.22.2" in message, message
    assert "no matching distribution found" in message, "pip's own words must survive"


def test_a_pip_engine_that_needs_the_python_headers_installs_them_and_retries(
        monkeypatch, tmp_path):
    from blackheart.engines import toolchain as engines_toolchain
    from blackheart.toolchain import ensure as ensure_module

    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("")
    state = {"headers": False, "installs": 0}

    class _Done:
        def __init__(self, code, out="", err=""):
            self.returncode, self.stdout, self.stderr = code, out, err

    def fake_run(command, **kwargs):
        if "--upgrade" in command:
            return _Done(0)
        state["installs"] += 1
        if not state["headers"]:
            return _Done(1, "", "fatal error: Python.h: No such file or directory")
        return _Done(0, "Successfully installed eth-wake")

    def fake_headers(run=None, attempts=None):
        state["headers"] = True
        return 0, "Setting up python3.13-dev"

    monkeypatch.setattr(engines_toolchain.subprocess, "run", fake_run)
    monkeypatch.setattr(ensure_module, "install_python_headers", fake_headers)

    engines_toolchain._pip_install(venv, ["eth-wake==4.22.2"])
    assert state["headers"] is True
    assert state["installs"] == 2, "the same command is retried once"


def test_one_engines_failed_install_does_not_abort_the_bootstrap():
    """`_attempt` promises a failure is recorded beside the engines that installed."""
    import subprocess

    said: list[str] = []

    def boom():
        raise subprocess.CalledProcessError(1, ["pip", "install"])

    from blackheart.engines.toolchain import _attempt

    _attempt(said.append, "wake", boom)          # must not raise
    assert said and "wake" in said[0] and "install failed" in said[0], said
