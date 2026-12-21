"""Vendoring a project's declared dependencies for their declarations.

A program's repository declares its libraries in ``package.json`` and installs
them at build time, so the tree the model reads has no base class and no
constant behind ``@openzeppelin/...`` or ``@solarity/...``. Every one of those
imports was an unresolved identifier, and a real protocol's contracts
synthesised to a third of their operations.

The tests below pin the four rules: the declared version is honoured, the
tarball is verified, only Solidity sources are written, and a failure is a named
gap rather than a silent success.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile

from blackheart.control import load_source_tree
from blackheart.ingest.deps import (
    is_vendored_path,
    select_version,
    vendor_solidity_dependencies,
)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _tarball(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, text in files.items():
            payload = text.encode("utf-8")
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _registry(packages: dict[str, tuple[str, bytes]]) -> object:
    """A ``fetch`` that serves one package: name -> (version, tarball)."""
    def fetch(url: str) -> bytes:
        for name, (version, data) in packages.items():
            encoded = name.replace("/", "%2F")
            if url.endswith(encoded):
                return json.dumps({"versions": {version: {"dist": {
                    "tarball": f"https://registry.example/{encoded}/-/{version}.tgz",
                    "integrity": "sha512-" + base64.b64encode(
                        hashlib.sha512(data).digest()).decode(),
                    "shasum": hashlib.sha1(data).hexdigest(),
                }}}}).encode()
            if url.endswith(f"/{version}.tgz"):
                return data
        raise AssertionError(f"unexpected url {url}")
    return fetch


def test_a_range_resolves_to_the_highest_published_version():
    published = ["1.2.0", "1.2.9", "1.3.4", "2.0.0", "2.1.0-rc.1"]
    assert select_version("^1.2.0", published) == "1.3.4"
    assert select_version("~1.2.0", published) == "1.2.9"
    assert select_version("1.2.0", published) == "1.2.0"
    assert select_version("*", published) == "2.0.0"
    assert select_version(">=1.3.0 <2.0.0", published) == "1.3.4"
    assert select_version("^3.0.0", published) is None
    assert select_version("workspace:*", published) is None


def test_only_solidity_sources_are_kept_and_the_tarball_is_verified(tmp_path):
    data = _tarball({"contracts/A.sol": "contract A {}",
                     "index.js": "module.exports = 1"})
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"@acme/lib": "1.0.0"}}))
    record = vendor_solidity_dependencies(
        tmp_path, fetch=_registry({"@acme/lib": ("1.0.0", data)}),
        cache_dir=tmp_path / "cache")
    assert record.solidity_files == 1, record.gaps
    assert (tmp_path / "vendor/npm/@acme/lib/contracts/A.sol").is_file()
    assert not (tmp_path / "vendor/npm/@acme/lib/index.js").exists()
    assert record.packages[0].integrity.startswith("sha512-")
    assert is_vendored_path("vendor/npm/@acme/lib/contracts/A.sol")
    assert not is_vendored_path("contracts/A.sol")


def test_a_tampered_tarball_is_refused(tmp_path):
    published = _tarball({"contracts/A.sol": "contract A {}"})
    served = _tarball({"contracts/A.sol": "contract A { uint256 x; }"})
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"@acme/lib": "1.0.0"}}))
    fetch = _registry({"@acme/lib": ("1.0.0", published)})

    def tampered(url: str) -> bytes:
        # The metadata declares one tarball's digest; a different one is served.
        return served if url.endswith(".tgz") else fetch(url)

    record = vendor_solidity_dependencies(tmp_path, fetch=tampered,
                                          cache_dir=tmp_path / "cache")
    assert record.solidity_files == 0
    assert any("integrity" in gap for gap in record.gaps), record.gaps
    assert not (tmp_path / "vendor/npm/@acme/lib/contracts/A.sol").exists()


def test_a_member_that_climbs_out_of_the_package_is_refused(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        payload = b"contract Evil {}"
        info = tarfile.TarInfo("package/../../evil.sol")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"@acme/lib": "1.0.0"}}))
    record = vendor_solidity_dependencies(
        tmp_path, fetch=_registry({"@acme/lib": ("1.0.0", buffer.getvalue())}),
        cache_dir=tmp_path / "cache")
    assert record.solidity_files == 0
    assert not (tmp_path / "evil.sol").exists()
    assert not (tmp_path.parent / "evil.sol").exists()


PROJECT = """
pragma solidity ^0.8.24;
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {PRECISION} from "@solarity/solidity-lib/utils/Globals.sol";
contract Vault is OwnableUpgradeable {
    mapping(address => uint256) public balances;
    uint256 public total;
    function deposit(uint256 amount) external {
        balances[msg.sender] += amount * PRECISION / 1e18;
        total += amount;
    }
    function sweep() external onlyOwner { total = 0; }
}
"""

LIBRARY = {
    "contracts-upgradeable/access/OwnableUpgradeable.sol": """
pragma solidity ^0.8.24;
abstract contract OwnableUpgradeable {
    address internal _owner;
    modifier onlyOwner() { require(msg.sender == _owner, "owner"); _; }
    function owner() public view returns (address) { return _owner; }
}
""",
    "utils/Globals.sol": """
pragma solidity ^0.8.24;
uint256 constant PRECISION = 10 ** 25;
""",
}


def _modelled(root) -> set[str]:
    surfaces = []
    for path, text in load_source_tree(root).items():
        surfaces.extend(scan_source(text, path))
    registry = {}
    for surface in surfaces:
        registry.setdefault(surface.name, surface)
    _target, report = synthesize(registry["Vault"], registry=registry)
    return set(report.modelled_ops)


def test_vendoring_turns_an_unresolved_import_into_a_modelled_contract(tmp_path):
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts/Vault.sol").write_text(PROJECT)
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {
        "@openzeppelin/contracts-upgradeable": "4.9.2",
        "@solarity/solidity-lib": "2.5.9"}}))

    assert _modelled(tmp_path) == set()

    fetch = _registry({
        "@openzeppelin/contracts-upgradeable": (
            "4.9.2", _tarball(LIBRARY)),
        "@solarity/solidity-lib": (
            "2.5.9", _tarball({"utils/Globals.sol": LIBRARY["utils/Globals.sol"]})),
    })
    record = vendor_solidity_dependencies(tmp_path, fetch=fetch,
                                          cache_dir=tmp_path / "cache")
    assert record.gaps == [], record.gaps
    assert {"deposit", "sweep"} <= _modelled(tmp_path)


def test_the_compiler_stage_includes_the_vendored_root(tmp_path):
    """A bare ``@scope/pkg`` import resolves under ``vendor/npm``.

    The compiler stage failed with "File not found" on a tree whose
    dependencies had just been vendored, so the AST path was unavailable
    exactly where it was most needed.
    """
    from blackheart.pipeline import PipelineConfig, _include_paths_with_vendored

    (tmp_path / "vendor" / "npm" / "@openzeppelin").mkdir(parents=True)
    cfg = PipelineConfig(source_path=str(tmp_path))
    assert str(tmp_path / "vendor" / "npm") in _include_paths_with_vendored(cfg)

    bare = PipelineConfig(source_path=str(tmp_path / "nope"))
    assert _include_paths_with_vendored(bare) == ()


def test_a_vendored_path_is_recognised_in_an_absolute_path():
    """The scanners hand over absolute paths; a prefix-only test missed them."""
    from blackheart.ingest.deps import is_vendored_path

    assert is_vendored_path("/tmp/target/vendor/npm/@openzeppelin/contracts/A.sol")
    assert is_vendored_path("vendor/npm/@openzeppelin/contracts/A.sol")
    assert not is_vendored_path("/tmp/target/contracts/A.sol")
    assert not is_vendored_path("/tmp/target/vendored/contracts/A.sol")


# --------------------------------------------------------------------------- #
# Soldeer (Foundry) -- soldeer.lock pins an archive by URL and SHA-256
# --------------------------------------------------------------------------- #

def _zip(files: dict[str, str]) -> bytes:
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def _soldeer_tree(tmp_path, *, checksum: str = "", members=None, name="@openzeppelin-contracts"):
    members = members if members is not None else {"access/Ownable.sol": LIBRARY["utils/Globals.sol"]}
    data = _zip(members)
    digest = checksum or hashlib.sha256(data).hexdigest()
    url = "https://soldeer.example/oz/5_4_0_contracts.zip"
    (tmp_path / "soldeer.lock").write_text(
        "[[dependencies]]\n"
        f'name = "{name}"\n'
        'version = "5.4.0"\n'
        f'url = "{url}"\n'
        f'checksum = "{digest}"\n'
        'integrity = "unused"\n')
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\n'
        'src = "src"\n'
        'libs = ["dependencies"]\n'
        'remappings = ["@openzeppelin/contracts/=dependencies/@openzeppelin-contracts-5.4.0/"]\n')
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "Vault.sol").write_text(
        'import "@openzeppelin/contracts/access/Ownable.sol";\n'
        "contract Vault is Ownable { function take() external onlyOwner {} }\n")
    return {url: data}


def test_a_soldeer_lock_is_vendored_into_foundrys_layout(tmp_path):
    """The pinned archive lands where the project's own remapping points."""
    from blackheart.ingest.deps import (
        declared_soldeer_dependencies, vendor_soldeer_dependencies,
    )
    from blackheart.ingest.import_resolve import resolve_dependencies

    fetch = _soldeer_tree(tmp_path)
    declared, lock = declared_soldeer_dependencies(tmp_path)
    assert lock.endswith("soldeer.lock")
    assert [d.name for d in declared] == ["@openzeppelin-contracts"]

    record = vendor_soldeer_dependencies(tmp_path, fetch=lambda url: fetch[url])
    assert record.gaps == [], record.gaps
    assert record.solidity_files == 1
    vendored = (tmp_path / "dependencies" / "@openzeppelin-contracts-5.4.0"
                / "access" / "Ownable.sol")
    assert vendored.is_file()
    assert is_vendored_path(str(vendored))

    # The vendored base resolves through the project's remapping, so the guard
    # behind ``onlyOwner`` is a real guard instead of an unresolved identifier.
    registry, gaps = resolve_dependencies(tmp_path, ["src/Vault.sol"])
    assert gaps == (), gaps
    assert "Ownable" in registry


def test_a_soldeer_checksum_mismatch_writes_nothing_and_is_a_named_gap(tmp_path):
    from blackheart.ingest.deps import vendor_soldeer_dependencies

    fetch = _soldeer_tree(tmp_path, checksum="0" * 64)
    record = vendor_soldeer_dependencies(tmp_path, fetch=lambda url: fetch[url])
    assert record.solidity_files == 0
    assert record.gaps and "checksum mismatch" in record.gaps[0]
    assert not (tmp_path / "dependencies" / "@openzeppelin-contracts-5.4.0").exists()


def test_a_soldeer_member_that_climbs_out_is_refused(tmp_path):
    """A hostile archive is refused, never silently rewritten into the package."""
    from blackheart.ingest.deps import vendor_soldeer_dependencies

    fetch = _soldeer_tree(tmp_path, members={
        "access/Ownable.sol": LIBRARY["utils/Globals.sol"],
        "../../evil.sol": "contract Evil {}",
    })
    record = vendor_soldeer_dependencies(tmp_path, fetch=lambda url: fetch[url])
    package = tmp_path / "dependencies" / "@openzeppelin-contracts-5.4.0"
    assert (package / "access" / "Ownable.sol").is_file()
    assert not (package / "evil.sol").exists()
    assert not (tmp_path / "evil.sol").exists()
    assert not any(p.name == "evil.sol" for p in tmp_path.rglob("*.sol"))
    assert record.gaps == []


def test_a_soldeer_archive_that_is_not_https_is_refused(tmp_path):
    from blackheart.ingest.deps import vendor_soldeer_dependencies

    (tmp_path / "soldeer.lock").write_text(
        "[[dependencies]]\n"
        'name = "@openzeppelin-contracts"\n'
        'version = "5.4.0"\n'
        'url = "http://soldeer.example/oz.zip"\n'
        'checksum = "' + "0" * 64 + '"\n')
    record = vendor_soldeer_dependencies(tmp_path, fetch=lambda url: b"")
    assert record.solidity_files == 0
    assert record.gaps and "HTTPS" in record.gaps[0]
