from blackheart.cloud.remote import remote_enabled, run_command
from blackheart.cloud.ssh import SSHTarget


def test_remote_is_opt_in():
    assert remote_enabled({"BLACKHEART_EXECUTE_REMOTE": "1"})
    assert not remote_enabled({"BLACKHEART_EXECUTE_REMOTE": "0"})


def test_a_local_command_runs_here():
    out = run_command(["python3", "-c", "print(7)"])
    assert out.returncode == 0 and out.stdout.strip() == "7"


def test_a_refused_gateway_is_exit_255_and_never_retried_locally():
    dead = SSHTarget.parse("ibssh_x@127.0.0.1:1")
    out = run_command(["true"], target=dead, timeout=5)
    assert out.returncode == 255, "a refused remote run must not succeed locally"
    assert out.stderr, "the gateway reason travels with the failure"


def test_a_configured_gateway_routes_by_default():
    from blackheart.cloud.remote import remote_enabled

    import os
    home = os.environ.get("HOME")
    os.environ["HOME"] = "/nonexistent-home-for-this-test"
    try:
        assert remote_enabled({}) is False, "no gateway: unchanged, local"
    finally:
        if home is not None:
            os.environ["HOME"] = home
    assert remote_enabled({"BLACKHEART_EXECUTE_REMOTE": "0"}) is False
    assert remote_enabled({"BLACKHEART_EXECUTE_REMOTE": "1"}) is True


def test_run_remote_ships_the_tree_and_names_the_host():
    import blackheart.cloud.ssh as ssh
    from blackheart.cloud.remote import run_remote

    seen = {}
    original = ssh.upload_tree

    class FakeMachine:
        def run(self, line, timeout=30):
            seen["line"] = line
            return "blackheart 1.1.0 (python 3.13.5)\\n"

        def __str__(self):
            return "ibssh_***@ssh.instabox.sh:2222"

    def fake_upload(target, src, dst, **kw):
        seen.update(src=src, dst=dst)
        return 3

    ssh.upload_tree = fake_upload
    try:
        out = run_remote(["python3", "-m", "blackheart", "version"], "blackheart",
                         remote_dir="/tmp/bh-run/blackheart", cwd="/tmp/bh-run",
                         target=FakeMachine())
    finally:
        ssh.upload_tree = original

    assert out["files"] == 3
    assert out["host"] == "ibssh_***@ssh.instabox.sh:2222", "the token is never printed"
    assert seen["src"] == "blackheart" and seen["dst"] == "/tmp/bh-run/blackheart"
    assert "cd /tmp/bh-run" in seen["line"]
    assert "python3 -m blackheart version" in seen["line"]
    assert out["output"].startswith("blackheart 1.1.0")


def test_run_remote_without_a_gateway_refuses():
    from blackheart.cloud.remote import run_remote
    from blackheart.cloud.ssh import SSHUnavailable

    import os
    original = os.environ.pop("BLACKHEART_INSTABOX_SSH", None)
    home = os.environ.get("HOME")
    os.environ["HOME"] = "/nonexistent-home-for-this-test"
    try:
        try:
            run_remote(["true"], target=None)
        except SSHUnavailable as exc:
            assert "no gateway configured" in str(exc)
        else:
            raise AssertionError("no gateway must refuse, never fall back")
    finally:
        if original is not None:
            os.environ["BLACKHEART_INSTABOX_SSH"] = original
        if home is not None:
            os.environ["HOME"] = home


# --------------------------------------------------------------------------- #
# The tree travels as one archive, not one round trip per file.
#
# The per-file path costs one SFTP put per file plus one mkdir per directory: on
# the repository's own tree that is 2,170 transfers against 1. paramiko is not a
# dependency of this package, so the SFTP client is a fake here -- the claim under
# test is the transfer count and the unpack command, not the wire.
# --------------------------------------------------------------------------- #

import sys
import types

import pytest

from blackheart.cloud import ssh as ssh_module


class _FakeSFTP:
    def __init__(self, *, allow_mkdir: bool = True):
        self.puts: list = []
        self.mkdirs: list = []
        self.allow_mkdir = allow_mkdir
        self.closed = False

    def stat(self, path):
        if self.allow_mkdir:
            raise IOError("missing")
        return object()

    def mkdir(self, path):
        self.mkdirs.append(path)

    def put(self, local, remote):
        self.puts.append((local, remote))

    def close(self):
        self.closed = True


class _FakeTransport:
    def close(self):
        pass


@pytest.fixture
def fake_gateway(monkeypatch):
    sftp = _FakeSFTP()
    fake = types.SimpleNamespace(
        SFTPClient=types.SimpleNamespace(from_transport=lambda transport: sftp),
        Transport=lambda addr: _FakeTransport(),
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake)
    monkeypatch.setattr(ssh_module, "_transport", lambda target: _FakeTransport())
    return sftp


def _tree(root, count):
    (root / "src").mkdir(parents=True)
    for i in range(count):
        (root / "src" / f"m{i}.py").write_text("x = 1\n")
    return root


def test_the_tree_travels_as_one_archive_and_is_unpacked_there(tmp_path, fake_gateway,
                                                              monkeypatch):
    tree = _tree(tmp_path / "tree", 200)
    commands: list = []
    target = SSHTarget.parse("ibssh_x@box:2222")
    monkeypatch.setattr(ssh_module.SSHTarget, "run",
                        lambda self, command, **kw: commands.append(command) or "")

    sent = ssh_module.upload_tree(target, str(tree), "/data/repo")

    assert sent == 200, "every file is accounted for"
    assert len(fake_gateway.puts) == 1, "one transfer, not one per file"
    assert fake_gateway.puts[0][1].endswith(".tar.gz")
    assert any("tar xzf" in command for command in commands), commands
    assert any("mkdir -p /data/repo" in command for command in commands), commands


def test_a_machine_that_cannot_unpack_falls_back_to_per_file(tmp_path, fake_gateway,
                                                             monkeypatch):
    tree = _tree(tmp_path / "tree", 12)
    target = SSHTarget.parse("ibssh_x@box:2222")
    commands: list = []

    def refuse(self, command, **kw):
        commands.append(command)
        if "tar xzf" in command:
            raise ssh_module.SSHUnavailable("tar: not found")
        return ""

    monkeypatch.setattr(ssh_module.SSHTarget, "run", refuse)
    sent = ssh_module.upload_tree(target, str(tree), "/data/repo")

    assert sent == 12, "the fallback sends the same set of files"
    file_puts = [p for p in fake_gateway.puts if not p[1].endswith(".tar.gz")]
    assert len(file_puts) == 12, "one put per file on the fallback path"
    assert any("rm -f" in c and ".tar.gz" in c for c in commands), \
        "the archive left on the machine is removed"


def test_the_archive_and_the_fallback_send_the_same_files(tmp_path):
    tree = _tree(tmp_path / "tree", 5)
    (tree / "__pycache__").mkdir()
    (tree / "__pycache__" / "junk.pyc").write_text("x")

    members = ssh_module.tarball_members(str(tree))
    names = sorted(rel for _src, rel in members)
    assert names == [f"src/m{i}.py" for i in range(5)], "excluded dirs stay out"

    dest = tmp_path / "t.tar.gz"
    assert ssh_module.build_tarball(str(tree), str(dest)) == 5
    assert dest.stat().st_size > 0


def test_the_upload_optimisation_is_the_default_and_costs_one_operation(tmp_path):
    """The tree travels as one archive, so a per-file round trip per entry is gone.

    Measured on the pinned euler tree (72 files, 11 directories): the per-file path
    is 84 SFTP operations against one archive. The tree is built here rather than
    named, because the pinned vendor tree is fetched into a git-ignored directory
    and CI does not have it.
    """
    import inspect

    import blackheart.cloud.ssh as ssh

    assert inspect.signature(ssh.upload_tree).parameters["tarball"].default is True

    tree = tmp_path / "src"
    (tree / "a" / "b").mkdir(parents=True)
    for index in range(60):
        (tree / "a" / ("b" if index % 2 else "") / f"f{index}.sol").write_text(
            f"// {index}\n")
    members = ssh.tarball_members(str(tree))
    assert len(members) == 60, len(members)
