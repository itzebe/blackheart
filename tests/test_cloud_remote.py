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
