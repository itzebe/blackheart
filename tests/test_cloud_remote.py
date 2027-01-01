from blackheart.cloud.remote import remote_enabled, run_command
from blackheart.cloud.ssh import SSHTarget


def test_remote_is_opt_in():
    assert remote_enabled({"BLACKHEART_EXECUTE_REMOTE": "1"})
    assert not remote_enabled({"BLACKHEART_EXECUTE_REMOTE": "0"})
    assert not remote_enabled({})


def test_a_local_command_runs_here():
    out = run_command(["python3", "-c", "print(7)"])
    assert out.returncode == 0 and out.stdout.strip() == "7"


def test_a_refused_gateway_is_exit_255_and_never_retried_locally():
    dead = SSHTarget.parse("ibssh_x@127.0.0.1:1")
    out = run_command(["true"], target=dead, timeout=5)
    assert out.returncode == 255, "a refused remote run must not succeed locally"
    assert out.stderr, "the gateway reason travels with the failure"
