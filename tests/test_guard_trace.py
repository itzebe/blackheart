"""The guard trace: a handler that exists is not an endpoint that is reachable.

Pins the fix for the false-positive class where a handler (e.g. a `debug_*` RPC
method) was read as "exposed without authorization" while the production server
wrapped it in auth middleware. `evaluate_exposure` must SUPPRESS an
"exposed endpoint" lead when an authorization construct wraps the service, and
must treat a test-only guard as not-a-guard.
"""

from blackheart.guard_trace import evaluate_exposure, guard_status


def _write(root, rel, body):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")


def test_guarded_service_suppresses_an_exposure_lead(tmp_path):
    _write(tmp_path, "rpc/server_middleware.go",
           "func setup() {\n"
           "\trpc.HookHandleCallMsg(middlewares.Auth())\n"
           "\trpc.HookHandleCallMsg(middlewares.Allowlists)\n"
           "\trpc.HookHandleCallMsg(middlewares.QpsRateLimit)\n"
           "}\n")
    d = evaluate_exposure(tmp_path)
    assert d["guard_status"] == "GUARDED"
    assert d["verdict"] == "SUPPRESSED"
    assert d["guard_count"] >= 3


def test_unguarded_service_is_still_only_a_lead(tmp_path):
    _write(tmp_path, "rpc/server.go", "func setup() {\n\trpc.NewServer()\n}\n")
    d = evaluate_exposure(tmp_path)
    assert d["guard_status"] == "UNGUARDED"
    assert d["verdict"] == "LEAD"  # a lead, never a finding


def test_a_test_only_guard_is_not_a_guard(tmp_path):
    _write(tmp_path, "rpc/server_test.go",
           "rpc.HookHandleCallMsg(middlewares.Allowlists)\n")
    assert guard_status(tmp_path) == "UNGUARDED"


def test_web_frameworks_are_recognised(tmp_path):
    _write(tmp_path, "app.py", "@app.route('/x')\n@login_required\ndef x():\n    return 'ok'\n")
    assert guard_status(tmp_path) == "GUARDED"
    _write(tmp_path, "web.ts", "router.use(requireAuth)\n")
    assert evaluate_exposure(tmp_path)["verdict"] == "SUPPRESSED"


def test_missing_path_is_unknown_not_clean(tmp_path):
    assert guard_status(tmp_path / "does-not-exist") == "UNKNOWN"
