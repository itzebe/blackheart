"""Tests for the Mission-03 independent corpus (real third-party applications).

These prove the corpus *mechanism* end to end without Docker: a local HTTP server
reproduces VAmPI's semantics (its exact route shapes, its ``vulnerable`` switch,
and its mass-assignment and BOLA flaws, read from the pinned upstream source), and
the unchanged engine drives it through the same :class:`CorpusHttpAdapter` it uses
against the real container.

A separate, environment-gated test exercises the *real* VAmPI container when it is
running (``BLACKHEART_CORPUS_VAMPI`` env vars), so the container path is verified
when an operator has it up and skipped honestly when they do not. No test here
substitutes a mock for the target: the in-process server is a real HTTP server the
engine really calls over a socket.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackheart.statespace.corpus import (
    CorpusAppSpec,
    CorpusHttpAdapter,
    corpus_scope,
    reexecute_minimal,
    run_case,
    score,
)
from blackheart.statespace.explore import ExploreConfig
from blackheart.statespace.corpus.vampi import (
    GROUND_TRUTH,
    INVARIANTS,
    OPS,
    _parse_state,
    bootstrap as vampi_bootstrap,
)


# --------------------------------------------------------------------------- #
# A local reproduction of VAmPI's semantics (route shapes + flaws from the
# pinned upstream source). This is a real HTTP server, not a mock.
# --------------------------------------------------------------------------- #

_BOOTSTRAP = {"name1": ("pass1", False), "name2": ("pass2", False), "admin": ("pass1", True)}


class _VampiLikeHandler(BaseHTTPRequestHandler):
    # Shared per-server state lives on the *class* (each server gets its own
    # subclass), so it survives across the per-request handler instances.
    vulnerable = True
    users: dict = {}
    tokens: dict = {}

    def log_message(self, *a):  # silence
        pass

    @property
    def _store(self):
        return type(self).users

    @property
    def _tokens(self):
        return type(self).tokens

    def _send(self, obj, status=200):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def _auth(self):
        h = self.headers.get("Authorization", "")
        token = h.split(" ")[1] if h.startswith("Bearer ") else ""
        return self._tokens.get(token)  # username or None

    # -- routes ---------------------------------------------------------- #
    def do_GET(self):
        if self.path == "/createdb":
            type(self).users = {u: [p, a] for u, (p, a) in _BOOTSTRAP.items()}
            type(self).tokens = {}
            return self._send({"message": "Database populated."})
        if self.path == "/users/v1/_debug":
            return self._send({"users": [{"username": u, "password": p, "admin": a}
                                         for u, (p, a) in self._store.items()]})
        if self.path.startswith("/users/v1/"):
            who = self._auth()
            if not who:
                return self._send({"detail": "No authorization token provided", "status": 401}, 401)
            name = self.path[len("/users/v1/"):]
            if name not in self._store:
                return self._send({"status": "fail", "message": "User not found"}, 404)
            return self._send({"username": name, "email": f"{name}@x.com"})
        self._send({"status": "fail", "message": "not found"}, 404)

    def do_POST(self):
        if self.path == "/users/v1/register":
            d = self._body()
            if d.get("username") in self._store:
                return self._send({"status": "fail", "message": "User already exists."})
            admin = bool(d.get("admin")) if (self.vulnerable and "admin" in d) else False
            self._store[d["username"]] = [d["password"], admin]
            return self._send({"status": "success",
                               "message": "Successfully registered."})
        if self.path == "/users/v1/login":
            d = self._body()
            u = d.get("username")
            if u in self._store and self._store[u][0] == d.get("password"):
                tok = f"tok-{u}-{len(self._tokens)}"
                self._tokens[tok] = u
                return self._send({"auth_token": tok})
            return self._send({"status": "fail", "message": "Username or Password Incorrect!"})
        self._send({"status": "fail", "message": "not found"}, 404)

    def do_PUT(self):
        if self.path.startswith("/users/v1/") and self.path.endswith("/password"):
            who = self._auth()
            if not who:
                return self._send({"detail": "No authorization token provided", "status": 401}, 401)
            name = self.path[len("/users/v1/"):-len("/password")]
            if name not in self._store:
                return self._send({"status": "fail", "message": "User Not Found"}, 400)
            # vulnerable: acts on the path user; secure: acts on the caller
            target = name if self.vulnerable else who
            if target in self._store:
                self._store[target][0] = self._body().get("password")
            return self._send({"status": "success", "Password": "Updated."})
        self._send({"status": "fail", "message": "not found"}, 404)

    def do_DELETE(self):
        if self.path.startswith("/users/v1/"):
            who = self._auth()
            if not who:
                return self._send({"detail": "No authorization token provided", "status": 401}, 401)
            if not self._store.get(who, [None, False])[1]:
                return self._send({"status": "fail", "message": "Only Admins may delete users!"}, 401)
            name = self.path[len("/users/v1/"):]
            self._store.pop(name, None)
            return self._send({"status": "success", "message": f"{name} deleted"})
        self._send({"status": "fail", "message": "not found"}, 404)




def _serve(vulnerable: bool):
    # A fresh subclass per server gives each server its own isolated class-level
    # state (users/tokens), so the two builds never share data.
    handler = type("H", (_VampiLikeHandler,), {"vulnerable": vulnerable,
                                               "users": {}, "tokens": {}})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


@pytest.fixture
def vampi_like():
    srv, port = _serve(vulnerable=True)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


@pytest.fixture
def vampi_like_secure():
    srv, port = _serve(vulnerable=False)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


def _spec(base_url: str, variant: str) -> CorpusAppSpec:
    return CorpusAppSpec(
        name=f"vampi-like-{variant}", group="development",
        upstream="https://github.com/erev0s/VAmPI", pinned="test", licence="MIT",
        variant=variant, base_url=base_url,
        summary="local VAmPI reproduction", roles={"attacker": ("user",),
                                                   "victim": ("user",), "admin": ("admin",)},
        actors={"attacker": {"username": "attacker", "password": "attackerpass1"},
                "victim": {"username": "victim", "password": "victimpass1"}},
        ops=OPS, invariants=INVARIANTS, state_path="/users/v1/_debug",
        state_parser=_parse_state,
        reset_paths=[("GET", "/createdb")], bootstrap=vampi_bootstrap,
        ground_truth=list(GROUND_TRUTH), post_login_ops=("register",),
        login_path="/users/v1/login",
    )


# --------------------------------------------------------------------------- #
# The differential: vulnerable is found, secure stays quiet
# --------------------------------------------------------------------------- #

def test_corpus_discovers_real_flaws_on_vulnerable(vampi_like):
    res, _ = run_case(_spec(vampi_like, "vulnerable"), cfg=ExploreConfig(seed=0, max_steps=4))
    assert res.executed and not res.errors
    detected = set(res.detected_invariants)
    assert {"no-self-granted-admin", "protected-password-intact"} <= detected
    # the multi-step chain (self-register an admin, then delete) must be found
    assert "bootstrap-accounts-intact" in detected
    chain = [s for s in res.minimal_sequences
             if len(s) >= 2 and s[0][1] == "register" and s[-1][1] == "delete_user"]
    assert chain, "the chained privilege escalation was not reported as a sequence"


def test_corpus_stays_quiet_on_secure(vampi_like_secure):
    res, _ = run_case(_spec(vampi_like_secure, "secure"), cfg=ExploreConfig(seed=0, max_steps=4))
    assert res.executed and not res.errors
    assert res.detected_invariants == [], (
        f"false positives on the secure build: {res.detected_invariants}")


def test_corpus_differential_with_control(vampi_like, vampi_like_secure):
    """Verification with the opposite build as control keeps all TPs and no FPs."""
    vul = _spec(vampi_like, "vulnerable")
    res, _ = run_case(vul, cfg=ExploreConfig(seed=0, max_steps=4),
                      control=_spec(vampi_like_secure, "secure"))
    score(res, vul)
    assert res.false_positives == []
    assert {"no-self-granted-admin", "protected-password-intact",
            "bootstrap-accounts-intact"} <= set(res.true_positives)
    assert res.false_negatives == []


def test_score_secure_expects_nothing(vampi_like_secure):
    spec = _spec(vampi_like_secure, "secure")
    res, _ = run_case(spec, cfg=ExploreConfig(seed=0, max_steps=3))
    score(res, spec)
    assert res.ground_truth_invariants == [] and res.false_negatives == []


# --------------------------------------------------------------------------- #
# Fail-closed: an unobserved state is never a violation (regression)
# --------------------------------------------------------------------------- #

def test_unobserved_state_is_not_a_violation():
    """A target whose state cannot be read must not be scored as violating."""
    from blackheart.statespace.model import violated
    from blackheart.invariants.engine import InvariantSpec

    invs = [InvariantSpec("x", "bootstrap accounts intact",
                          lambda s: bool(s.get("accounts")), "high")]
    assert violated({"accounts": ["a"]}, invs) == []
    assert violated({"accounts": []}, invs) == ["x"]
    # unobserved -> unknown, NOT violated
    assert violated({"_observed": False}, invs) == []


def test_snapshot_marks_unreachable_target_unobserved():
    """A dead target's snapshot is unobserved, not an empty (violating) state."""
    spec = _spec("http://127.0.0.1:9", "vulnerable")   # nothing listens on :9
    ad = CorpusHttpAdapter(spec, corpus_scope(spec), timeout=0.5)
    ad.load()
    snap = ad.snapshot()
    assert snap.get("_observed") is False


# --------------------------------------------------------------------------- #
# Independent reproduction of a claimed sequence
# --------------------------------------------------------------------------- #

def test_reexecute_minimal_reproduces_chain(vampi_like):
    ok, _ = reexecute_minimal(_spec(vampi_like, "vulnerable"),
                              [["attacker", "register"], ["attacker", "delete_user"]])
    assert ok is True


def test_reexecute_minimal_on_secure_does_not_reproduce(vampi_like_secure):
    ok, _ = reexecute_minimal(_spec(vampi_like_secure, "secure"),
                              [["attacker", "register"], ["attacker", "delete_user"]])
    assert ok is False


# --------------------------------------------------------------------------- #
# Model provenance: every op/invariant cites a source (auditable spec)
# --------------------------------------------------------------------------- #

def test_every_corpus_op_and_invariant_cites_a_source():
    assert OPS and INVARIANTS
    for op in OPS:
        assert op.source, f"{op.name} has no source citation"
    for inv in INVARIANTS:
        assert inv.source, f"{inv.inv_id} has no source citation"


# --------------------------------------------------------------------------- #
# Real container (environment-gated; skipped honestly when not deployed)
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(
    not (os.environ.get("BLACKHEART_CORPUS_VAMPI_VULN")
         and os.environ.get("BLACKHEART_CORPUS_VAMPI_SEC")),
    reason="real VAmPI containers not deployed (set BLACKHEART_CORPUS_VAMPI_VULN/_SEC)")
def test_real_vampi_container_differential():
    from blackheart.statespace.corpus.vampi import make_spec

    vul = make_spec(base_url=os.environ["BLACKHEART_CORPUS_VAMPI_VULN"], variant="vulnerable")
    sec = make_spec(base_url=os.environ["BLACKHEART_CORPUS_VAMPI_SEC"], variant="secure")
    rv, _ = run_case(vul, cfg=ExploreConfig(seed=0, max_steps=4), control=sec)
    score(rv, vul)
    assert rv.false_positives == []
    assert {"no-self-granted-admin", "protected-password-intact",
            "bootstrap-accounts-intact"} <= set(rv.true_positives)
    rs, _ = run_case(sec, cfg=ExploreConfig(seed=0, max_steps=4), control=vul)
    score(rs, sec)
    assert rs.false_positives == []
