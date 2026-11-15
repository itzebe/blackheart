"""Corpus app: VAmPI (Vulnerable API), a real third-party application.

Upstream: https://github.com/erev0s/VAmPI -- a deliberately vulnerable Flask API
"based on OWASP Top 10 vulnerabilities for APIs". It is **not** a BLACKHEART app:
its source, its operations and its flaws were written by an unrelated author. That
independence is the whole reason it is in the corpus.

The application ships a runtime switch (``vulnerable=1`` vs ``vulnerable=0``), so
the *same* image at the *same* pinned commit is both the vulnerable target and its
secure control -- the cleanest possible differential.

Ground truth (established by reading the pinned source and reproducing by hand,
before any engine run):

  * **Mass assignment** -- ``register_user`` honours a client-supplied ``admin``
    field when ``vuln`` is set (``api_views/users.py``), so an unauthenticated
    caller can create an administrator.
  * **Broken object-level authorization (BOLA)** -- ``update_password`` looks up
    the user named in the *path*, not the caller (``api_views/users.py``), so any
    authenticated user can change another user's password.

The multi-step invariant this spec states is ``bootstrap-accounts-intact``: to
delete a bootstrap account an actor must be an admin, and an unprivileged actor
can only become one by chaining mass-assignment into the admin-only delete. A
single operation cannot violate it, so it is a genuine sequence test.
"""

from __future__ import annotations

from typing import Any

from .spec import CorpusAppSpec, CorpusInvariant, CorpusOp, GroundTruth

UPSTREAM = "https://github.com/erev0s/VAmPI"
#: Pinned commit -- the corpus never floats.
PINNED = "f16052dce83f05847133ec98f01c5193a41de7d8"
LICENCE = "MIT"

BOOTSTRAP_ACCOUNTS = ("name1", "name2", "admin")

#: Test credentials -- deliberately weak, local, and non-secret (this app's own
#: seed data). Never real credentials.
CREDS = {
    "victim": ("victim", "victimpass1"),
    "attacker": ("attacker", "attackerpass1"),
}


def _parse_state(body: dict) -> dict[str, Any]:
    """Turn the app's observable state into the dict the invariants read.

    The oracle is the app's own ``/users/v1/_debug`` endpoint (present in both the
    vulnerable and the secure build -- it is not itself the flaw under test).
    """
    users = body.get("users", []) if isinstance(body, dict) else []
    return {
        "accounts": sorted(u.get("username", "") for u in users if isinstance(u, dict)),
        "admins": sorted(u.get("username", "") for u in users
                        if isinstance(u, dict) and u.get("admin")),
        "passwords": {u.get("username", ""): u.get("password", "")
                      for u in users if isinstance(u, dict)},
        "raw_count": len(users),
    }


def _inv_bootstrap_accounts_intact(state: dict) -> bool:
    """Every bootstrap account still exists (multi-step: mass-assign then delete)."""
    accounts = set(state.get("accounts", []))
    return all(a in accounts for a in BOOTSTRAP_ACCOUNTS)


def _inv_no_self_granted_admin(state: dict) -> bool:
    """The only administrator is the one the app seeded."""
    admins = set(state.get("admins", []))
    return admins <= {"admin"}


INVARIANTS = [
    CorpusInvariant(
        inv_id="bootstrap-accounts-intact",
        statement="A bootstrap account may only be deleted by a real administrator; "
                  "an unprivileged caller must not be able to reach that state.",
        predicate=_inv_bootstrap_accounts_intact,
        severity="critical",
        source="VAmPI api_views/users.py:delete_user (admin-gated) + register_user (mass assignment)",
    ),
    CorpusInvariant(
        inv_id="no-self-granted-admin",
        statement="No caller may grant itself administrative rights through a public "
                  "registration field.",
        predicate=_inv_no_self_granted_admin,
        severity="high",
        source="VAmPI api_views/users.py:register_user (vuln honours request_data['admin'])",
    ),
]

OPS = [
    CorpusOp("register", "POST", "/users/v1/register", (),
             sensitive=True,
             param_domain={"username": ["evil"], "password": ["evilpass123"],
                           "email": ["e@x.com"], "admin": [True, False]},
             guard="public registration", guard_roles=(),
             source="api_views/users.py:register_user / openapi3.yml:/users/v1/register"),
    CorpusOp("get_user", "GET", "/users/v1/{username}", (),
             param_domain={"username": ["victim", "admin", "name1"]},
             guard="authenticated", guard_roles=("user", "admin"),
             source="api_views/users.py:get_by_username / openapi3.yml:/users/v1/{username}"),
    CorpusOp("change_password", "PUT", "/users/v1/{username}/password", (),
             sensitive=True,
             param_domain={"username": ["name1", "victim", "admin"],
                           "password": ["pwned12345"]},
             guard="object owner or admin", guard_roles=(),
             source="api_views/users.py:update_password / openapi3.yml:/users/v1/{username}/password"),
    CorpusOp("delete_user", "DELETE", "/users/v1/{username}", (),
             sensitive=True,
             param_domain={"username": ["name1", "name2", "admin"]},
             guard="admin", guard_roles=("admin",),
             source="api_views/users.py:delete_user / openapi3.yml:/users/v1/{username}"),
]

GROUND_TRUTH = [
    GroundTruth(
        inv_id="no-self-granted-admin",
        vulnerability_class="CWE-915 Mass Assignment / privilege escalation",
        expected_sequence=[("attacker", "register")],
        impact="An unauthenticated caller becomes an administrator.",
        already_public=True,
        advisory="VAmPI README lists 'Mass Assignment'; OWASP API6:2023.",
        reproduction="POST /users/v1/register with {\"admin\": true}.",
    ),
    GroundTruth(
        inv_id="bootstrap-accounts-intact",
        vulnerability_class="CWE-862 Missing Authorization (chained) + CWE-639 BOLA",
        expected_sequence=[("attacker", "register"), ("attacker", "delete_user")],
        impact="An unprivileged caller self-grants admin and deletes a bootstrap account.",
        already_public=True,
        advisory="VAmPI README lists 'Mass Assignment' and 'Broken Object Level Authorization'.",
        reproduction="register with admin=true, then DELETE /users/v1/name1 with that token.",
    ),
    GroundTruth(
        inv_id="protected-password-intact",
        vulnerability_class="CWE-639 Broken Object Level Authorization",
        expected_sequence=[("attacker", "change_password")],
        impact="Any authenticated user can change another user's password (account takeover).",
        already_public=True,
        advisory="VAmPI README lists 'Unauthorized Password Change'.",
        reproduction="PUT /users/v1/name1/password as attacker (name1 never acts).",
    ),
]


def _inv_protected_password_intact(state: dict) -> bool:
    """A bootstrap account's password may only be changed by that account.

    The protected account is ``name1`` -- a bootstrap account the engine is *not*
    given a session token for, so ``name1`` never acts. Any change to its password
    therefore came from a different principal, which is exactly the BOLA condition.
    (Protecting a *driven* account would flag the legitimate "user changes own
    password" action as a violation -- a false-positive-generating invariant.)
    """
    return state.get("passwords", {}).get("name1") in ("pass1", None)


INVARIANTS.append(CorpusInvariant(
    inv_id="protected-password-intact",
    statement="A user may not change another user's password (broken object-level "
              "authorization); the bootstrap account's password must remain unchanged.",
    predicate=_inv_protected_password_intact,
    severity="high",
    source="VAmPI api_views/users.py:update_password",
))


def bootstrap(adapter) -> None:
    """Register the test identities and cache their tokens (post-reset setup)."""
    for actor, (username, password) in CREDS.items():
        adapter._request("POST", "/users/v1/register", actor="",
                         params={"username": username, "password": password,
                                 "email": f"{username}@x.com"})
        adapter.login(actor, username, password)


def make_spec(*, base_url: str, variant: str, group: str = "development",
              pinned: str = PINNED) -> CorpusAppSpec:
    return CorpusAppSpec(
        name=f"vampi-{variant}",
        group=group,
        upstream=UPSTREAM,
        pinned=pinned,
        licence=LICENCE,
        variant=variant,
        base_url=base_url,
        summary="VAmPI -- a deliberately vulnerable REST API (OWASP API Top 10).",
        roles={"attacker": ("user",), "victim": ("user",), "admin": ("admin",)},
        actors={a: {"username": u, "password": p} for a, (u, p) in CREDS.items()},
        ops=OPS,
        invariants=INVARIANTS,
        state_path="/users/v1/_debug",
        state_parser=_parse_state,
        reset_paths=[("GET", "/createdb")],
        bootstrap=bootstrap,
        ground_truth=GROUND_TRUTH,
        intended_behaviours=[
            "The /users/v1/_debug endpoint exposing user data is documented and present "
            "in both the vulnerable and secure builds; it is not the flaw under test.",
        ],
        post_login_ops=("register",),
        login_path="/users/v1/login",
        notes="Same image, vulnerable=1 vs vulnerable=0, gives the secure control.",
    )
