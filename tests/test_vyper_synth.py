"""Vyper modules reach the same model, certifier and invariant as Solidity."""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.vyper_synth import synthesize_vyper, vyper_to_surface

VULNERABLE = """
owner: public(address)
balanceOf: public(HashMap[address, uint256])
totalSupply: public(uint256)

@external
def deposit(amount: uint256):
    self.balanceOf[msg.sender] += amount
    self.totalSupply += amount

@external
def set_owner(new_owner: address):
    self.owner = new_owner

@external
def drain():
    assert msg.sender == self.owner
    self.totalSupply = 0
"""

GUARDED = VULNERABLE.replace(
    "def set_owner(new_owner: address):\n    self.owner = new_owner",
    "def set_owner(new_owner: address):\n    assert msg.sender == self.owner\n    self.owner = new_owner",
)


def test_the_surface_is_translated_without_guessing():
    surface = vyper_to_surface(VULNERABLE, name="Vault")
    names = {f.name for f in surface.functions}
    assert {"deposit", "set_owner", "drain"} <= names
    setter = next(f for f in surface.functions if f.name == "set_owner")
    assert setter.visibility == "external"
    assert setter.params == ("address new_owner",)
    drain = next(f for f in surface.functions if f.name == "drain")
    assert "require(msg.sender == owner)" in drain.body


def test_the_unguarded_setter_reaches_the_owner_only_drain():
    target, report = synthesize_vyper(VULNERABLE, name="Vault")
    assert "set_owner" in report.modelled_ops
    cert = certify(target, CertifyConfig(max_depth=4, price_findings=False))
    assert cert.broke
    assert any(v["invariant_id"] == "authorization:owner"
               for v in cert.violations)
    sequences = [[step["action"] for step in v["minimal_sequence"]]
                 for v in cert.violations]
    assert any("set_owner" in actions and "drain" in actions
               for actions in sequences)


def test_the_guarded_setter_keeps_the_drain_unreachable():
    target, _ = synthesize_vyper(GUARDED, name="Vault")
    assert not certify_exhaustive(target, max_depth=4).proven


def test_an_unreadable_construct_is_marked_unmodelled():
    source = """
@external
def loop():
    for i in range(10):
        self.x = i
"""
    _, report = synthesize_vyper(source)
    assert "loop" in report.unmodelled_ops


def test_control_flow_locals_and_events_are_modelled():
    # if/elif/else, a bounded ``for i in range(N)``, Vyper ``name: type = v``
    # locals, and a ``log`` event (no state effect) all reach the model.
    src = '''
balances: public(uint256[2])
total: public(uint256)

@external
def add(i: uint256, x: uint256):
    if i < 2:
        self.balances[i] += x
        self.total += x

@external
def sum_all() -> uint256:
    s: uint256 = 0
    for k in range(2):
        s += self.balances[k]
    return s

@external
def branchy(i: uint256, x: uint256):
    if i == 0:
        self.total += x
    elif i == 1:
        self.total -= x
    else:
        self.total = 0

@external
def emit_only(x: uint256):
    self.total += x
    log Ping(x)
'''
    _, report = synthesize_vyper(src, name="Flow")
    for name in ("add", "sum_all", "branchy", "emit_only"):
        assert name in report.modelled_ops


def test_a_param_bounded_loop_is_modelled_with_a_guard():
    # A loop bound on a parameter is capped to the model's bound and guarded, so
    # it is explored rather than silently unrolled short. (A literal beyond the
    # bound stays unmodelled -- see the range(10) test above.)
    src = '''
@external
def loop(n: uint256):
    for i in range(n):
        self.x = i
'''
    _, report = synthesize_vyper(src)
    assert "loop" in report.modelled_ops


def test_vyper_guards_in_lists_and_internal_calls_are_lowered():
    # ``x not in [self, empty(address)]``, ``and``/``or`` and a call to an
    # internal helper all reach the model instead of dropping the operation.
    src = '''
balanceOf: public(HashMap[address, uint256])
totalSupply: public(uint256)

@internal
def _move(a: address, b: address, v: uint256):
    self.balanceOf[a] -= v
    self.balanceOf[b] += v

@external
def mint(_to: address, value: uint256):
    assert _to not in [self, empty(address)]
    self.balanceOf[_to] += value
    self.totalSupply += value

@external
def transfer(b: address, v: uint256):
    self._move(msg.sender, b, v)
'''
    _, report = synthesize_vyper(src, name="Guards")
    assert "mint" in report.modelled_ops
    assert "transfer" in report.modelled_ops


def test_tuple_unpacking_from_an_internal_call_is_modelled():
    # ``a, b = self._two(x)`` binds both returns; the model wants ``(a, b) =``.
    src = '''
total: public(uint256)
@internal
def _two(x: uint256) -> (uint256, uint256):
    return x, x + 1
@external
def f(x: uint256):
    a: uint256 = 0
    b: uint256 = 0
    a, b = self._two(x)
    self.total = a + b
'''
    _, report = synthesize_vyper(src, name="Tuple")
    assert "f" in report.modelled_ops


def test_a_tail_call_to_a_modelled_helper_is_modelled():
    src = '''
total: public(uint256)
@internal
def _bump(x: uint256) -> uint256:
    self.total += x
    return x
@external
def outer(x: uint256) -> uint256:
    return self._bump(x)
'''
    _, report = synthesize_vyper(src, name="Tail")
    assert "outer" in report.modelled_ops


def test_a_tail_call_to_an_unmodelled_helper_is_unmodelled():
    # Delegating to a helper the model cannot represent is a gap, not a no-op
    # that reads as clean.
    src = '''
total: public(uint256)
@internal
def _hard(n: uint256) -> uint256:
    for i in range(20):
        self.total += i
    return n
@external
def outer(n: uint256) -> uint256:
    return self._hard(n)
'''
    _, report = synthesize_vyper(src, name="Tail")
    assert "outer" in report.unmodelled_ops


def test_a_file_level_constant_is_resolved():
    # A ``constant`` is compile-time; ``x * PRECISION`` must model, not fail
    # closed on an unresolved identifier.
    src = '''
PRECISION: constant(uint256) = 10 ** 18
total: public(uint256)
@external
def f(x: uint256):
    self.total = x * PRECISION
'''
    _, report = synthesize_vyper(src, name="Const")
    assert "f" in report.modelled_ops


def test_a_constructor_is_not_an_attacker_operation():
    # ``__init__`` runs at deployment. Modelling it as an operation let an
    # unprivileged actor "call" the constructor, take the admin slot and break
    # ``authorization:admin`` -- a false lead on every Vyper contract with a
    # guarded setter.
    source = """
admin: public(address)

@external
def __init__(admin: address):
    self.admin = admin

@external
def set_admin(admin: address):
    assert msg.sender == self.admin
    self.admin = admin
"""
    target, report = synthesize_vyper(source, name="Policy")
    assert "__init__" not in report.modelled_ops
    cert = certify(target, CertifyConfig(max_depth=3, price_findings=False))
    assert not any(v["invariant_id"] == "authorization:admin"
                   for v in cert.violations)


def test_membership_guards_and_capitalised_booleans_are_lowered():
    # ``x in [a, b]`` is how Vyper writes an admin set, and the list can hold an
    # indexed slot; ``True``/``False`` are Vyper spellings. Unlowered, each one
    # makes the guard unreadable and the operation unmodelled.
    source = '''
flag: public(bool)
admin: public(address)
emergency: public(address)
gauge_manager: public(HashMap[address, address])

@external
def toggle():
    self.flag = not self.flag

@external
def set_admin(new_admin: address):
    assert msg.sender in [self.admin, self.emergency, self.gauge_manager[new_admin]]
    self.admin = new_admin
'''
    surface = vyper_to_surface(source, name="Guard")
    bodies = {f.name: f.body for f in surface.functions}
    assert bodies["toggle"].replace(" ", "") == "flag=!flag"
    assert "msg.sender == gauge_manager[new_admin]" in bodies["set_admin"]
    assert " in [" not in bodies["set_admin"]
    _target, report = synthesize_vyper(source, name="Guard")
    assert {"toggle", "set_admin"} <= set(report.modelled_ops)


def test_vyper_call_keywords_are_not_part_of_the_call():
    source = '''
@external
def ping(other: address) -> uint256:
    return staticcall IPing(other).ping()
'''
    surface = vyper_to_surface(source, name="P")
    body = surface.functions[0].body
    assert "staticcall" not in body
    assert "IPing(other).ping()" in body


def test_not_in_is_not_mangled_into_a_bang_in():
    from blackheart.ingest.vyper_synth import vyper_to_surface

    src = (
        "admins: public(address[2])\n"
        "x: public(uint256)\n\n"
        "@external\n"
        "def f(_a: address):\n"
        "    assert _a not in self.admins\n"
        "    assert _a in [self.admins[0], self.admins[1]]\n"
        "    self.x = 1\n"
    )
    contract = vyper_to_surface(src, "T", "T.vy")
    body = next(f.body for f in contract.functions if f.name == "f")
    assert "! in" not in body
