"""Sibling access-control asymmetry: a check on one path, missing on the next.

The VeryLazyTech habit applied to contracts. These tests pin the positive case
(an unguarded ``setAdmin`` beside a guarded ``setAdminSafe``) and the soundness
negatives: a guarded twin, only-guarded writers, a self-transfer ``msg.sender``
comparison (a parameter, not a guard), and a non-authority slot are never leads.
"""

from blackheart.ingest.guard_asymmetry import (
    find_contract_asymmetries,
    guard_kind,
    scan_tree,
    written_slots,
)
from blackheart.ingest.solidity import scan_source


def _contract(src):
    return next(c for c in scan_source(src, "X.sol") if c.kind == "contract")


def _leads(src):
    return find_contract_asymmetries(_contract(src))


_VULN = """
pragma solidity ^0.8.19;
contract V {
    address public owner;
    address public admin;
    uint256 public fee;
    constructor() { owner = msg.sender; admin = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function transferOwnership(address n) external onlyOwner { owner = n; }
    function setAdminSafe(address n) external onlyOwner { admin = n; }
    function setAdmin(address n) external { admin = n; }
    function setFeeSafe(uint256 f) external onlyOwner { fee = f; }
    function setFee(uint256 f) external { fee = f; }
}
"""


def test_unguarded_admin_setter_beside_guarded_is_a_lead():
    leads = _leads(_VULN)
    admin = next(lead for lead in leads if lead.slot == "admin")
    assert admin.guarded == ("setAdminSafe",)
    assert admin.unguarded == ("setAdmin",)
    assert admin.guard_kinds == ("owner",)
    assert "not a finding" in admin.render()


def test_an_unguarded_config_setter_beside_a_guarded_one_is_a_lead():
    # ``fee`` is not authority-named, but it is a configuration: every writer
    # *sets* it and one of them is gated. That is the same question as ``admin``.
    leads = _leads(_VULN)
    fee = next(lead for lead in leads if lead.slot == "fee")
    assert fee.guarded == ("setFeeSafe",)
    assert fee.unguarded == ("setFee",)
    assert fee.guard_kinds == ("owner",)


def test_a_per_actor_ledger_is_not_compared():
    # A guarded mint beside an unguarded transfer writes a mapping and a running
    # total: normal token behaviour, never an authority asymmetry.
    src = """
pragma solidity ^0.8.19;
contract T {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function mint(address to, uint256 a) external onlyOwner { balances[to] += a; totalSupply += a; }
    function transfer(address to, uint256 a) external { balances[msg.sender] -= a; balances[to] += a; }
}
"""
    assert _leads(src) == []


def test_a_counter_written_by_an_unguarded_operation_is_not_a_config_slot():
    # ``owed`` is moved by ``+=`` in a guarded sync and in an unguarded claim:
    # accounting, not a configuration the author gated.
    src = """
pragma solidity ^0.8.19;
contract C {
    address public owner;
    uint256 public owed;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function sync(uint256 a) external onlyOwner { owed += a; }
    function claim(uint256 a) external { owed += a; }
}
"""
    assert _leads(src) == []


def test_guarded_twin_has_no_lead():
    src = _VULN.replace(
        "function setAdmin(address n) external { admin = n; }",
        "function setAdmin(address n) external onlyOwner { admin = n; }",
    ).replace(
        "function setFee(uint256 f) external { fee = f; }",
        "function setFee(uint256 f) external onlyOwner { fee = f; }",
    )
    assert _leads(src) == []


def test_only_guarded_writers_has_no_lead():
    src = """
pragma solidity ^0.8.19;
contract N {
    address public owner;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function transferOwnership(address n) external onlyOwner { owner = n; }
}
"""
    assert _leads(src) == []


def test_self_transfer_comparison_is_not_a_guard():
    # require(msg.sender == to) compares to a parameter, not access control.
    src = """
pragma solidity ^0.8.19;
contract P {
    address public owner;
    mapping(address => uint256) public bal;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function transfer(address to, uint256 a) external { require(msg.sender == to, "self"); bal[to] += a; }
}
"""
    assert _leads(src) == []
    contract = _contract(src)
    transfer = next(f for f in contract.functions if f.name == "transfer")
    assert guard_kind(transfer, contract) is None


def test_role_guard_counts_and_signature_guard_is_recognised():
    src = """
pragma solidity ^0.8.19;
contract R {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    address public minter;
    address public admin;
    function setMinterSafe(address m) external { require(hasRole(MINTER_ROLE, msg.sender), "no"); minter = m; }
    function setMinter(address m) external { minter = m; }
}
"""
    leads = _leads(src)
    assert [lead.slot for lead in leads] == ["minter"]
    assert leads[0].guard_kinds == ("role",)


def test_written_slots_distinguishes_comparison_from_assignment():
    src = """
pragma solidity ^0.8.19;
contract W {
    uint256 public a;
    uint256 public b;
    function f(uint256 x) external { if (x == a) { b = x; } a += x; }
}
"""
    contract = _contract(src)
    f = next(fn for fn in contract.functions if fn.name == "f")
    assert written_slots(f, contract) == {"a", "b"}


def test_scan_tree_finds_a_lead_in_a_file(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "V.sol").write_text(_VULN)
    # a harness/test tree is skipped
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "V.t.sol").write_text(_VULN)
    leads = scan_tree(tmp_path)
    assert {lead.slot for lead in leads} == {"admin", "fee"}
    assert {lead.path for lead in leads} == {"src/V.sol"}


def test_a_guard_through_a_local_alias_counts(tmp_path):
    # ``address o = owner; require(msg.sender == o);`` is a real guard; reading
    # only the identifier's name made every two-step handover look unguarded.
    src = """
pragma solidity ^0.8.19;
contract A {
    address public owner;
    address public admin;
    function setAdmin(address n) external { address o = owner; require(msg.sender == o); admin = n; }
    function setAdmin2(address n) external { require(msg.sender == owner); admin = n; }
}
"""
    (tmp_path / "A.sol").write_text(src)
    assert scan_tree(tmp_path) == []


_VYPER_VULN = """
admin: public(address)
fee: public(uint256)

@external
def set_admin(_a: address):
    assert msg.sender == self.admin
    self.admin = _a

@external
def set_admin_unsafe(_a: address):
    self.admin = _a
"""

_VYPER_TWO_STEP = """
admin: public(address)
future_admin: public(address)

@external
def commit_transfer_ownership(_a: address):
    assert msg.sender == self.admin
    self.future_admin = _a

@external
def accept_transfer_ownership():
    _admin: address = self.future_admin
    assert msg.sender == _admin
    self.admin = _admin
    self.future_admin = empty(address)
"""


def test_vyper_siblings_are_scanned(tmp_path):
    from blackheart.ingest.guard_asymmetry import scan_vyper_tree

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "V.vy").write_text(_VYPER_VULN)
    leads = scan_vyper_tree(tmp_path)
    assert len(leads) == 1
    assert leads[0].slot == "admin"
    assert leads[0].unguarded == ("set_admin_unsafe",)
    assert leads[0].guarded == ("set_admin",)


def test_a_vyper_two_step_handover_is_not_a_lead(tmp_path):
    from blackheart.ingest.guard_asymmetry import scan_vyper_tree

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "V.vy").write_text(_VYPER_TWO_STEP)
    assert scan_vyper_tree(tmp_path) == []


_MEMBERSHIP = """
admins: public(address[2])
pending_admin: public(address)

@external
def request_admin_change(_a: address):
    admin_list: address[2] = self.admins
    for i in range(2):
        if admin_list[i] == msg.sender:
            self.pending_admin = _a
            return
    raise

@external
def revoke_admin_change():
    assert msg.sender in self.admins
    self.pending_admin = empty(address)

@external
def force_admin_change(_a: address):
    self.pending_admin = _a
"""


def test_membership_guards_count_and_a_real_omission_is_still_reported(tmp_path):
    from blackheart.ingest.guard_asymmetry import scan_vyper_tree

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "P.vy").write_text(_MEMBERSHIP)
    leads = scan_vyper_tree(tmp_path)
    assert len(leads) == 1
    assert leads[0].unguarded == ("force_admin_change",)
    assert set(leads[0].guarded) == {"request_admin_change", "revoke_admin_change"}
    assert "membership" in leads[0].guard_kinds


_LOOP_WITHOUT_REVERT = """
admins: public(address[2])
pending_admin: public(address)

@external
def touches_admin(_a: address):
    for i in range(2):
        if admins[i] == msg.sender:
            pending_admin = _a
            return

@external
def set_pending(_a: address):
    assert msg.sender in self.admins
    pending_admin = _a
"""


def test_a_matching_loop_without_a_revert_is_not_trusted_as_a_guard(tmp_path):
    # ``for ...: if admins[i] == msg.sender: ...`` with no ``raise`` is a branch,
    # not an authorization, so the writer is not excused (a lead, never a finding).
    from blackheart.ingest.guard_asymmetry import scan_vyper_tree

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "P.vy").write_text(_LOOP_WITHOUT_REVERT)
    leads = scan_vyper_tree(tmp_path)
    assert len(leads) == 1
    assert leads[0].unguarded == ("touches_admin",)


_MAPPING_GUARD = """
pragma solidity ^0.8.19;
contract M {
    mapping(address => bool) public admins;
    address public pending_admin;
    function setPending(address a) external { require(admins[msg.sender], "no"); pending_admin = a; }
    function forcePending(address a) external { pending_admin = a; }
}
"""


def test_a_mapping_membership_guard_counts():
    # ``require(admins[msg.sender])`` is the mapping spelling of "is an admin";
    # without it the guard is invisible and the guarded writer reads as a lead.
    leads = _leads(_MAPPING_GUARD)
    assert len(leads) == 1
    assert leads[0].unguarded == ("forcePending",)
    assert leads[0].guarded == ("setPending",)


def test_a_missing_path_is_refused(tmp_path):
    from blackheart.cli import main

    assert main(["siblings", str(tmp_path / "gone")]) == 2


# --- a guard one hop behind the modifier --------------------------------------
# ``modifier onlyAdmin() { _onlyAdmin(); }`` with ``_onlyAdmin`` holding the
# require is the ordinary shape. Reading only the modifier body made the guard
# invisible, so a guarded writer of a proxy's ``pendingAdmin`` was reported as
# the unguarded sibling of ``acceptAdminOwnership`` -- a false lead on a
# security-critical contract (alchemix ``PermissionedProxy``).

_HELPER_GUARDED = """
pragma solidity ^0.8.28;
contract PermissionedProxy {
    address admin;
    address public pendingAdmin;

    modifier onlyAdmin() { _onlyAdmin(); }
    function _onlyAdmin() internal view { require(msg.sender == admin, "PD"); }

    function transferAdminOwnerShip(address _newAdmin) external onlyAdmin {
        pendingAdmin = _newAdmin;
    }
    function acceptAdminOwnership() external {
        require(msg.sender == pendingAdmin, "PD");
        admin = pendingAdmin;
        pendingAdmin = address(0);
    }
}
"""


def test_a_guard_one_hop_behind_the_modifier_is_resolved():
    contract = _contract(_HELPER_GUARDED)
    transfer = next(f for f in contract.functions
                    if f.name == "transferAdminOwnerShip")
    assert guard_kind(transfer, contract) == "owner"
    assert find_contract_asymmetries(contract) == []


_HELPER_GUARDED_BUT_REAL_SIBLING = _HELPER_GUARDED.replace(
    "    function acceptAdminOwnership() external {",
    "    function seizeAdmin(address n) external { admin = n; }\n"
    "    function acceptAdminOwnership() external {",
)


def test_the_helper_hop_does_not_hide_a_real_unguarded_writer():
    leads = _leads(_HELPER_GUARDED_BUT_REAL_SIBLING)
    assert len(leads) == 1
    assert leads[0].slot == "admin"
    assert leads[0].unguarded == ("seizeAdmin",)


# -- the guards real code writes ---------------------------------------------

_BASE = """
pragma solidity ^0.8.19;
abstract contract RoleBase {
    mapping(bytes32 => mapping(address => bool)) internal roles;
    bytes32 internal constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    modifier onlyRole(bytes32 role) { _checkRole(role); _; }
    function _checkRole(bytes32 role) internal view {
        require(hasRole(role, msg.sender), "role");
    }
    function hasRole(bytes32 role, address who) public view returns (bool) {
        return roles[role][who];
    }
}
"""

_CHILD = """
pragma solidity ^0.8.19;
import "./RoleBase.sol";
contract Child is RoleBase {
    address public pendingAdmin;
    address public admin;
    function setPendingAdmin(address a) external onlyRole(ADMIN_ROLE) { pendingAdmin = a; }
    function setPendingAdminUnsafe(address a) external { pendingAdmin = a; }
    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert("not pending");
        admin = msg.sender;
        pendingAdmin = address(0);
    }
    function initialize(address a) external initializer { admin = a; }
}
"""


def _tree(tmp_path, child=_CHILD):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "RoleBase.sol").write_text(_BASE)
    (tmp_path / "src" / "Child.sol").write_text(child)
    return tmp_path


def test_an_inherited_role_guard_is_resolved_from_the_base(tmp_path):
    # ``onlyRole`` is declared by the base, so a lexer-only read of the child
    # finds no modifier body and calls every role-guarded writer unguarded --
    # which reported "no asymmetry" on every OpenZeppelin-based contract.
    leads = scan_tree(_tree(tmp_path))
    assert len(leads) == 1
    lead = leads[0]
    assert lead.slot == "pendingAdmin"
    assert lead.guarded == ("acceptAdmin", "setPendingAdmin")
    assert lead.unguarded == ("setPendingAdminUnsafe",)
    assert lead.guard_kinds == ("owner", "role")


def test_a_hand_rolled_two_index_role_table_is_a_guard(tmp_path):
    base = _BASE.replace(
        'modifier onlyRole(bytes32 role) { _checkRole(role); _; }',
        'modifier onlyRole(bytes32 role) { require(roles[role][msg.sender], "role"); _; }')
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "RoleBase.sol").write_text(base)
    (tmp_path / "src" / "Child.sol").write_text(_CHILD)
    leads = scan_tree(tmp_path)
    assert len(leads) == 1
    assert leads[0].guarded == ("acceptAdmin", "setPendingAdmin")
    assert leads[0].unguarded == ("setPendingAdminUnsafe",)


def test_the_negated_sender_guard_counts(tmp_path):
    # ``if (msg.sender != pendingAdmin) revert`` is the second half of a
    # two-step handover: a guard, not an unguarded sibling.
    leads = scan_tree(_tree(tmp_path))
    assert all("acceptAdmin" not in lead.unguarded for lead in leads)


def test_a_negated_comparison_without_a_revert_is_not_a_guard(tmp_path):
    child = _CHILD.replace(
        'if (msg.sender != pendingAdmin) revert("not pending");',
        'if (msg.sender != pendingAdmin) { admin = address(0); }')
    leads = scan_tree(_tree(tmp_path, child))
    assert any("acceptAdmin" in lead.unguarded for lead in leads)


def test_an_initialiser_is_not_an_unguarded_sibling(tmp_path):
    # An initializer writes the same config slots a guarded setter writes, once.
    child = _CHILD.replace("address public admin;",
                           "address public admin;\n    function setAdmin(address a) external onlyRole(ADMIN_ROLE) { admin = a; }")
    leads = scan_tree(_tree(tmp_path, child))
    assert all("initialize" not in lead.unguarded for lead in leads)


_MESSENGER_GUARD = """
pragma solidity ^0.8.19;
library LibMessenger {
    function crossChainSender(address m) internal view returns (address) { return m; }
}
contract Spoke {
    address public crossDomainAdmin;
    uint32 public l1Gas;
    address constant MESSENGER = address(1);

    modifier onlyAdmin() { _requireAdminSender(); _; }

    function _requireAdminSender() internal view {
        if (LibMessenger.crossChainSender(MESSENGER) != crossDomainAdmin) revert();
    }

    function setL1GasLimit(uint32 g) external onlyAdmin { l1Gas = g; }
    function setL1GasLimitUnsafe(uint32 g) external { l1Gas = g; }
}
"""


def test_a_derived_sender_compared_to_an_authority_is_a_guard():
    """``crossChainSender(MESSENGER) != crossDomainAdmin`` is the L2 spelling.

    Across's ``onlyAdmin`` resolves to exactly this; reading only ``msg.sender``
    reported every ``setL1GasLimit`` in the tree as an unguarded sibling.
    """
    contract = _contract(_MESSENGER_GUARD)
    guarded = next(f for f in contract.functions if f.name == "setL1GasLimit")
    assert guard_kind(guarded, contract) == "owner"
    # The genuinely unguarded sibling is still a lead.
    leads = _leads(_MESSENGER_GUARD)
    assert [name for lead in leads for name in lead.unguarded] == ["setL1GasLimitUnsafe"]


def test_a_helper_guarded_by_a_modifier_is_guarded():
    """``function _requireAdminSender() internal override onlyOwner {}``.

    The body is empty, so reading it alone says "no guard"; the guard is the
    modifier on the helper. Across's ``Ethereum_SpokePool`` is this shape.
    """
    src = """
pragma solidity ^0.8.19;
contract S {
    address public owner;
    uint32 public l1Gas;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    modifier onlyAdmin() { _requireAdminSender(); _; }
    function _requireAdminSender() internal view onlyOwner {}
    function setL1GasLimit(uint32 g) external onlyAdmin { l1Gas = g; }
    function setL1GasLimitUnsafe(uint32 g) external { l1Gas = g; }
}
"""
    contract = _contract(src)
    guarded = next(f for f in contract.functions if f.name == "setL1GasLimit")
    assert guard_kind(guarded, contract) == "owner"
    leads = _leads(src)
    assert [name for lead in leads for name in lead.unguarded] == ["setL1GasLimitUnsafe"]


# --- a guard-shaped modifier whose dependency is not vendored ------------------
# Measured on a real tree (Twyne's `AaveV3CollateralVault`): `setAdmin` and
# `setCollateralVaultFactory` are `onlyOwner`, but the OpenZeppelin base that
# declares `onlyOwner` was not vendored, so the modifier body was nowhere. The
# module reported three "unguarded" writers on a correctly guarded contract -- a
# false lead of exactly the kind this command must not produce. A guard it cannot
# resolve is UNKNOWN, never absent.

_UNVENDORED_GUARD = """
pragma solidity ^0.8.28;
contract VaultManager {
    address public owner;
    address public admin;
    address public collateralVaultFactory;
    uint256 public fee;
    bool private _initialised;
    constructor() { owner = msg.sender; admin = msg.sender; }
    modifier initializer() {
        require(!_initialised, "init"); _initialised = true; _;
    }
    function initialize(address a) external initializer { admin = a; }
    function setAdmin(address _admin) external onlyOwner { admin = _admin; }
    function setCollateralVaultFactory(address f) external onlyOwner {
        collateralVaultFactory = f;
    }
    function setFeeSafe(uint256 f) external { require(msg.sender == owner, "no"); fee = f; }
    function setFee(uint256 f) external { fee = f; }
}
"""


def test_a_guard_shaped_modifier_absent_from_the_tree_is_unknown():
    contract = _contract(_UNVENDORED_GUARD)
    set_admin = next(f for f in contract.functions if f.name == "setAdmin")
    assert guard_kind(set_admin, contract) == "unresolved:onlyOwner"

    records = find_contract_asymmetries(contract)
    unknown = [r for r in records if r.slot == "admin"]
    assert len(unknown) == 1
    record = unknown[0]
    assert record.status == "UNKNOWN"
    assert record.unguarded == ()
    assert record.unknown == ("setAdmin",)
    assert record.unknown_modifiers == ("onlyOwner",)
    assert "not declared in the tree" in record.render()
    assert "not a finding, not a clean result" in record.render()
    assert record.to_dict()["status"] == "UNKNOWN"


def test_an_unvendored_guard_does_not_silence_a_real_omission():
    # `fee` is guarded by a declared inline require and written by a genuinely
    # unguarded `setFee`, so the omission must still be reported beside the
    # UNKNOWN writer of `admin` -- the unresolvable guard never suppresses it.
    records = find_contract_asymmetries(_contract(_UNVENDORED_GUARD))
    by_slot = {r.slot: r for r in records}
    assert set(by_slot) == {"fee", "admin"}
    assert by_slot["fee"].status == "LEAD"
    assert by_slot["fee"].unguarded == ("setFee",)
    assert by_slot["admin"].status == "UNKNOWN"
    assert by_slot["admin"].unknown == ("setAdmin",)


def test_an_unvendored_nonreentrant_does_not_hide_an_omission():
    # A non-guard modifier from an unvendored dependency must not make a writer
    # UNKNOWN: only a guard-shaped name can, or every OZ-using tree would go quiet.
    src = """
pragma solidity ^0.8.28;
contract G {
    address public owner;
    address public admin;
    constructor() { owner = msg.sender; }
    function setAdminSafe(address a) external nonReentrant {
        require(msg.sender == owner, "no"); admin = a;
    }
    function setAdmin(address a) external nonReentrant { admin = a; }
}
"""
    contract = _contract(src)
    assert guard_kind(next(f for f in contract.functions if f.name == "setAdmin"),
                      contract) is None
    records = find_contract_asymmetries(contract)
    assert [r.status for r in records] == ["LEAD"]
    assert records[0].unguarded == ("setAdmin",)
