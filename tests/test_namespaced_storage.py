"""OZ 5.4's namespaced storage is a state namespace, and its getters are real.

`ERC20Upgradeable` 5.4 keeps every ERC20 field in a struct behind a constant
slot (``ERC20StorageLocation``) and reads it through a local storage pointer
(``ERC20Storage storage $ = _getERC20Storage();``). The synthesiser already
aliased ``$`` to ``__ns_ERC20Storage`` for *writes*, but nothing seeded the
namespace, and the return extractor could not tokenise ``$`` -- so
``totalSupply()`` was reported modelled while returning the *identifier*
``uint256``. A getter that returns a type name is a silent wrong model: an
invariant compared against it reads garbage, not a balance.
"""

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.toolchain.enforce import self_test_authority

NAMESPACED_TOKEN = """
pragma solidity 0.8.26;

abstract contract ERC20Upgradeable {
    struct ERC20Storage {
        mapping(address => uint256) _balances;
        mapping(address => mapping(address => uint256)) _allowances;
        uint256 _totalSupply;
    }
    bytes32 private constant ERC20StorageLocation =
        0x52c63247e1f47db19d5ce0460030c497f067ca4cebf71ba98eeadabe20bace00;

    function _getERC20Storage() private pure returns (ERC20Storage storage $) {
        assembly { $.slot := ERC20StorageLocation }
    }
    function totalSupply() public view virtual returns (uint256) {
        ERC20Storage storage $ = _getERC20Storage();
        return $._totalSupply;
    }
    function balanceOf(address account) public view virtual returns (uint256) {
        ERC20Storage storage $ = _getERC20Storage();
        return $._balances[account];
    }
    function transfer(address to, uint256 value) public virtual returns (bool) {
        _transfer(msg.sender, to, value);
        return true;
    }
    function transferFrom(address from, address to, uint256 value) public virtual returns (bool) {
        _spendAllowance(from, msg.sender, value);
        _transfer(from, to, value);
        return true;
    }
    function approve(address spender, uint256 value) public virtual returns (bool) {
        ERC20Storage storage $ = _getERC20Storage();
        $._allowances[msg.sender][spender] = value;
        return true;
    }
    function allowance(address owner, address spender) public view virtual returns (uint256) {
        ERC20Storage storage $ = _getERC20Storage();
        return $._allowances[owner][spender];
    }
    function _spendAllowance(address owner, address spender, uint256 value) internal virtual {
        ERC20Storage storage $ = _getERC20Storage();
        uint256 allowed = $._allowances[owner][spender];
        $._allowances[owner][spender] = allowed - value;
    }
    function _transfer(address from, address to, uint256 value) internal virtual {
        ERC20Storage storage $ = _getERC20Storage();
        $._balances[from] -= value;
        $._balances[to] += value;
    }
}

contract Whuffie is ERC20Upgradeable {
    function mint(address to, uint256 amount) public {
        ERC20Storage storage $ = _getERC20Storage();
        $._balances[to] += amount;
        $._totalSupply += amount;
    }
}
"""

LEDGER = NAMESPACED_TOKEN + """
contract Bank {
    Whuffie public token;
    mapping(address => uint256) public entries;

    constructor(Whuffie _token) { token = _token; }

    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        entries[msg.sender] += amount;
    }
    function withdraw(uint256 amount) external {
        require(entries[msg.sender] >= amount, "balance");
        require(token.transfer(msg.sender, amount), "transfer");
    }
}
"""


def _surfaces(source: str):
    return {c.name: c for c in scan_source(source, "T.sol")}


def test_the_namespace_is_seeded_and_a_transfer_moves_it():
    surfaces = _surfaces(NAMESPACED_TOKEN)
    target, report = synthesize(surfaces["Whuffie"], registry=surfaces)
    state = target.reset()
    assert state["__ns_ERC20Storage"]["_balances"] == {}
    assert state["__ns_ERC20Storage"]["_totalSupply"] == 0
    state["__ns_ERC20Storage"]["_balances"] = {"attacker": 100, "victim": 0}
    target.step(state, "transfer", "attacker", {"to": "victim", "value": 30})
    balances = state["__ns_ERC20Storage"]["_balances"]
    assert (balances["attacker"], balances["victim"]) == (70, 30)


def test_the_getters_read_the_namespace_instead_of_the_type_name():
    surfaces = _surfaces(NAMESPACED_TOKEN)
    target, report = synthesize(surfaces["Whuffie"], registry=surfaces)
    models = {m.name: m for m in target.op_models()}
    supply = models["totalSupply"].return_expr
    balance = models["balanceOf"].return_expr
    assert supply == ("member", ("id", "__ns_ERC20Storage"), "_totalSupply"), supply
    assert balance[0] == "index" and balance[1][1][1] == "__ns_ERC20Storage", balance


def test_a_ledger_over_a_namespaced_token_derives_solvency():
    surfaces = _surfaces(LEDGER)
    with self_test_authority("test"):
        protocol, _ = build_protocol(surfaces, infer_links=True, roots=("Bank",))
    ids = [inv.inv_id for inv in protocol.invariants()]
    assert "Bank:solvency:entries-Whuffie" in ids, ids


def test_the_unbacked_payout_on_a_namespaced_token_is_reproduced():
    surfaces = _surfaces(LEDGER)
    with self_test_authority("test"):
        protocol, _ = build_protocol(surfaces, infer_links=True, roots=("Bank",))
    cert = certify(protocol, CertifyConfig(max_depth=4, max_sequences=1_500_000))
    assert cert.broke, "a withdrawal that never debits the claim drains the token"
    violation = next(v for v in cert.violations
                     if v["invariant_id"] == "Bank:solvency:entries-Whuffie")
    assert violation["reachable_by_attacker"]


def test_an_unreadable_unnamed_return_is_unmodelled_not_a_type_name():
    source = """
    pragma solidity 0.8.26;
    contract C {
        function helper() internal pure returns (uint256) { return 1; }
        function f() external view returns (uint256) {
            return helper() + 1;
        }
    }
    """
    surfaces = _surfaces(source)
    target, report = synthesize(surfaces["C"], registry=surfaces)
    model = {m.name: m for m in target.op_models()}["f"]
    assert model.return_expr != ("id", "uint256"), model.return_expr
