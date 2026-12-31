// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IEVC {
    function getCurrentOnBehalfOfAccount(address controller)
        external view returns (address onBehalfOfAccount, bool controllerEnabled);

    function requireVaultStatusCheck() external;

    function areChecksInProgress() external view returns (bool);
}

/// The EVC's own base, reduced to the two helpers that decide the model: the
/// identity rule and the forwarding rule. Both bodies are the real shape.
abstract contract EVCUtil {
    IEVC internal immutable evc;

    constructor(address _evc) {
        evc = IEVC(_evc);
    }

    modifier callThroughEVC() virtual {
        _callThroughEVC();
        _;
    }

    function _msgSender() internal view virtual returns (address) {
        address sender = msg.sender;

        if (sender == address(evc)) {
            (sender,) = evc.getCurrentOnBehalfOfAccount(address(0));
        }

        return sender;
    }

    function _callThroughEVC() internal {
        address _evc = address(evc);
        if (msg.sender == _evc) return;

        assembly {
            mstore(0, 0x1f8b521500000000000000000000000000000000000000000000000000000000)
            mstore(4, address())
            mstore(36, caller())
            let result := call(gas(), _evc, callvalue(), 0, 160, 0, 0)
            switch result
            case 0 { revert(0, 0) }
            default { return(64, sub(returndatasize(), 64)) }
        }
    }
}

/// A vault whose payout never debits the ledger it owes: anyone can take what
/// the vault holds once the operation is reachable at all.
contract VulnerableEvcVault is EVCUtil {
    mapping(address => uint256) public deposits;
    uint256 public total;

    constructor(address _evc) EVCUtil(_evc) {}

    function deposit() external payable callThroughEVC {
        require(_msgSender() == msg.sender);
        deposits[msg.sender] += msg.value;
        total += msg.value;
    }

    function skim() external callThroughEVC {
        require(_msgSender() == msg.sender);
        payable(msg.sender).transfer(address(this).balance);
    }
}

/// The guarded twin: the payout debits the ledger it pays from.
contract SafeEvcVault is EVCUtil {
    mapping(address => uint256) public deposits;
    uint256 public total;

    constructor(address _evc) EVCUtil(_evc) {}

    function deposit() external payable callThroughEVC {
        require(_msgSender() == msg.sender);
        deposits[msg.sender] += msg.value;
        total += msg.value;
    }

    function skim() external callThroughEVC {
        require(_msgSender() == msg.sender);
        uint256 amount = deposits[msg.sender];
        deposits[msg.sender] = 0;
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}

/// A vault whose health rule lives in the EVC status-check callback: `borrow`
/// registers the check, and the EVC runs `checkVaultStatus` after it.
contract HealthVault is EVCUtil {
    uint256 public totalCollateral;
    uint256 public totalDebt;

    constructor(address _evc) EVCUtil(_evc) {}

    function deposit(uint256 amount) external callThroughEVC {
        totalCollateral += amount;
        evc.requireVaultStatusCheck();
    }

    function borrow(uint256 amount) external callThroughEVC {
        totalDebt += amount;
        evc.requireVaultStatusCheck();
    }

    function checkVaultStatus() external onlyEVCWithChecksInProgress returns (bytes4) {
        require(totalCollateral >= totalDebt, "undercollateralised");
        return 0x12345678;
    }
}

/// A contract that overrides the helper to delegate to the EVC base, the way a
/// project re-exports `EVCUtil`'s semantics.
contract DelegatingVault is EVCUtil {
    uint256 public total;

    constructor(address _evc) EVCUtil(_evc) {}

    function _msgSender() internal view virtual override returns (address) {
        return EVCUtil._msgSender();
    }

    function poke(address who) external {
        require(who == _msgSender(), "not the sender");
        total += 1;
    }
}
