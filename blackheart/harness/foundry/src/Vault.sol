// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title ERC-4626-style wrapper vault over a yield-bearing (aToken-like) asset.
/// @notice Self-contained synthetic target used by the BLACKHEART Foundry harness to
///         exercise adversarial tests and stateful invariant breaking. Two variants
///         share one interface: `VaultVulnerable` prices shares off the raw token
///         balance (donation-inflatable), `VaultFixed` prices off accounted assets.

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// @dev Minimal ERC20 for the harness (mint/burn open, test-only).
contract TestToken is IERC20 {
    string public name = "Test Underlying";
    string public symbol = "TST";
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "insufficient");
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @dev Shared accounting. `_priceBase()` is the only behavioural difference.
abstract contract VaultBase {
    IERC20 public immutable asset;
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    constructor(IERC20 _asset) {
        asset = _asset;
    }

    /// @dev Assets used as the denominator of the share price.
    function _priceBase() internal view virtual returns (uint256);

    function convertToShares(uint256 assets) public view returns (uint256) {
        uint256 supply = totalShares;
        if (supply == 0) return assets;
        uint256 base = _priceBase();
        if (base == 0) return 0;
        return assets * supply / base;
    }

    function convertToAssets(uint256 shareAmount) public view returns (uint256) {
        uint256 supply = totalShares;
        if (supply == 0) return 0;
        return shareAmount * _priceBase() / supply;
    }

    function deposit(uint256 amount) external returns (uint256 minted) {
        minted = convertToShares(amount);
        asset.transferFrom(msg.sender, address(this), amount);
        shares[msg.sender] += minted;
        totalShares += minted;
        _afterDeposit(amount);
    }

    function withdraw(uint256 shareAmount) external returns (uint256 returned) {
        require(shares[msg.sender] >= shareAmount, "insufficient shares");
        returned = convertToAssets(shareAmount);
        shares[msg.sender] -= shareAmount;
        totalShares -= shareAmount;
        _beforeWithdraw(returned);
        asset.transfer(msg.sender, returned);
    }

    /// @dev Hook: the fixed vault tracks accounted assets here.
    function _afterDeposit(uint256 amount) internal virtual {}
    function _beforeWithdraw(uint256 amount) internal virtual {}

    /// @dev Unsolicited transfer of underlying; creates no share claim.
    function donate(uint256 amount) external {
        asset.transferFrom(msg.sender, address(this), amount);
    }

    function totalAssets() public view virtual returns (uint256);
}

/// @notice Prices shares off the RAW token balance -> donation-inflatable.
contract VaultVulnerable is VaultBase {
    constructor(IERC20 _asset) VaultBase(_asset) {}

    function _priceBase() internal view override returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function totalAssets() public view override returns (uint256) {
        return asset.balanceOf(address(this));
    }
}

/// @notice Prices shares off ACCOUNTED assets -> donations cannot move the price.
contract VaultFixed is VaultBase {
    uint256 public accounted;

    constructor(IERC20 _asset) VaultBase(_asset) {}

    function _priceBase() internal view override returns (uint256) {
        return accounted;
    }

    function _afterDeposit(uint256 amount) internal override {
        accounted += amount;
    }

    function _beforeWithdraw(uint256 amount) internal override {
        accounted -= amount;
    }

    function totalAssets() public view override returns (uint256) {
        return accounted;
    }
}
