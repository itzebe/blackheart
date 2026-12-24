// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice Burns roughly 63/64 of the gas it is given, then returns successfully.
/// This is the EIP-150 griefing primitive: the caller keeps 1/64.
contract GasHog {
    function hog() external {
        _burn();
    }

    /// The victim calls with empty calldata, so the burn must live in the
    /// fallback for the griefing to be reachable that way.
    fallback() external {
        _burn();
    }

    function _burn() internal {
        uint256 target = (gasleft() * 63) / 64;
        uint256 start = gasleft();
        while (start - gasleft() < target) {
            assembly {
                pop(keccak256(0, 32))
            }
        }
    }
}

/// @notice Forwards every unit of gas to an untrusted callee, then still has
/// cleanup to run. Under a gas hog the cleanup has 1/64 of the budget and the
/// whole transaction fails.
contract GasVictim {
    bool public cleaned;
    uint256 public work;

    function run(address cb) external {
        (bool ok, ) = cb.call("");
        require(ok, "callback failed");
        _cleanup();
    }

    function _cleanup() internal {
        for (uint256 i; i < 20; i++) {
            work = work + i;
        }
        cleaned = true;
    }
}

/// @notice The control: a bounded amount of gas is forwarded, so the callee can
/// only burn what it was given and the cleanup keeps its reserve.
contract GuardedGasVictim {
    bool public cleaned;
    uint256 public work;

    function run(address cb) external {
        (bool ok, ) = cb.call{gas: 100_000}("");
        require(ok, "callback failed");
        _cleanup();
    }

    function _cleanup() internal {
        for (uint256 i; i < 20; i++) {
            work = work + i;
        }
        cleaned = true;
    }
}
