pragma solidity ^0.8.19;

// Two statement shapes the model used to read wrongly, both silent:
//   * ``uint id = xs.length++`` -- a postfix increment inside an assignment
//     yields the *old* length. Reading the new one wrote ``xs[1]`` as the first
//     element and left ``xs[0]`` zero.
//   * ``data.length`` on a bytes value -- ``0x`` is empty. Counting characters
//     made it two bytes, so a guard that accepts empty calldata never passed.
contract IndexAndLength {
    uint256[] private xs;

    function append(uint256 v) external {
        uint256 id = xs.length++;
        xs[id] = v;
    }

    function at(uint256 id) external view returns (uint256) {
        return xs[id];
    }

    function takesEmpty(bytes calldata data) external pure returns (bool) {
        require(data.length == 0, "not empty");
        return true;
    }

    function takesOneByte(bytes calldata data) external pure returns (bool) {
        require(data.length == 1, "not one byte");
        return true;
    }
}
