// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// Synthetic fixture: the secure counterpart of VulnerablePatterns.sol.
/// A secure fixture must NOT be reported as a confirmed vulnerability.
/// Never deploy. Not affiliated with any target protocol.

interface ISafeToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

library SafeMathLike {
    function mulDiv(uint256 a, uint256 b, uint256 denominator) internal pure returns (uint256) {
        return (a * b) / denominator;
    }
}

contract SafeCallsSecure {
    address public owner;
    address public immutable implementation;

    error CallFailed();
    error NotOwner();
    error ZeroAddress();

    constructor(address impl) {
        if (impl == address(0)) revert ZeroAddress();
        owner = msg.sender;
        implementation = impl;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    // SECURE: return value captured and required.
    function forward(address target, bytes calldata data) external onlyOwner returns (bytes memory) {
        (bool ok, bytes memory result) = target.call(data);
        if (!ok) revert CallFailed();
        return result;
    }

    // SECURE: only an immutable implementation can be delegatecalled, and the
    // caller must be the owner.
    function delegateExecute(bytes calldata data) external onlyOwner returns (bytes memory) {
        (bool ok, bytes memory result) = implementation.delegatecall(data);
        if (!ok) revert CallFailed();
        return result;
    }
}

contract SafeNativeTransferSecure {
    mapping(address => uint256) public credit;

    // SECURE: state is updated after the transfer and the result is checked.
    function withdraw(uint256 amount) external {
        require(credit[msg.sender] >= amount, "insufficient");
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
        credit[msg.sender] -= amount;
    }

    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
}

contract MsgSenderAuthSecure {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // SECURE: authorization based on msg.sender.
    function transferOwnership(address newOwner) external {
        require(msg.sender == owner, "not owner");
        owner = newOwner;
    }
}

contract SafeInitSecure {
    address public owner;
    uint256 public fee;
    bool private initialized;

    event Initialized(address indexed owner, uint256 fee);

    // SECURE: initializer with explicit one-shot guard, no ownership change after.
    function initialize(address newOwner, uint256 newFee) external {
        require(!initialized, "already initialized");
        require(newOwner != address(0), "zero owner");
        initialized = true;
        owner = newOwner;
        fee = newFee;
        emit Initialized(newOwner, newFee);
    }

    function setFee(uint256 newFee) external {
        require(msg.sender == owner, "not owner");
        fee = newFee;
    }
}

contract SignatureSafeSecure {
    address public signer;
    mapping(address => uint256) public nonces;

    constructor(address s) {
        signer = s;
    }

    // SECURE: nonce and chain id bound into the digest.
    function claim(uint256 amount, bytes calldata signature) external {
        bytes32 digest = keccak256(
            abi.encodePacked(msg.sender, amount, nonces[msg.sender], block.chainid)
        );
        address recovered = ecrecover(digest, uint8(signature[0]), bytes32(signature[1:33]), bytes32(signature[33:65]));
        require(recovered == signer, "bad signature");
        nonces[msg.sender] += 1;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }
}

contract PrecisionSecure {
    uint256 public totalShares;
    uint256 public totalAssets;

    // SECURE: multiplies before dividing.
    function sharesToAssets(uint256 shares) external view returns (uint256) {
        return (shares * totalAssets) / totalShares;
    }
}

contract FeeOnTransferSecure {
    ISafeToken public token;
    mapping(address => uint256) public deposited;

    constructor(ISafeToken t) {
        token = t;
    }

    // SECURE: credits the measured balance delta.
    function deposit(uint256 amount) external {
        uint256 before = token.balanceOf(address(this));
        token.transferFrom(msg.sender, address(this), amount);
        uint256 received;
        unchecked {
            received = token.balanceOf(address(this)) - before;
        }
        deposited[msg.sender] += received;
    }
}
