// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// Synthetic fixture: deliberate defects for rule validation ONLY.
/// Never deploy. Not affiliated with any target protocol.

interface IVaultToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// Expected rule: SOL-001 (unchecked low-level call)
/// Expected rule: SOL-003 (delegatecall present)
contract UncheckedCallsVulnerable {
    address public owner;
    address public implementation;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setImplementation(address newImpl) external onlyOwner {
        implementation = newImpl;
    }

    // VULNERABLE: return value of call is dropped entirely.
    function forward(address target, bytes calldata data) external onlyOwner {
        target.call(data);
    }

    // VULNERABLE: delegatecall into caller-supplied implementation.
    function delegateExecute(bytes calldata data) external onlyOwner {
        implementation.delegatecall(data);
    }

    function balance() external view returns (uint256) {
        return address(this).balance;
    }
}

/// Expected rule: SOL-001, SOL-006 (unchecked send)
contract UncheckedSendVulnerable {
    mapping(address => uint256) public credit;

    function withdraw(uint256 amount) external {
        require(credit[msg.sender] >= amount, "insufficient");
        credit[msg.sender] -= amount;
        // VULNERABLE: send return value ignored; credit already reduced.
        payable(msg.sender).send(amount);
    }

    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
}

/// Expected rule: SOL-004 (tx.origin authorization)
contract TxOriginVulnerable {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // VULNERABLE: authorization via tx.origin.
    function transferOwnership(address newOwner) external {
        require(tx.origin == owner, "not owner");
        owner = newOwner;
    }
}

/// Expected rule: SOL-007 (unprotected initializer)
contract UnprotectedInitVulnerable {
    address public owner;
    uint256 public fee;
    bool public initialized;

    // VULNERABLE: no initializer modifier, no reinitializer, external caller.
    function initialize(address newOwner, uint256 newFee) external {
        owner = newOwner;
        fee = newFee;
        initialized = true;
    }

    function setFee(uint256 newFee) external {
        require(msg.sender == owner, "not owner");
        fee = newFee;
    }
}

/// Expected rule: SOL-011 (signature replay - no nonce/chainid)
contract SignatureReplayVulnerable {
    address public signer;
    mapping(address => uint256) public nonces;

    constructor(address s) {
        signer = s;
    }

    // VULNERABLE: ecrecover with no nonce and no chain/domain separation.
    function claim(uint256 amount, bytes calldata signature) external {
        bytes32 digest = keccak256(abi.encodePacked(msg.sender, amount));
        address recovered = ecrecover(digest, uint8(signature[0]), bytes32(signature[1:33]), bytes32(signature[33:65]));
        require(recovered == signer, "bad signature");
        nonces[msg.sender] += 1;
        payable(msg.sender).transfer(amount);
    }
}

/// Expected rule: SOL-012 (division before multiplication)
contract PrecisionVulnerable {
    uint256 public totalShares;
    uint256 public totalAssets;

    // VULNERABLE: divides before multiplying, truncating the result.
    function sharesToAssets(uint256 shares) external view returns (uint256) {
        return (shares / totalShares) * totalAssets;
    }
}

/// Expected rule: SOL-009 (fee-on-transfer not measured)
contract FeeOnTransferVulnerable {
    IVaultToken public token;
    mapping(address => uint256) public deposited;

    constructor(IVaultToken t) {
        token = t;
    }

    // VULNERABLE: credits the requested amount, not the received amount.
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        deposited[msg.sender] += amount;
    }
}
