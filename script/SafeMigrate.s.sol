// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";

interface ISafe {
    function nonce() external view returns (uint256);
    function isOwner(address owner) external view returns (bool);
    function domainSeparator() external view returns (bytes32);
    function approvedHashes(address owner, bytes32 hash) external view returns (uint256);
    function getThreshold() external view returns (uint256);
    function getOwners() external view returns (address[] memory);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    )
        external
        view
        returns (bytes32);
    function approveHash(bytes32 hashToApprove) external;
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    )
        external
        payable
        returns (bool success);
}

/// @notice Plan for moving the Hanzo treasury Safe from its single genesis owner to a real multisig, in three phases
/// so that a mistyped owner address can never lock the treasury:
///   1. `phaseAddOwner`: the Safe calls itself, addOwnerWithThreshold(newOwner, 1). Threshold stays 1.
///   2. `phaseProof`: the NEW owner proves it controls its key: it calls approveHash on the printed proof hash from
///      its own address, then executes the zero-value no-op self-call. Threshold is still 1, so a mistyped
///      address never gets this far and the treasury stays under the genesis owner.
///   3. `phaseThreshold`: changeThreshold(final), planned only if the Safe's nonce shows phases 1 and 2 executed and
///      the new owner's approveHash of the proof is on-chain.
/// Every phase is a plain call with value 0, so no fund moves. This script only prints calls and Safe transaction
/// hashes for the owners to sign; it never broadcasts. Each phase prints the chain id and the Safe's domain
/// separator, which the signers check against their wallet. Run, one phase at a time:
///   forge script script/SafeMigrate.s.sol --sig 'phaseAddOwner(address,address)' <safe> <newOwner>
///   forge script script/SafeMigrate.s.sol --sig 'phaseProof(address,address)' <safe> <newOwner>
///   forge script script/SafeMigrate.s.sol --sig 'phaseThreshold(address,address,uint256,bytes32)' <safe> <newOwner> <final> <proofHash>
contract SafeMigrate is Script {
    address internal constant SENTINEL = address(1);

    /// @notice Refuses a new owner that cannot be a distinct, ordinary owner: zero, the Safe itself, the owner-list
    /// sentinel, or an owner already on the Safe.
    function checkNewOwner(ISafe safe, address newOwner) public view {
        require(newOwner != address(0), "new owner: zero");
        require(newOwner != address(safe), "new owner: the Safe itself");
        require(newOwner != SENTINEL, "new owner: sentinel");
        require(!safe.isOwner(newOwner), "new owner: already an owner");
    }

    /// @notice Phase 1 call: add `newOwner`, threshold unchanged at 1.
    function addOwnerData(ISafe safe, address newOwner) public view returns (bytes memory) {
        checkNewOwner(safe, newOwner);
        require(safe.getThreshold() == 1, "phase 1 runs at threshold 1");
        return abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", newOwner, 1);
    }

    /// @notice Phase 2 call: a zero-value, empty self-call. Executed by the new owner it proves control of its key.
    function proofData() public pure returns (bytes memory) {
        return "";
    }

    /// @notice Phase 3 call. The final threshold must be at least 1 and at most the owner count, and no more than
    /// the owners that have proven control: every existing owner counts as proven (they signed phases 1 and 2), the
    /// new owner only once its approveHash of the proof is on-chain.
    function changeThresholdData(
        ISafe safe,
        address newOwner,
        uint256 finalThreshold,
        bytes32 proofHash
    )
        public
        view
        returns (bytes memory)
    {
        require(safe.isOwner(newOwner), "phase 1 has not executed");
        uint256 owners = safe.getOwners().length;
        bool proven = safe.approvedHashes(newOwner, proofHash) != 0;
        uint256 provenCount = proven ? owners : owners - 1;
        require(finalThreshold >= 1, "threshold below 1");
        require(finalThreshold <= owners, "threshold above the owner count");
        require(finalThreshold <= provenCount, "threshold above the owners that proved control");
        return abi.encodeWithSignature("changeThreshold(uint256)", finalThreshold);
    }

    /// @notice The Safe transaction hash for a self-call at `nonce`.
    function safeTxHash(ISafe safe, bytes memory data, uint256 nonce) public view returns (bytes32) {
        return safe.getTransactionHash(address(safe), 0, data, 0, 0, 0, 0, address(0), address(0), nonce);
    }

    function _header(ISafe safe) internal view {
        console2.log("chain id", block.chainid);
        console2.log("safe", address(safe));
        console2.logBytes32(safe.domainSeparator());
    }

    function phaseAddOwner(address safe, address newOwner) external view {
        ISafe s = ISafe(safe);
        _header(s);
        bytes memory data = addOwnerData(s, newOwner);
        uint256 n = s.nonce();
        console2.log("phase 1: addOwnerWithThreshold(newOwner, 1) from the genesis owner, nonce", n);
        console2.logBytes(data);
        console2.logBytes32(safeTxHash(s, data, n));
        console2.log("phase 2 proof hash (nonce n+1):");
        console2.logBytes32(safeTxHash(s, proofData(), n + 1));
    }

    function phaseProof(address safe, address newOwner) external view {
        ISafe s = ISafe(safe);
        _header(s);
        require(s.isOwner(newOwner), "phase 1 has not executed");
        uint256 n = s.nonce();
        console2.log(
            "phase 2: the NEW owner approves this hash from its own address, then executes the no-op, nonce", n
        );
        console2.logBytes32(safeTxHash(s, proofData(), n));
    }

    function phaseThreshold(address safe, address newOwner, uint256 finalThreshold, bytes32 proofHash) external view {
        ISafe s = ISafe(safe);
        _header(s);
        bytes memory data = changeThresholdData(s, newOwner, finalThreshold, proofHash);
        uint256 n = s.nonce();
        console2.log("phase 3: changeThreshold, nonce", n);
        console2.logBytes(data);
        console2.logBytes32(safeTxHash(s, data, n));
    }
}
