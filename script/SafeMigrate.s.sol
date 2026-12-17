// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";

interface ISafe {
    function nonce() external view returns (uint256);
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

/// @notice Plan for moving the Hanzo treasury Safe from its single genesis owner to a real multisig: the Safe calls
/// itself, `addOwnerWithThreshold` then `changeThreshold`, each executed by the owner's own `execTransaction`.
/// Value is always zero and the operation is a plain call, so no fund moves. This script only prints the calls and
/// the EIP-712 Safe transaction hash the owner signs; it never broadcasts. Run:
///   forge script script/SafeMigrate.s.sol --sig 'run(address,address,uint256)' <safe> <newOwner> <finalThreshold>
contract SafeMigrate is Script {
    /// @notice First call: add `newOwner`, threshold unchanged at 1.
    function addOwnerData(address newOwner) public pure returns (bytes memory) {
        return abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", newOwner, 1);
    }

    /// @notice Second call: raise the threshold once the owners are in place.
    function changeThresholdData(uint256 threshold) public pure returns (bytes memory) {
        return abi.encodeWithSignature("changeThreshold(uint256)", threshold);
    }

    /// @notice The Safe transaction hash for a self-call at the Safe's current nonce.
    function safeTxHash(ISafe safe, bytes memory data, uint256 nonce) public view returns (bytes32) {
        return safe.getTransactionHash(address(safe), 0, data, 0, 0, 0, 0, address(0), address(0), nonce);
    }

    function run(address safe, address newOwner, uint256 finalThreshold) external view {
        require(newOwner != address(0) && finalThreshold >= 1, "arguments");
        ISafe s = ISafe(safe);
        uint256 n = s.nonce();
        console2.log("1. addOwnerWithThreshold to the Safe, nonce", n);
        console2.logBytes(addOwnerData(newOwner));
        console2.logBytes32(safeTxHash(s, addOwnerData(newOwner), n));
        console2.log("2. changeThreshold to the Safe, nonce", n + 1);
        console2.logBytes(changeThresholdData(finalThreshold));
        console2.logBytes32(safeTxHash(s, changeThresholdData(finalThreshold), n + 1));
    }
}
