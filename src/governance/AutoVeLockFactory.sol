// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {VeLocker} from "./VeLocker.sol";

/**
 * @title AutoVeLockFactory
 * @author Hanzo AI
 * @notice Permissionless 1-click Auto-Stake + 4-Year Rolling `veSI` factory for Hanzo 36963.
 * @dev Deploys one deterministic non-upgradeable ERC-1167 `VeLocker` clone per `msg.sender`
 *      (`CREATE2` with `salt = bytes32(uint256(uint160(msg.sender)))`). Usable by any EOA,
 *      validator/PoAI operator, or multisig Safe (including the Hanzo `0x9011` treasury Safe).
 */
contract AutoVeLockFactory {
    // ============ Immutables ============

    address public immutable implementation;
    address public immutable wai;
    address public immutable govMinter;
    address public immutable si;
    address public immutable xSI;
    address public immutable veSI;

    // ============ State ============

    /// @notice Deployed `VeLocker` clone per owner address (zero until first `stakeAndLock`).
    mapping(address => address) public lockers;

    // ============ Events ============

    event LockerCreated(
        address indexed owner, address indexed locker, address indexed delegatee, uint16 xSIBps, bool autoRoll
    );
    event StakedAndLocked(address indexed owner, address indexed locker, uint256 nativeValue);

    // ============ Errors ============

    error ZeroAddress();

    // ============ Constructor ============

    constructor(address wai_, address govMinter_, address si_, address xSI_, address veSI_) {
        if (
            wai_ == address(0) || govMinter_ == address(0) || si_ == address(0) || xSI_ == address(0)
                || veSI_ == address(0)
        ) revert ZeroAddress();

        wai = wai_;
        govMinter = govMinter_;
        si = si_;
        xSI = xSI_;
        veSI = veSI_;

        implementation = address(new VeLocker(address(this), wai_, govMinter_, si_, xSI_, veSI_));
    }

    // ============ Entrypoint ============

    /**
     * @notice 1-click Auto-Stake + 4-Year Rolling `veSI`.
     * @dev Deterministically deploys (`CREATE2(salt = msg.sender)`) or reuses `msg.sender`'s personal
     *      `VeLocker` clone, wraps native AI -> WAI, mints SI up to `GovMinter.mintCapRemaining()`
     *      (safely queuing excess WAI inside the clone), optionally splits `xSIBps` into `xSI`
     *      (transferred to `msg.sender`), locks remaining SI for 208 weeks in `veSI`, and delegates
     *      to `delegatee` (defaults to `msg.sender` when `address(0)`).
     * @param delegatee Vote delegate address (`address(0)` defaults to `msg.sender`).
     * @param xSIBps    Basis points (`0..10_000`) of minted SI routed to liquid `xSI` fee vault.
     * @param autoRoll  Whether permissionless weekly `roll()` is enabled to pin 4-year max weight.
     * @return locker   The caller's personal `VeLocker` clone address.
     */
    function stakeAndLock(address delegatee, uint16 xSIBps, bool autoRoll) external payable returns (address locker) {
        locker = lockers[msg.sender];
        if (locker == address(0)) {
            bytes32 salt = bytes32(uint256(uint160(msg.sender)));
            locker = Clones.cloneDeterministic(implementation, salt);
            lockers[msg.sender] = locker;

            VeLocker(payable(locker)).initialize(msg.sender, delegatee, xSIBps, autoRoll);
            emit LockerCreated(msg.sender, locker, delegatee == address(0) ? msg.sender : delegatee, xSIBps, autoRoll);
        }

        VeLocker(payable(locker)).stakeFromFactory{value: msg.value}(delegatee, xSIBps, autoRoll);
        emit StakedAndLocked(msg.sender, locker, msg.value);
    }

    // ============ Views ============

    /// @notice Predicts the deterministic `CREATE2` `VeLocker` address for `user` before deployment.
    function predictLocker(address user) external view returns (address) {
        bytes32 salt = bytes32(uint256(uint160(user)));
        return Clones.predictDeterministicAddress(implementation, salt, address(this));
    }
}
