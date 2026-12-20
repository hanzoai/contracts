// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {HMMPool} from "./HMMPool.sol";

/// @title HMMFactory
/// @notice Canonical pool factory for Hanzo Hamiltonian Market Maker (HIP-0008) pairs.
/// @dev Enforces canonical sorted `(token0, token1)` deduplication, deterministic `CREATE2` pool
///      deployment, resource classification (`"compute:gpu-hr"`, `"hmem:call-credits"`,
///      `"token:ai-si"`), and `$SI` Governor Timelock ownership of every created pool.
contract HMMFactory {
    address public governor;
    address public treasury;
    bool public permissionlessCreation;

    mapping(address => mapping(address => address)) internal _pools;
    address[] internal _allPools;

    event PoolCreated(
        address indexed token0, address indexed token1, address indexed pool, string resourceKind, uint256 poolIndex
    );
    event PermissionlessCreationUpdated(bool enabled);
    event TreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);
    event GovernorTransferred(address indexed oldGovernor, address indexed newGovernor);

    error ZeroAddress();
    error IdenticalTokens();
    error EmptyResourceKind();
    error PoolAlreadyExists(address existingPool);
    error NotAuthorized();
    error IndexOutOfBounds(uint256 index, uint256 length);

    modifier onlyGovernor() {
        if (msg.sender != governor) revert NotAuthorized();
        _;
    }

    constructor(address governor_, address treasury_, bool permissionlessCreation_) {
        if (governor_ == address(0) || treasury_ == address(0)) revert ZeroAddress();
        governor = governor_;
        treasury = treasury_;
        permissionlessCreation = permissionlessCreation_;
    }

    /// @notice Deploys a canonical `HMMPool` for `(tokenA, tokenB)` with the given resource kind.
    /// @param tokenA First ERC-20 token address.
    /// @param tokenB Second ERC-20 token address.
    /// @param resourceKind Resource category tag (e.g. `"compute:gpu-hr"`, `"hmem:call-credits"`, `"token:ai-si"`).
    /// @return pool Address of the newly created `HMMPool`.
    function createPool(address tokenA, address tokenB, string calldata resourceKind) external returns (address pool) {
        if (!permissionlessCreation && msg.sender != governor) revert NotAuthorized();
        if (tokenA == address(0) || tokenB == address(0)) revert ZeroAddress();
        if (tokenA == tokenB) revert IdenticalTokens();
        if (bytes(resourceKind).length == 0) revert EmptyResourceKind();

        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        address existing = _pools[token0][token1];
        if (existing != address(0)) revert PoolAlreadyExists(existing);

        bytes32 salt = keccak256(abi.encode(token0, token1));
        HMMPool deployed = new HMMPool{salt: salt}(token0, token1, resourceKind, governor, treasury);
        pool = address(deployed);

        _pools[token0][token1] = pool;
        _pools[token1][token0] = pool;
        _allPools.push(pool);

        emit PoolCreated(token0, token1, pool, resourceKind, _allPools.length - 1);
    }

    /// @notice Returns the pool address for `(tokenA, tokenB)` regardless of argument order.
    function getPool(address tokenA, address tokenB) external view returns (address) {
        return _pools[tokenA][tokenB];
    }

    /// @notice Returns the total number of pools created by this factory.
    function poolCount() external view returns (uint256) {
        return _allPools.length;
    }

    /// @notice Returns the pool address at `index` in creation order.
    function poolAt(uint256 index) external view returns (address) {
        uint256 len = _allPools.length;
        if (index >= len) revert IndexOutOfBounds(index, len);
        return _allPools[index];
    }

    /// @notice Toggles whether non-governor callers may deploy new pools.
    function setPermissionlessCreation(bool enabled) external onlyGovernor {
        permissionlessCreation = enabled;
        emit PermissionlessCreationUpdated(enabled);
    }

    /// @notice Updates the default `$SI` fee treasury assigned to newly created pools.
    function setTreasury(address newTreasury) external onlyGovernor {
        if (newTreasury == address(0)) revert ZeroAddress();
        address old = treasury;
        treasury = newTreasury;
        emit TreasuryUpdated(old, newTreasury);
    }

    /// @notice Transfers factory governance to a new `$SI` Timelock / Governor executor.
    function transferGovernor(address newGovernor) external onlyGovernor {
        if (newGovernor == address(0)) revert ZeroAddress();
        address old = governor;
        governor = newGovernor;
        emit GovernorTransferred(old, newGovernor);
    }
}
