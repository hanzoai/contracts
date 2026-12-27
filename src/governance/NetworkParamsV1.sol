// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

/// @title NetworkParamsV1
/// @notice Canonical governance-adjustable parameter registry usable identically on
///         LUX (chainId 96369), ZOO (chainId 200200), and HANZO (chainId 36963).
/// @dev Only `TIMELOCK` may schedule updates. Every scheduled update must pass hard safety
///      bounds and waits `ACTIVATION_DELAY` (1 day) before permissionless `activate()`.
///      An optional `GUARDIAN` (or `TIMELOCK` itself) may `veto()` a pending update prior to
///      activation. Indexed events (`ParamsScheduled`, `ParamsActivated`, `ParamsVetoed`) allow
///      `hanzod` validators, `lux-bridge`, `explorer`, and Thinking Nodes (HIP-0113) to track
///      live governance-approved parameters from one canonical contract on all three networks.
contract NetworkParamsV1 {
    // -------------------------------------------------------------------------
    // Canonical Network IDs
    // -------------------------------------------------------------------------

    uint64 public constant LUX_MAINNET_CHAIN_ID = 96_369;
    uint64 public constant ZOO_MAINNET_CHAIN_ID = 200_200;
    uint64 public constant HANZO_MAINNET_CHAIN_ID = 36_963;

    // -------------------------------------------------------------------------
    // Activation & Basis-Point Constants
    // -------------------------------------------------------------------------

    uint64 public constant ACTIVATION_DELAY = 1 days;
    uint16 public constant BPS = 10_000;

    // -------------------------------------------------------------------------
    // Hard Safety Bounds
    // -------------------------------------------------------------------------

    // 1. Fee & Gas Config
    uint256 public constant MIN_BASE_FEE_FLOOR = 1;
    uint256 public constant MAX_BASE_FEE_CEIL = 10_000 gwei;
    uint64 public constant MIN_TARGET_GAS_PER_10S = 1_000_000;
    uint64 public constant MAX_TARGET_GAS_PER_10S = 10_000_000_000;
    uint64 public constant MIN_GAS_LIMIT = 1_000_000;
    uint64 public constant MAX_GAS_LIMIT = 1_000_000_000;
    uint64 public constant MIN_BASE_FEE_CHANGE_DENOMINATOR = 2;
    uint64 public constant MAX_BASE_FEE_CHANGE_DENOMINATOR = 1000;
    uint64 public constant MAX_BLOCK_GAS_COST_CEIL = 100_000_000;

    // 2. Validator & Staking Config
    uint256 public constant MIN_VALIDATOR_STAKE_FLOOR = 1 ether;
    uint256 public constant MAX_VALIDATOR_STAKE_CEIL = 100_000_000_000 ether;
    uint256 public constant MIN_DELEGATOR_STAKE_FLOOR = 1 ether;
    uint64 public constant MIN_UNBOND_COOLDOWN = 1 days;
    uint64 public constant MAX_UNBOND_COOLDOWN = 90 days;
    uint32 public constant MIN_VALIDATORS = 1;
    uint32 public constant MAX_VALIDATORS_CEIL = 10_000;
    uint16 public constant MIN_UPTIME_THRESHOLD_BPS = 5000;

    // 3. PoAI Emission & Reward Config
    uint256 public constant MAX_ERA0_CAP = 500_000_000_000 ether;
    uint64 public constant MIN_ERA_SECONDS = 365 days;
    uint64 public constant MAX_ERA_SECONDS = 8 * 365 days;
    uint32 public constant MIN_ERA_EPOCHS = 1;
    uint32 public constant MAX_ERA_EPOCHS = 4096;
    uint8 public constant MAX_QUALITY_MIN = 100;
    uint256 public constant MIN_PER_REQUEST_CEILING = 0.001 ether;
    uint256 public constant MAX_PER_REQUEST_CEILING = 1 ether;
    uint16 public constant MAX_TEE_BONUS_BPS = 5000;
    uint16 public constant MAX_AVAILABILITY_BPS = 10_000;
    uint64 public constant MIN_CLAIM_TTL = 1 hours;
    uint64 public constant MAX_CLAIM_TTL = 30 days;

    // 4. Protocol Fee & Governance Bounds
    uint16 public constant MAX_PROTOCOL_FEE_BPS = 2000;
    uint16 public constant MAX_FEE_BURN_BPS = 5000;
    uint256 public constant MIN_DAILY_MINT_SI_FLOOR = 1000 ether;
    uint256 public constant MAX_DAILY_MINT_SI_CEIL = 1_000_000 ether;
    uint16 public constant MIN_MINT_CAP_BPS = 100;
    uint16 public constant MAX_MINT_CAP_BPS = 2000;
    uint64 public constant MIN_VE_WARMUP_SECONDS = 1 days;
    uint64 public constant MAX_VE_WARMUP_SECONDS = 180 days;

    // -------------------------------------------------------------------------
    // Parameter Structs
    // -------------------------------------------------------------------------

    struct FeeGasConfig {
        uint256 minBaseFee;
        uint64 targetGasPer10s;
        uint64 gasLimit;
        uint64 baseFeeChangeDenominator;
        uint64 minBlockGasCost;
        uint64 maxBlockGasCost;
        uint64 blockGasCostStep;
    }

    struct ValidatorStakingConfig {
        uint256 minValidatorStake;
        uint256 minDelegatorStake;
        uint64 unbondCooldown;
        uint32 maxValidators;
        uint16 uptimeThresholdBps;
    }

    struct PoAIConfig {
        uint256 era0Cap;
        uint64 eraSeconds;
        uint32 eraEpochs;
        uint16 userSplitBps;
        uint16 providerSplitBps;
        uint8 qualityMin;
        uint256 perRequestCeiling;
        uint16 teeBonusBps;
        uint16 availability24hBps;
        uint16 availability48hBps;
        uint64 claimTTL;
    }

    struct ProtocolGovernanceConfig {
        uint16 protocolFeeBps;
        uint16 xSIFeeShareBps;
        uint16 feeBurnBps;
        uint256 minDailyMintSI;
        uint16 mintCapBps;
        uint64 veWarmupSeconds;
    }

    struct NetworkParams {
        FeeGasConfig feeGas;
        ValidatorStakingConfig validatorStaking;
        PoAIConfig poai;
        ProtocolGovernanceConfig protocolGov;
    }

    // -------------------------------------------------------------------------
    // Immutables & State
    // -------------------------------------------------------------------------

    /// @notice Network / chain identifier (96369 LUX, 200200 ZOO, 36963 HANZO).
    uint64 public immutable NETWORK_ID;

    /// @notice Sole authority allowed to schedule parameter updates (DAO Timelock).
    address public immutable TIMELOCK;

    /// @notice Optional Guardian allowed to veto a pending update before activation (address(0) = none).
    address public immutable GUARDIAN;

    /// @notice Monotonically increasing active parameter epoch (starts at 1).
    uint64 public epoch;

    /// @notice Epoch of the currently queued update (0 when none pending).
    uint64 public pendingEpoch;

    /// @notice Earliest timestamp when the pending update can be activated (0 when none pending).
    uint64 public pendingActiveAt;

    NetworkParams private _active;
    NetworkParams private _pending;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event ParamsScheduled(
        uint64 indexed networkId,
        uint64 indexed epoch,
        uint64 activeAt,
        bytes32 indexed paramsHash,
        NetworkParams params
    );

    event ParamsActivated(
        uint64 indexed networkId, uint64 indexed epoch, bytes32 indexed paramsHash, NetworkParams params
    );

    event ParamsVetoed(
        uint64 indexed networkId, uint64 indexed epoch, address indexed vetoer, bytes32 paramsHash, bytes32 reason
    );

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error ZeroAddress();
    error InvalidNetworkId();
    error NotTimelock();
    error NotAuthorizedVetoer();
    error UpdateAlreadyPending();
    error NoPendingUpdate();
    error ActivationDelayNotElapsed(uint64 activeAt, uint64 currentTimestamp);
    error FeeGasOutOfBounds();
    error ValidatorStakingOutOfBounds();
    error PoAIOutOfBounds();
    error ProtocolGovOutOfBounds();

    // -------------------------------------------------------------------------
    // Construction
    // -------------------------------------------------------------------------

    /// @param networkId_ Network / chain ID (e.g. 96369 LUX, 200200 ZOO, 36963 HANZO).
    /// @param timelock_ DAO Timelock address (non-zero).
    /// @param guardian_ Optional Guardian veto address (may be address(0)).
    /// @param initial_ Initial validated parameter set (activated immediately as epoch 1).
    constructor(uint64 networkId_, address timelock_, address guardian_, NetworkParams memory initial_) {
        if (networkId_ == 0) revert InvalidNetworkId();
        if (timelock_ == address(0)) revert ZeroAddress();
        validate(initial_);

        NETWORK_ID = networkId_;
        TIMELOCK = timelock_;
        GUARDIAN = guardian_;
        epoch = 1;
        _active = initial_;

        emit ParamsActivated(networkId_, 1, hashOf(1, initial_), initial_);
    }

    // -------------------------------------------------------------------------
    // Governance Lifecycle
    // -------------------------------------------------------------------------

    /// @notice Schedules a validated parameter update for activation after `ACTIVATION_DELAY`.
    ///         Strictly callable by `TIMELOCK`. Refuses to overwrite an existing pending update.
    function scheduleUpdate(NetworkParams calldata next) external returns (uint64 nextEpoch, uint64 activeAt) {
        if (msg.sender != TIMELOCK) revert NotTimelock();
        if (pendingActiveAt != 0) revert UpdateAlreadyPending();
        validate(next);

        nextEpoch = epoch + 1;
        activeAt = uint64(block.timestamp) + ACTIVATION_DELAY;

        _pending = next;
        pendingEpoch = nextEpoch;
        pendingActiveAt = activeAt;

        emit ParamsScheduled(NETWORK_ID, nextEpoch, activeAt, hashOf(nextEpoch, next), next);
    }

    /// @notice Permissionlessly activates the pending parameter update once `ACTIVATION_DELAY` has elapsed.
    function activate() external returns (uint64 activatedEpoch) {
        uint64 activeAt = pendingActiveAt;
        if (activeAt == 0) revert NoPendingUpdate();
        if (block.timestamp < activeAt) revert ActivationDelayNotElapsed(activeAt, uint64(block.timestamp));

        activatedEpoch = pendingEpoch;
        NetworkParams memory next = _pending;

        _active = next;
        epoch = activatedEpoch;
        delete _pending;
        pendingEpoch = 0;
        pendingActiveAt = 0;

        emit ParamsActivated(NETWORK_ID, activatedEpoch, hashOf(activatedEpoch, next), next);
    }

    /// @notice Vetoes a pending update prior to activation. Callable by `GUARDIAN` (if configured) or `TIMELOCK`.
    function veto(bytes32 reason) external {
        if (pendingActiveAt == 0) revert NoPendingUpdate();
        bool isGuardian = GUARDIAN != address(0) && msg.sender == GUARDIAN;
        if (msg.sender != TIMELOCK && !isGuardian) revert NotAuthorizedVetoer();

        uint64 vetoedEpoch = pendingEpoch;
        bytes32 vetoedHash = hashOf(vetoedEpoch, _pending);

        delete _pending;
        pendingEpoch = 0;
        pendingActiveAt = 0;

        emit ParamsVetoed(NETWORK_ID, vetoedEpoch, msg.sender, vetoedHash, reason);
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    function active() external view returns (NetworkParams memory) {
        return _active;
    }

    function pending() external view returns (NetworkParams memory params, uint64 nextEpoch, uint64 activeAt) {
        return (_pending, pendingEpoch, pendingActiveAt);
    }

    function activeFeeGas() external view returns (FeeGasConfig memory) {
        return _active.feeGas;
    }

    function activeValidatorStaking() external view returns (ValidatorStakingConfig memory) {
        return _active.validatorStaking;
    }

    function activePoAI() external view returns (PoAIConfig memory) {
        return _active.poai;
    }

    function activeProtocolGov() external view returns (ProtocolGovernanceConfig memory) {
        return _active.protocolGov;
    }

    function paramsHash() external view returns (bytes32) {
        return hashOf(epoch, _active);
    }

    function hashOf(uint64 epoch_, NetworkParams memory p) public view returns (bytes32) {
        return keccak256(abi.encode("hanzo/network-params/v1", NETWORK_ID, epoch_, p));
    }

    // -------------------------------------------------------------------------
    // Validation
    // -------------------------------------------------------------------------

    /// @notice Enforces hard safety bounds and cross-field invariants across all four parameter categories.
    function validate(NetworkParams memory p) public pure {
        // 1. Fee & Gas Config
        FeeGasConfig memory fg = p.feeGas;
        if (
            fg.minBaseFee < MIN_BASE_FEE_FLOOR || fg.minBaseFee > MAX_BASE_FEE_CEIL
                || fg.targetGasPer10s < MIN_TARGET_GAS_PER_10S || fg.targetGasPer10s > MAX_TARGET_GAS_PER_10S
                || fg.gasLimit < MIN_GAS_LIMIT || fg.gasLimit > MAX_GAS_LIMIT
                || fg.baseFeeChangeDenominator < MIN_BASE_FEE_CHANGE_DENOMINATOR
                || fg.baseFeeChangeDenominator > MAX_BASE_FEE_CHANGE_DENOMINATOR
                || fg.minBlockGasCost > fg.maxBlockGasCost || fg.maxBlockGasCost > MAX_BLOCK_GAS_COST_CEIL
                || fg.blockGasCostStep > fg.maxBlockGasCost
        ) {
            revert FeeGasOutOfBounds();
        }

        // 2. Validator & Staking Config
        ValidatorStakingConfig memory vs = p.validatorStaking;
        if (
            vs.minValidatorStake < MIN_VALIDATOR_STAKE_FLOOR || vs.minValidatorStake > MAX_VALIDATOR_STAKE_CEIL
                || vs.minDelegatorStake < MIN_DELEGATOR_STAKE_FLOOR || vs.minDelegatorStake > vs.minValidatorStake
                || vs.unbondCooldown < MIN_UNBOND_COOLDOWN || vs.unbondCooldown > MAX_UNBOND_COOLDOWN
                || vs.maxValidators < MIN_VALIDATORS || vs.maxValidators > MAX_VALIDATORS_CEIL
                || vs.uptimeThresholdBps < MIN_UPTIME_THRESHOLD_BPS || vs.uptimeThresholdBps > BPS
        ) {
            revert ValidatorStakingOutOfBounds();
        }

        // 3. PoAI Emission & Reward Config
        PoAIConfig memory po = p.poai;
        if (
            po.era0Cap > MAX_ERA0_CAP || po.eraSeconds < MIN_ERA_SECONDS || po.eraSeconds > MAX_ERA_SECONDS
                || po.eraEpochs < MIN_ERA_EPOCHS || po.eraEpochs > MAX_ERA_EPOCHS
                || uint256(po.userSplitBps) + uint256(po.providerSplitBps) != BPS || po.qualityMin > MAX_QUALITY_MIN
                || po.perRequestCeiling < MIN_PER_REQUEST_CEILING || po.perRequestCeiling > MAX_PER_REQUEST_CEILING
                || po.teeBonusBps > MAX_TEE_BONUS_BPS || po.availability24hBps > MAX_AVAILABILITY_BPS
                || po.availability48hBps > MAX_AVAILABILITY_BPS || po.claimTTL < MIN_CLAIM_TTL
                || po.claimTTL > MAX_CLAIM_TTL
        ) {
            revert PoAIOutOfBounds();
        }

        // 4. Protocol Fee & Governance Bounds
        ProtocolGovernanceConfig memory pg = p.protocolGov;
        if (
            pg.protocolFeeBps > MAX_PROTOCOL_FEE_BPS || pg.feeBurnBps > MAX_FEE_BURN_BPS
                || uint256(pg.xSIFeeShareBps) + uint256(pg.feeBurnBps) > BPS
                || pg.minDailyMintSI < MIN_DAILY_MINT_SI_FLOOR || pg.minDailyMintSI > MAX_DAILY_MINT_SI_CEIL
                || pg.mintCapBps < MIN_MINT_CAP_BPS || pg.mintCapBps > MAX_MINT_CAP_BPS
                || pg.veWarmupSeconds < MIN_VE_WARMUP_SECONDS || pg.veWarmupSeconds > MAX_VE_WARMUP_SECONDS
        ) {
            revert ProtocolGovOutOfBounds();
        }
    }
}

/// @title NetworkParamsPresets
/// @notice Canonical genesis presets for LUX (96369), ZOO (200200), and HANZO (36963).
library NetworkParamsPresets {
    /// @notice LUX C-Chain (96369): 2T fixed supply (no C-chain emission, 50% base-fee burn per LP-3050).
    function luxMainnet() internal pure returns (NetworkParamsV1.NetworkParams memory) {
        return NetworkParamsV1.NetworkParams({
            feeGas: NetworkParamsV1.FeeGasConfig({
                minBaseFee: 25 gwei,
                targetGasPer10s: 500_000_000,
                gasLimit: 12_000_000,
                baseFeeChangeDenominator: 36,
                minBlockGasCost: 0,
                maxBlockGasCost: 1_000_000,
                blockGasCostStep: 200_000
            }),
            validatorStaking: NetworkParamsV1.ValidatorStakingConfig({
                minValidatorStake: 1_000_000 ether,
                minDelegatorStake: 1000 ether,
                unbondCooldown: 14 days,
                maxValidators: 2000,
                uptimeThresholdBps: 8000
            }),
            poai: NetworkParamsV1.PoAIConfig({
                era0Cap: 0,
                eraSeconds: 126_230_400,
                eraEpochs: 1461,
                userSplitBps: 7000,
                providerSplitBps: 3000,
                qualityMin: 0,
                perRequestCeiling: 1 ether,
                teeBonusBps: 0,
                availability24hBps: 0,
                availability48hBps: 0,
                claimTTL: 7 days
            }),
            protocolGov: NetworkParamsV1.ProtocolGovernanceConfig({
                protocolFeeBps: 300,
                xSIFeeShareBps: 5000,
                feeBurnBps: 5000,
                minDailyMintSI: 10_000 ether,
                mintCapBps: 500,
                veWarmupSeconds: 30 days
            })
        });
    }

    /// @notice ZOO Mainnet (200200): 2T fixed supply (50/50 DAO/Fair-Launch split per ZIP-0035, governance-adjustable).
    function zooMainnet() internal pure returns (NetworkParamsV1.NetworkParams memory) {
        return NetworkParamsV1.NetworkParams({
            feeGas: NetworkParamsV1.FeeGasConfig({
                minBaseFee: 25 gwei,
                targetGasPer10s: 500_000_000,
                gasLimit: 12_000_000,
                baseFeeChangeDenominator: 36,
                minBlockGasCost: 0,
                maxBlockGasCost: 1_000_000,
                blockGasCostStep: 200_000
            }),
            validatorStaking: NetworkParamsV1.ValidatorStakingConfig({
                minValidatorStake: 1_000_000 ether,
                minDelegatorStake: 1000 ether,
                unbondCooldown: 14 days,
                maxValidators: 1000,
                uptimeThresholdBps: 8000
            }),
            poai: NetworkParamsV1.PoAIConfig({
                era0Cap: 0,
                eraSeconds: 126_230_400,
                eraEpochs: 1461,
                userSplitBps: 7000,
                providerSplitBps: 3000,
                qualityMin: 0,
                perRequestCeiling: 1 ether,
                teeBonusBps: 1000,
                availability24hBps: 500,
                availability48hBps: 1500,
                claimTTL: 7 days
            }),
            protocolGov: NetworkParamsV1.ProtocolGovernanceConfig({
                protocolFeeBps: 300,
                xSIFeeShareBps: 6000,
                feeBurnBps: 2000,
                minDailyMintSI: 10_000 ether,
                mintCapBps: 500,
                veWarmupSeconds: 30 days
            })
        });
    }

    /// @notice HANZO Mainnet (36963): 2T hard cap (1T DAO 100y vest + 100B Company 4y vest + 900B PoAI pool, Era 0 = 450B).
    function hanzoMainnet() internal pure returns (NetworkParamsV1.NetworkParams memory) {
        return NetworkParamsV1.NetworkParams({
            feeGas: NetworkParamsV1.FeeGasConfig({
                minBaseFee: 25 gwei,
                targetGasPer10s: 500_000_000,
                gasLimit: 30_000_000,
                baseFeeChangeDenominator: 36,
                minBlockGasCost: 0,
                maxBlockGasCost: 1_000_000,
                blockGasCostStep: 200_000
            }),
            validatorStaking: NetworkParamsV1.ValidatorStakingConfig({
                minValidatorStake: 1_000_000 ether,
                minDelegatorStake: 1000 ether,
                unbondCooldown: 7 days,
                maxValidators: 2000,
                uptimeThresholdBps: 8000
            }),
            poai: NetworkParamsV1.PoAIConfig({
                era0Cap: 450_000_000_000 ether,
                eraSeconds: 126_230_400,
                eraEpochs: 1461,
                userSplitBps: 7000,
                providerSplitBps: 3000,
                qualityMin: 0,
                perRequestCeiling: 1 ether,
                teeBonusBps: 1500,
                availability24hBps: 500,
                availability48hBps: 1500,
                claimTTL: 7 days
            }),
            protocolGov: NetworkParamsV1.ProtocolGovernanceConfig({
                protocolFeeBps: 300,
                xSIFeeShareBps: 5000,
                feeBurnBps: 2500,
                minDailyMintSI: 10_000 ether,
                mintCapBps: 500,
                veWarmupSeconds: 30 days
            })
        });
    }
}
