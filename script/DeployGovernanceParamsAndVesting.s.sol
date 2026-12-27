// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {HanzoTokenomics2T, LinearVestingVaultV1} from "../src/governance/LinearVestingVaultV1.sol";
import {NetworkParamsPresets, NetworkParamsV1} from "../src/governance/NetworkParamsV1.sol";

/// @title DeployGovernanceParamsAndVesting
/// @notice Deterministic deployment helper for the unified `NetworkParamsV1` registry (LUX/ZOO/HANZO)
///         and the Hanzo 2T Tokenomics `LinearVestingVaultV1` instances:
///           - DAO 100-year vault (`1T AI`, `VEST_100Y`, `Curve.HALVING_4Y_ANNUAL_STEP`)
///           - Operating company 4-year vault (`100B AI`, `VEST_4Y`, `Curve.LINEAR` — Hanzo Industries, Inc.
///             on 36963, Lux Industries, Inc. on 96369, Zoo Industries, Inc. on 200200)
///         Aligned with the 2-Safe custody topology across `lux.network`, `zoo.network`, and `hanzo.network`
///         (1 DAO Safe `1/1 0x9011` -> Zoo Labs Foundation Inc / DAO; 1 Company Safe `1/1 0x9011` -> operating company).
/// @dev Never broadcasts unless explicitly invoked with `--broadcast`. Purely stages and verifies exact 2T math.
contract DeployGovernanceParamsAndVesting is Script {
    uint256 public constant HARD_CAP = HanzoTokenomics2T.HARD_CAP;
    uint256 public constant DAO_ALLOCATION = HanzoTokenomics2T.DAO_ALLOCATION;
    uint256 public constant COMPANY_ALLOCATION = HanzoTokenomics2T.COMPANY_ALLOCATION;
    uint256 public constant POAI_POOL = HanzoTokenomics2T.POAI_POOL;
    uint256 public constant POAI_ERA0_CAP = HanzoTokenomics2T.POAI_ERA0_CAP;

    uint64 public constant VEST_4Y = HanzoTokenomics2T.VEST_4Y;
    uint64 public constant VEST_10Y = HanzoTokenomics2T.VEST_10Y;
    uint64 public constant VEST_100Y = HanzoTokenomics2T.VEST_100Y;
    uint64 public constant LUX_GENESIS_START = HanzoTokenomics2T.LUX_GENESIS_START;

    address public constant BOOTSTRAP_SAFE_OWNER = HanzoTokenomics2T.BOOTSTRAP_SAFE_OWNER;
    address public constant HANZO_DAO_TIMELOCK = HanzoTokenomics2T.HANZO_DAO_TIMELOCK;
    address public constant HANZO_CORP_SAFE = HanzoTokenomics2T.HANZO_CORP_SAFE;

    struct Deployment {
        NetworkParamsV1 networkParams;
        LinearVestingVaultV1 daoVault;
        LinearVestingVaultV1 companyVault;
    }

    function deployHanzo(
        uint64 vestStart,
        address daoBeneficiary,
        address companyBeneficiary,
        address timelock,
        address guardian
    )
        public
        returns (Deployment memory d)
    {
        require(DAO_ALLOCATION + COMPANY_ALLOCATION + POAI_POOL == HARD_CAP, "2T split invariant");
        require(POAI_ERA0_CAP * 2 == POAI_POOL, "Era 0 halving invariant");

        d.networkParams = new NetworkParamsV1(uint64(36_963), timelock, guardian, NetworkParamsPresets.hanzoMainnet());
        d.daoVault = new LinearVestingVaultV1(
            daoBeneficiary, vestStart, VEST_100Y, 0, LinearVestingVaultV1.Curve.HALVING_4Y_ANNUAL_STEP
        );
        d.companyVault =
            new LinearVestingVaultV1(companyBeneficiary, vestStart, VEST_4Y, 0, LinearVestingVaultV1.Curve.LINEAR);

        console2.log("NetworkParamsV1 (HANZO 36963):", address(d.networkParams));
        console2.log("DAO 100y Halving Vault:", address(d.daoVault));
        console2.log("Company 4y Linear Vault:", address(d.companyVault));
    }

    function deployNetworkParams(
        uint64 networkId,
        address timelock,
        address guardian
    )
        public
        returns (NetworkParamsV1 params)
    {
        NetworkParamsV1.NetworkParams memory preset;
        if (networkId == 96_369) {
            preset = NetworkParamsPresets.luxMainnet();
        } else if (networkId == 200_200) {
            preset = NetworkParamsPresets.zooMainnet();
        } else {
            preset = NetworkParamsPresets.hanzoMainnet();
        }
        params = new NetworkParamsV1(networkId, timelock, guardian, preset);
    }
}
