// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";
import {WLUX} from "@luxfi/tokens/WLUX.sol";
import {DLUX} from "@luxfi/governance/DLUX.sol";
import {DLUXMinter} from "@luxfi/governance/DLUXMinter.sol";
import {VeVotes} from "@luxfi/governance/VeVotes.sol";
import {Governor} from "@luxfi/governance/Governor.sol";
import {Timelock} from "@luxfi/governance/Timelock.sol";
import {LiquidLUX} from "@luxfi/liquid/LiquidLUX.sol";
import {PoAIParams} from "@luxfi/ai/governance/PoAIParams.sol";

/// @notice The Hanzo governance stack as a genesis fragment (LP-3002 instantiated for $AI):
///   WAI (wrapped native AI) -> SI (stake-earned governance) -> xSI (fee share) | veSI (vote lock) ->
///   Governor -> Timelock -> PoAIParams.
/// Every contract is generic and lives in luxfi/standard; this file only names and wires them.
/// Addresses come from (DEPLOYER, nonce), so they are the same on every machine for a given
/// `genesisStart`. Run:  forge script script/HanzoGenesis.s.sol --sig 'run(uint64)' 1789776000
/// (1789776000 = 2026-09-19T00:00:00Z, era 0 start; the replay back-dates daily epochs from it)
/// Writes deployments/hanzo-genesis-state.json (code + storage of every account).
/// Every number below marked PROPOSAL is the owner's to confirm; nothing else is invented.
contract HanzoGenesis is Script {
    /// @dev Nobody holds a key for this address; it only fixes the CREATE addresses.
    address public constant DEPLOYER = 0x000000000000000000000000000000000000A100;

    uint256 public constant TIMELOCK_DELAY = 2 days; //  PROPOSAL
    uint48 public constant VOTING_DELAY = 1 days; //     PROPOSAL
    uint32 public constant VOTING_PERIOD = 7 days; //    PROPOSAL
    uint256 public constant PROPOSAL_THRESHOLD = 100_000 ether; // PROPOSAL (veSI votes)
    uint256 public constant QUORUM_PERCENT = 4; //       PROPOSAL

    struct Stack {
        Timelock timelock;
        WLUX wai;
        DLUX si;
        LiquidLUX xsi;
        VeVotes vesi;
        Governor governor;
        PoAIParams params;
        DLUXMinter aiMinter;
    }

    function run(uint64 genesisStart) external {
        Stack memory s = deploy(genesisStart);
        console2.log("genesisStart", genesisStart);
        console2.log("Timelock   ", address(s.timelock));
        console2.log("WAI        ", address(s.wai));
        console2.log("SI         ", address(s.si));
        console2.log("xSI        ", address(s.xsi));
        console2.log("veSI       ", address(s.vesi));
        console2.log("Governor   ", address(s.governor));
        console2.log("PoAIParams ", address(s.params));
        console2.log("AIMinter   ", address(s.aiMinter));
        vm.dumpState("deployments/hanzo-genesis-state.json");
    }

    /// @notice Deploys and wires the stack from DEPLOYER at nonce 0, then hands every role away.
    function deploy(uint64 genesisStart) public returns (Stack memory s) {
        vm.startPrank(DEPLOYER);
        vm.setNonce(DEPLOYER, 0);

        address[] memory none = new address[](0);
        address[] memory anyone = new address[](1);
        s.timelock = new Timelock(TIMELOCK_DELAY, none, anyone, DEPLOYER); //                           nonce 0
        s.wai = new WLUX("Wrapped AI", "WAI"); //                                                       nonce 1
        s.si = new DLUX(address(s.wai), address(s.timelock), address(s.timelock), "SI", "SI"); //        nonce 2
        s.xsi = new LiquidLUX(address(s.si), address(s.timelock), address(s.timelock), "xSI", "xSI"); // nonce 3
        s.vesi = new VeVotes(IERC20(address(s.si)), "Vote-Escrowed SI", "veSI"); //                     nonce 4 (locks SI, not xSI)
        s.governor = new Governor(
            "Hanzo DAO",
            IVotes(address(s.vesi)),
            s.timelock,
            VOTING_DELAY,
            VOTING_PERIOD,
            PROPOSAL_THRESHOLD,
            QUORUM_PERCENT,
            0
        ); //                                                                                           nonce 5
        s.params = new PoAIParams(address(s.timelock), genesisStart); //                                nonce 6
        s.aiMinter = new DLUXMinter(
            address(s.si), address(s.wai), address(s.timelock), address(s.timelock), address(s.timelock)
        ); //                                                                                           nonce 7

        // The Governor proposes; the Timelock executes; nobody keeps an admin key.
        s.timelock.grantRole(s.timelock.PROPOSER_ROLE(), address(s.governor));
        s.timelock.grantRole(s.timelock.CANCELLER_ROLE(), address(s.governor));
        s.xsi.grantRole(s.xsi.DEFAULT_ADMIN_ROLE(), address(s.timelock));
        s.xsi.grantRole(s.xsi.EMERGENCY_ROLE(), address(s.timelock));
        s.xsi.renounceRole(s.xsi.EMERGENCY_ROLE(), DEPLOYER);
        s.xsi.renounceRole(s.xsi.DEFAULT_ADMIN_ROLE(), DEPLOYER);
        s.timelock.renounceRole(s.timelock.DEFAULT_ADMIN_ROLE(), DEPLOYER);
        vm.stopPrank();
        // The AI minter's right to mint SI is itself a DAO act (grant MINTER_ROLE via proposal);
        // genesis does not pre-grant it, so SI starts with zero supply.
    }
}
