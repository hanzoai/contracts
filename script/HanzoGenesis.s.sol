// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";
import {WLUX} from "@luxfi/tokens/WLUX.sol";
import {GovToken} from "@luxfi/governance/GovToken.sol";
import {GovMinter} from "@luxfi/governance/GovMinter.sol";
import {Guardian} from "@luxfi/governance/Guardian.sol";
import {VeVotes} from "@luxfi/governance/VeVotes.sol";
import {Governor} from "@luxfi/governance/Governor.sol";
import {Timelock} from "@luxfi/governance/Timelock.sol";
import {LiquidLUX} from "@luxfi/liquid/LiquidLUX.sol";
import {PoAIParams} from "@luxfi/ai/governance/PoAIParams.sol";
import {GenesisClaim} from "../src/genesis/GenesisClaim.sol";

/// @notice The Hanzo governance stack as a genesis fragment (LP-3004 instantiated for $AI):
///   WAI (wrapped native AI) -> SI (GovToken) -> xSI (fees) | veSI (votes, locks SI) ->
///   Governor -> Timelock -> PoAIParams, the SI minter (GovMinter: mints only against deposited WAI) and GenesisClaim.
/// Every contract is generic and lives in luxfi/standard; this file only names and wires them.
/// Addresses come from (DEPLOYER, nonce), so they are the same on every machine for a given
/// (`genesisStart`, `chainId`, `signer`). There is no premine: every supply is zero and no
/// account holds native AI. Run:
///   forge script script/HanzoGenesis.s.sol --sig 'run(uint64,uint64,address,address)' 1789776000 36963 <iamSigner|0> <guardian|0>
/// 1789776000 = 2026-09-19T00:00:00Z, era 0 start. Chains: 36963 Hanzo, 36962 testnet, 36964 devnet.
/// Writes deployments/hanzo-genesis-{addresses,state}.json (36963; others get a `-<chainId>` suffix).
/// Needs a chain with Shanghai and Cancun active from genesis (durangoTimestamp and quasarTimestamp 0):
/// the code uses PUSH0 and MCOPY.
/// Every number below marked PROPOSAL is the owner's to confirm; nothing else is invented.
contract HanzoGenesis is Script {
    /// @dev Nobody holds a key for this address; it only fixes the CREATE addresses.
    address public constant DEPLOYER = 0x000000000000000000000000000000000000A100;
    uint64 public constant MAINNET = 36_963;

    uint256 public constant TIMELOCK_DELAY = 2 days; //  PROPOSAL
    uint48 public constant VOTING_DELAY = 1 days; //     PROPOSAL
    uint32 public constant VOTING_PERIOD = 7 days; //    PROPOSAL
    uint256 public constant PROPOSAL_THRESHOLD = 100_000 ether; // PROPOSAL (veSI votes)
    uint256 public constant QUORUM_PERCENT = 4; //       PROPOSAL
    uint256 public constant QUORUM_FLOOR = 100_000 ether; // HIP-1480: cap of the floor min(cap, 20% of veSI)
    uint256 public constant GUARDIAN_TERM = 90 days; //  PROPOSAL (Governor veto term, only if a guardian is given)

    struct Stack {
        Timelock timelock;
        WLUX wai;
        GovToken si;
        LiquidLUX xsi;
        VeVotes vesi;
        Governor governor;
        PoAIParams params;
        GovMinter minter;
        GenesisClaim claim;
    }

    function run(uint64 genesisStart, uint64 chainId, address signer, address guardian) external {
        Stack memory s = deploy(genesisStart, chainId, signer, guardian);
        string memory k = "addrs";
        vm.serializeAddress(k, "deployer", DEPLOYER);
        vm.serializeUint(k, "chainId", chainId);
        vm.serializeAddress(k, "signer", signer);
        vm.serializeUint(k, "genesisStart", genesisStart);
        vm.serializeAddress(k, "Timelock", address(s.timelock));
        vm.serializeAddress(k, "WAI", address(s.wai));
        vm.serializeAddress(k, "SI", address(s.si));
        vm.serializeAddress(k, "xSI", address(s.xsi));
        vm.serializeAddress(k, "veSI", address(s.vesi));
        vm.serializeAddress(k, "Governor", address(s.governor));
        vm.serializeAddress(k, "PoAIParams", address(s.params));
        vm.serializeAddress(k, "GenesisClaim", address(s.claim));
        vm.serializeBytes32(k, "claimsAnchorRoot", anchorRoot(s.claim));
        string memory out = vm.serializeAddress(k, "GovMinter", address(s.minter));
        string memory sfx = chainId == MAINNET ? "" : string.concat("-", vm.toString(uint256(chainId)));
        vm.writeJson(out, string.concat("deployments/hanzo-genesis-addresses", sfx, ".json"));
        vm.dumpState(string.concat("deployments/hanzo-genesis-state", sfx, ".json"));
        console2.log("Timelock", address(s.timelock));
        console2.log("SI", address(s.si));
    }

    /// @notice The claims root the A-chain attests for a chain: the one leaf keccak256(pad32(claim) || CAP), no proof.
    function anchorRoot(GenesisClaim c) public view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes32(uint256(uint160(address(c)))), c.CAP()));
    }

    /// @notice Deploys and wires the stack from DEPLOYER at nonce 0, then hands every role away.
    /// `signer` is the KMS-held IAM attestation key (zero: claims stay closed until the DAO sets it);
    /// `guardian` is a live standard `Guardian` (3-of-5 ML-DSA) that may veto a proposal and pause SI minting
    /// (zero: none). GenesisClaim sits at nonce 8; its CAP is pulled once from the PoAI precompile by `fund`.
    function deploy(
        uint64 genesisStart,
        uint64 chainId,
        address signer,
        address guardian
    )
        public
        returns (Stack memory s)
    {
        require(chainId == 36_962 || chainId == 36_963 || chainId == 36_964, "hanzo chain");
        vm.chainId(chainId);
        vm.warp(genesisStart);
        require(guardian == address(0) || Guardian(guardian).active(), "guardian");
        vm.startPrank(DEPLOYER);
        vm.setNonce(DEPLOYER, 0);

        address[] memory none = new address[](0);
        address[] memory anyone = new address[](1);
        s.timelock = new Timelock(TIMELOCK_DELAY, none, anyone, DEPLOYER); //                         nonce 0
        s.wai = new WLUX("Wrapped AI", "WAI"); //                                                     nonce 1
        s.si = new GovToken("SI", "SI", DEPLOYER); //                                      nonce 2
        s.xsi = new LiquidLUX(address(s.si), address(s.timelock), address(s.timelock), "xSI", "xSI"); // nonce 3
        s.vesi = new VeVotes(IERC20(address(s.si)), "veSI", "veSI"); //                               nonce 4 (locks SI, not xSI)
        s.governor = new Governor(
            "Hanzo DAO",
            IVotes(address(s.vesi)),
            s.timelock,
            VOTING_DELAY,
            VOTING_PERIOD,
            PROPOSAL_THRESHOLD,
            QUORUM_PERCENT,
            QUORUM_FLOOR,
            guardian,
            guardian == address(0) ? 0 : GUARDIAN_TERM
        ); //                                                                                         nonce 5
        s.params = new PoAIParams(address(s.timelock), genesisStart); //                              nonce 6
        s.minter = new GovMinter(address(s.si), address(s.wai), address(s.timelock), address(s.timelock), guardian); // nonce 7
        {
            string memory j = vm.readFile("deployments/genesis-claim-roots.json");
            bytes32 root = vm.parseJsonBytes32(j, string.concat(".chains.", vm.toString(uint256(chainId)), ".root"));
            uint256 cap = vm.parseUint(vm.parseJsonString(j, ".total_wei"));
            s.claim = new GenesisClaim(root, address(s.timelock), signer, cap); //   nonce 8
        }

        // Every call comes after the last CREATE: `forge script` spends a DEPLOYER nonce on each, `forge test` does not.
        s.vesi.bindTimelock(address(s.timelock)); // the only caller that may raise the vote warmup

        // GovMinter is the only minter at genesis; without it no SI exists, no veSI, no proposal, and the DAO could
        // never act. The role admin is the Timelock: a `Bond` for other collateral gets the role by proposal.
        s.si.grantRole(s.si.MINTER_ROLE(), address(s.minter));
        s.si.grantRole(s.si.DEFAULT_ADMIN_ROLE(), address(s.timelock));
        s.si.renounceRole(s.si.DEFAULT_ADMIN_ROLE(), DEPLOYER);

        // The Governor proposes; the Timelock executes; nobody keeps an admin key.
        s.timelock.grantRole(s.timelock.PROPOSER_ROLE(), address(s.governor));
        s.timelock.grantRole(s.timelock.CANCELLER_ROLE(), address(s.governor));
        s.xsi.grantRole(s.xsi.DEFAULT_ADMIN_ROLE(), address(s.timelock));
        s.xsi.grantRole(s.xsi.EMERGENCY_ROLE(), address(s.timelock));
        s.xsi.renounceRole(s.xsi.EMERGENCY_ROLE(), DEPLOYER);
        s.xsi.renounceRole(s.xsi.DEFAULT_ADMIN_ROLE(), DEPLOYER);
        s.timelock.renounceRole(s.timelock.DEFAULT_ADMIN_ROLE(), DEPLOYER);
        vm.stopPrank();
        require(s.governor.quorumFloorCap() == QUORUM_FLOOR, "quorum floor");
        require(!s.timelock.hasRole(s.timelock.CANCELLER_ROLE(), DEPLOYER), "standing canceller");
        if (guardian != address(0)) {
            require(!s.timelock.hasRole(s.timelock.PROPOSER_ROLE(), guardian), "guardian role");
            require(!s.timelock.hasRole(s.timelock.CANCELLER_ROLE(), guardian), "guardian role");
        }
        require(s.si.totalSupply() == 0, "SI premine");
    }
}
