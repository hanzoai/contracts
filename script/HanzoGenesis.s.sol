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

interface ISafeProxyFactory {
    function createProxyWithNonce(
        address singleton,
        bytes calldata initializer,
        uint256 saltNonce
    )
        external
        returns (address proxy);
}

/// @notice The Hanzo governance stack as a genesis fragment (LP-3004 instantiated for $AI):
///   WAI (wrapped native AI) -> SI (GovToken) -> xSI (fees) | veSI (votes, locks SI) ->
///   Governor -> Timelock -> PoAIParams and the SI emission controller (GovMinter). The historic emission is one
///   native balance in the Hanzo treasury Safe (Safe v1.5.0, the luxfi/genesis predeploy pattern, 1-of-1).
/// Every contract is generic and lives in luxfi/standard; this file only names and wires them.
/// Addresses come from (DEPLOYER, nonce), so they are the same on every machine for a given
/// (`genesisStart`, `genesisTimestamp`, `chainId`). There is no premine: every token supply is zero and the only
/// native balance is the historic replay emission in the treasury Safe. Run:
///   forge script script/HanzoGenesis.s.sol --sig 'run(uint64,uint64,uint64,bytes32[5])' 1789776000 <genesisTimestamp> 36963 '[<h1>,<h2>,<h3>,<h4>,<h5>]'
/// 1789776000 = 2026-09-19T00:00:00Z, era 0 start. Chains: 36963 Hanzo, 36962 testnet, 36964 devnet.
/// Writes deployments/hanzo-genesis-{addresses,state,chain-config}-<chainId>.json for every network.
/// 36963 refuses to generate without the five Guardian key hashes; 36962 and 36964 may go without, labelled
/// `guardianStatus` in the addresses JSON.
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
    uint256 public constant QUORUM_FLOOR = 100_000 ether; // cap of the quorum-floor ramp (min(cap, 20% of veSI)); at or above the proposal threshold
    /// @notice Stand-in for the block-0 timestamp in rehearsal fragments (2027-01-15T08:00:00Z, deliberately not the
    /// era-0 start). The final mainnet fragment is built at launch with the real timestamp; mainnet refuses this one.
    uint64 public constant REHEARSAL_TIMESTAMP = 1_800_000_000;
    /// @notice Block-0 timestamp staged by the Hanzo chain lane (2026-12-13T00:00:00Z, end of replay epoch 84). The
    /// devnet, testnet and mainnet-rehearsal fragments use it; the mainnet launch fragment still waits for the
    /// coordinator's confirmation at fire time and may use this or a later value, passed explicitly.
    uint64 public constant STAGED_TIMESTAMP = 1_797_120_000;
    /// @notice Sole owner of the mainnet treasury Safe (threshold 1). Genesis state names it; nothing ever transacts
    /// here. The test networks (36962 testnet, 36964 devnet) take their own owner as a required input: a fresh key
    /// held in KMS, never this one, and `_build` refuses this address there.
    address public constant SAFE_OWNER_MAINNET = 0x9011E888251AB053B7bD1cdB598Db4f9DEd94714;
    /// @notice Salt nonce of the treasury Safe's CREATE2 proxy, as luxfi/genesis does for dao.safe.v1 and z.safe.v1.
    uint256 public constant SAFE_SALT_NONCE = uint256(keccak256("hanzo.safe.v1"));
    /// @notice The replay ledger's whole emission (user 64,353.8 AI + provider line 16,960.2 AI), credited to the Safe.
    uint256 public constant REPLAY_TOTAL = 81_314 ether;
    /// @notice Faucet balance on the test networks only (testnet 36962, devnet 36964), funded from their own genesis
    /// test allocation, separate from the replay credit. Mainnet has no faucet (fair launch).
    uint256 public constant FAUCET_ALLOCATION = 10_000 ether;
    /// @notice The supply ceiling the genesis total counts against.
    uint256 public constant MAX_SUPPLY = 1_000_000_000_000 ether;
    uint256 public constant GUARDIAN_TERM = 365 days; // owner decision (the Guardian's own sunset is 365 days from its deployment)

    /// @notice Emitted by the build's own assertions, so a test can prove each one ran.
    event OneClockChecked(uint64 genesisTimestamp);
    event SupplyChecked(uint256 total);

    struct Stack {
        Timelock timelock;
        WLUX wai;
        GovToken si;
        LiquidLUX xsi;
        VeVotes vesi;
        Governor governor;
        PoAIParams params;
        GovMinter minter;
        address safe; // the treasury Safe proxy
        address faucet; // test networks only; zero on mainnet
        Guardian guardian; // zero unless five ML-DSA key hashes were given
    }

    /// @param genesisStart era-0 start of the PoAI emission schedule.
    /// @param genesisTimestamp timestamp of block 0. The Guardian sunset and the Governor's guardian term run
    /// 365 days from it; it is a launch decision, never a constant, and zero is refused.
    /// @param safeOwner_ sole owner of the treasury Safe: SAFE_OWNER_MAINNET on mainnet, a fresh key on a test network.
    /// @param faucet_ the faucet account on a test network (zero on mainnet).
    function run(
        uint64 genesisStart,
        uint64 genesisTimestamp,
        uint64 chainId,
        address safeOwner_,
        address faucet_,
        bytes32[5] calldata guardianKeyHashes
    )
        external
    {
        Stack memory s = deploy(genesisStart, genesisTimestamp, chainId, safeOwner_, faucet_, guardianKeyHashes);
        _emit(s, genesisStart, genesisTimestamp, chainId, safeOwner_);
    }

    function _emit(
        Stack memory s,
        uint64 genesisStart,
        uint64 genesisTimestamp,
        uint64 chainId,
        address safeOwner_
    )
        internal
    {
        string memory sfx = string.concat("-", vm.toString(uint256(chainId)));
        string memory dir = "deployments/";
        bool placeholder = genesisTimestamp == REHEARSAL_TIMESTAMP;
        if (placeholder) console2.log("REHEARSAL: placeholder genesis timestamp, not for launch", genesisTimestamp);
        string memory k = "addrs";
        vm.serializeAddress(k, "deployer", DEPLOYER);
        vm.serializeUint(k, "chainId", chainId);
        vm.serializeUint(k, "genesisStart", genesisStart);
        vm.serializeUint(k, "genesisTimestamp", genesisTimestamp);
        vm.serializeString(
            k,
            "genesisTimestampStatus",
            placeholder
                ? "REHEARSAL placeholder: regenerate at launch with the block-0 timestamp"
                : genesisTimestamp == STAGED_TIMESTAMP
                    ? "staged block-0 value from the chain lane; the mainnet launch fragment waits for the coordinator's confirmation at fire time"
                    : "block 0"
        );
        vm.serializeAddress(k, "Timelock", address(s.timelock));
        vm.serializeAddress(k, "WAI", address(s.wai));
        vm.serializeAddress(k, "SI", address(s.si));
        vm.serializeAddress(k, "xSI", address(s.xsi));
        vm.serializeAddress(k, "veSI", address(s.vesi));
        vm.serializeAddress(k, "Governor", address(s.governor));
        vm.serializeAddress(k, "PoAIParams", address(s.params));
        vm.serializeAddress(k, "Safe", s.safe);
        vm.serializeAddress(k, "SafeOwner", safeOwner_);
        vm.serializeUint(k, "SafeThreshold", 1);
        vm.serializeUint(k, "SafeBalanceWei", REPLAY_TOTAL);
        vm.serializeAddress(k, "Faucet", s.faucet);
        vm.serializeUint(k, "FaucetBalanceWei", s.faucet == address(0) ? 0 : FAUCET_ALLOCATION);
        vm.serializeAddress(k, "SafeL2Singleton", _predeploy("safeL2Singleton").addr);
        vm.serializeAddress(k, "SafeProxyFactory", _predeploy("safeProxyFactory").addr);
        vm.serializeAddress(k, "SafeFallbackHandler", _predeploy("safeFallbackHandler").addr);
        vm.serializeAddress(k, "SafeSingletonFactory", _predeploy("safeSingletonFactory").addr);
        vm.serializeAddress(k, "Guardian", address(s.guardian));
        vm.serializeString(
            k,
            "guardianStatus",
            address(s.guardian) == address(0) ? "none: interim, regenerate with the five key hashes" : "3-of-5 ML-DSA"
        );
        string memory out = vm.serializeAddress(k, "GovMinter", address(s.minter));
        vm.writeJson(out, string.concat(dir, "hanzo-genesis-addresses", sfx, ".json"));
        vm.writeJson(chainConfig(chainId), string.concat(dir, "hanzo-chain-config", sfx, ".json"));
        vm.dumpState(string.concat(dir, "hanzo-genesis-state", sfx, ".json"));
        require(
            vm.parseJsonUint(
                    vm.readFile(string.concat(dir, "hanzo-genesis-addresses", sfx, ".json")), ".genesisTimestamp"
                ) == genesisTimestamp,
            "fragment header timestamp"
        );
        console2.log("Timelock", address(s.timelock));
        console2.log("SI", address(s.si));
    }

    /// @notice Writes only the chain-config requirements for a network. This needs no Guardian keys, so mainnet's
    /// can be committed ahead of its fragment.
    function runChainConfig(uint64 chainId) external {
        require(chainId == 36_962 || chainId == 36_963 || chainId == 36_964, "hanzo chain");
        string memory sfx = string.concat("-", vm.toString(uint256(chainId)));
        vm.writeJson(chainConfig(chainId), string.concat("deployments/hanzo-chain-config", sfx, ".json"));
    }

    /// @notice The chain-config requirements of this fragment, to be merged into the chain's config: Shanghai and
    /// Cancun active from genesis (the contracts use PUSH0 and MCOPY) and the ML-DSA precompile at 0x…12202, which
    /// is not always-on: without `mldsaConfig` it is absent and every Guardian verify reads invalid.
    function chainConfig(uint64 chainId) public returns (string memory) {
        string memory m = "mldsa";
        string memory mldsa = vm.serializeUint(m, "blockTimestamp", 0);
        string memory k = "chaincfg";
        vm.serializeUint(k, "chainId", chainId);
        vm.serializeUint(k, "durangoTimestamp", 0);
        vm.serializeUint(k, "quasarTimestamp", 0);
        return vm.serializeString(k, "mldsaConfig", mldsa);
    }

    /// @notice Deploys and wires the stack from DEPLOYER at nonce 0, then hands every role away.
    /// `guardian` is the owner-provided veto-only multisig (zero: none; the quorum floor alone then guards
    /// the first-mover window). The Guardian sits at nonce 8; the treasury Safe is predeployed and takes no nonce.
    function deploy(
        uint64 genesisStart,
        uint64 genesisTimestamp,
        uint64 chainId,
        address safeOwner_,
        address faucet_,
        bytes32[5] memory guardianKeyHashes
    )
        public
        returns (Stack memory)
    {
        require(
            chainId != MAINNET || genesisTimestamp != REHEARSAL_TIMESTAMP, "mainnet refuses the rehearsal timestamp"
        );
        if (chainId == MAINNET) {
            require(safeOwner_ == SAFE_OWNER_MAINNET, "mainnet Safe owner");
            require(faucet_ == address(0), "no faucet on mainnet");
        } else {
            require(
                safeOwner_ != address(0) && safeOwner_ != SAFE_OWNER_MAINNET, "test network needs its own Safe owner"
            );
            require(faucet_ != address(0) && faucet_ != safeOwner_, "test network needs a faucet account");
        }
        return _build(genesisStart, genesisTimestamp, chainId, safeOwner_, faucet_, guardianKeyHashes);
    }

    struct Predeploy {
        address addr;
        bytes32 codehash;
    }

    function _predeploy(string memory name) internal view returns (Predeploy memory p) {
        string memory j = vm.readFile("deployments/safe-predeploys.json");
        p.addr = vm.parseJsonAddress(j, string.concat(".", name, ".address"));
        p.codehash = vm.parseJsonBytes32(j, string.concat(".", name, ".codehash"));
    }

    /// @notice The Safe proxy creation initializer: `owner`, threshold 1, the compatibility handler.
    function safeInitializer(address owner, address fallbackHandler) public pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        return abi.encodeWithSignature(
            "setup(address[],uint256,address,bytes,address,address,uint256,address)",
            owners,
            1,
            address(0),
            bytes(""),
            fallbackHandler,
            address(0),
            0,
            address(0)
        );
    }

    /// @dev The Safe Singleton Factory (the deterministic deployer Safe's canonical v1.5.0 addresses come from) is
    /// predeployed; the released v1.5.0 SafeL2 singleton, SafeProxyFactory and CompatibilityFallbackHandler are then
    /// created through it with salt 0, exactly as on a live chain, so each lands at its canonical address with its
    /// canonical code hash and the singleton's own constructor locks it (threshold 1). The treasury proxy is created
    /// through the factory's createProxyWithNonce, so its address is reproducible on-chain. None of this takes a
    /// CREATE nonce from DEPLOYER.
    function _installSafe(address owner) internal returns (address safe) {
        string memory j = vm.readFile("deployments/safe-predeploys.json");
        Predeploy memory d = _predeploy("safeSingletonFactory");
        bytes memory runtime = vm.parseJsonBytes(j, ".safeSingletonFactory.code");
        require(keccak256(runtime) == d.codehash, "singleton factory code");
        vm.etch(d.addr, runtime);
        vm.setNonce(d.addr, 1);
        string[3] memory names = ["safeL2Singleton", "safeProxyFactory", "safeFallbackHandler"];
        for (uint256 i; i < 3; ++i) {
            Predeploy memory p = _predeploy(names[i]);
            bytes memory initcode = vm.parseJsonBytes(j, string.concat(".", names[i], ".initcode"));
            (bool ok, bytes memory ret) = d.addr.call(abi.encodePacked(bytes32(0), initcode));
            require(ok && ret.length == 20 && address(bytes20(ret)) == p.addr, "canonical address");
            require(p.addr.codehash == p.codehash, "canonical code hash");
        }
        Predeploy memory sg = _predeploy("safeL2Singleton");
        Predeploy memory f = _predeploy("safeProxyFactory");
        Predeploy memory h = _predeploy("safeFallbackHandler");
        safe = ISafeProxyFactory(f.addr).createProxyWithNonce(sg.addr, safeInitializer(owner, h.addr), SAFE_SALT_NONCE);
        vm.deal(safe, REPLAY_TOTAL);
    }

    /// @notice Genesis supply: every token supply is zero and the native balances are the replay emission in the
    /// treasury Safe plus, on a test network only, the faucet allocation, within the supply ceiling. Mainnet is
    /// exactly REPLAY_TOTAL. Native balances are summed over every account the fragment names.
    function assertSupply(Stack memory s) public {
        require(s.wai.totalSupply() == 0 && s.si.totalSupply() == 0, "token supply");
        address[12] memory held = [
            DEPLOYER,
            address(s.timelock),
            address(s.wai),
            address(s.si),
            address(s.xsi),
            address(s.vesi),
            address(s.governor),
            address(s.params),
            address(s.minter),
            address(s.guardian),
            s.safe,
            s.faucet
        ];
        uint256 total;
        for (uint256 i; i < held.length; ++i) {
            total += held[i].balance;
        }
        uint256 want = s.safe == address(0) ? 0 : REPLAY_TOTAL;
        if (s.faucet != address(0)) want += FAUCET_ALLOCATION;
        require(total == want, "genesis supply");
        require(total <= MAX_SUPPLY, "supply cap");
        if (s.safe != address(0)) require(s.safe.balance == REPLAY_TOTAL, "safe balance");
        emit SupplyChecked(total);
    }

    /// @dev Everything keyed to block 0 derives from the one timestamp: the Governor's quorum-numerator, cap and
    /// share checkpoints (slots 0xa, 0xd, 0xe; entry 0 packs value << 48 | clock key) and the Guardian sunset.
    /// A checkpoint keyed to any other time zeroes quorum, so a mismatch is refused here.
    function assertOneClock(Stack memory s, uint64 genesisTimestamp, bool hasGuardian) public {
        require(block.timestamp == genesisTimestamp, "clock");
        uint256[3] memory slots = [uint256(0xa), 0xd, 0xe];
        for (uint256 i; i < 3; ++i) {
            require(uint256(vm.load(address(s.governor), bytes32(slots[i]))) == 1, "one checkpoint");
            uint256 entry = uint256(vm.load(address(s.governor), bytes32(uint256(keccak256(abi.encode(slots[i]))))));
            require(entry & ((1 << 48) - 1) == genesisTimestamp, "checkpoint key");
        }
        if (hasGuardian) require(s.guardian.SUNSET() == uint256(genesisTimestamp) + GUARDIAN_TERM, "sunset");
        emit OneClockChecked(genesisTimestamp);
    }

    function _build(
        uint64 genesisStart,
        uint64 genesisTimestamp,
        uint64 chainId,
        address safeOwner_,
        address faucet_,
        bytes32[5] memory guardianKeyHashes
    )
        internal
        returns (Stack memory s)
    {
        require(chainId == 36_962 || chainId == 36_963 || chainId == 36_964, "hanzo chain");
        vm.chainId(chainId);
        require(genesisTimestamp != 0, "genesis timestamp");
        vm.warp(genesisTimestamp);
        // The five ML-DSA-65 key hashes are all given or all zero. The Guardian is the last deployment (nonce 8),
        // so its address is known up front and every other address is the same with or without it.
        bool hasGuardian = guardianKeyHashes[0] != bytes32(0);
        for (uint256 i; i < 5; ++i) {
            require((guardianKeyHashes[i] != bytes32(0)) == hasGuardian, "guardian keys: all or none");
        }
        if (hasGuardian) {
            for (uint256 i; i < 5; ++i) {
                for (uint256 j = i + 1; j < 5; ++j) {
                    require(guardianKeyHashes[i] != guardianKeyHashes[j], "guardian keys: distinct");
                }
            }
        }
        // No mainnet fragment ships without the Guardian (3-of-5 ML-DSA, pause and veto only).
        require(hasGuardian || chainId != MAINNET, "mainnet requires the guardian keys");
        require(PROPOSAL_THRESHOLD <= QUORUM_FLOOR, "floor below threshold");
        address guardian = hasGuardian ? vm.computeCreateAddress(DEPLOYER, 8) : address(0);
        vm.startPrank(DEPLOYER);
        vm.setNonce(DEPLOYER, 0);

        address[] memory none = new address[](0);
        address[] memory anyone = new address[](1);
        s.timelock = new Timelock(TIMELOCK_DELAY, none, anyone, DEPLOYER); //                         nonce 0
        s.wai = new WLUX("Wrapped AI", "WAI"); //                                                     nonce 1
        s.si = new GovToken("SI", "SI", DEPLOYER); //                                      nonce 2
        s.xsi = new LiquidLUX(address(s.si), address(s.timelock), address(s.timelock), "xSI", "xSI"); // nonce 3
        s.vesi = new VeVotes(IERC20(address(s.si)), "veSI", "veSI"); //                               nonce 4 (locks SI, not xSI)
        s.vesi.bindTimelock(address(s.timelock)); // the one caller of setWarmup (a call, no CREATE nonce)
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
            hasGuardian ? GUARDIAN_TERM : 0
        ); //                                                                                         nonce 5
        s.params = new PoAIParams(address(s.timelock), genesisStart); //                              nonce 6
        // admin and dao are the deployer only while the emission types are switched off below
        s.minter = new GovMinter(address(s.si), address(s.wai), address(s.timelock), DEPLOYER, DEPLOYER, guardian); // nonce 7

        if (hasGuardian) {
            s.guardian = new Guardian(guardianKeyHashes); //                                            nonce 8
            require(address(s.guardian) == guardian, "guardian address");
        }

        // SI is issued against collateral through GovMinter, so the minter holds MINTER_ROLE from genesis;
        // otherwise no SI exists, no veSI, no proposal, and the DAO could never act. The role admin is the Timelock.
        s.si.grantRole(s.si.MINTER_ROLE(), address(s.minter));
        s.si.grantRole(s.si.DEFAULT_ADMIN_ROLE(), address(s.timelock));
        s.si.renounceRole(s.si.DEFAULT_ADMIN_ROLE(), DEPLOYER);

        // SI must stay 1:1 against collateral: every unbacked emission path is off from genesis and no account
        // holds EMITTER_ROLE (only the DAO can add one, and enable a type, by proposal).
        bytes32[9] memory types = [
            s.minter.EMISSION_VALIDATOR(),
            s.minter.EMISSION_BRIDGE(),
            s.minter.EMISSION_LP(),
            s.minter.EMISSION_STAKING(),
            s.minter.EMISSION_LENDING(),
            s.minter.EMISSION_REFERRAL(),
            s.minter.EMISSION_GRANT(),
            s.minter.EMISSION_TREASURY(),
            s.minter.EMISSION_AIRDROP()
        ];
        for (uint256 i; i < types.length; ++i) {
            s.minter.setEmissionEnabled(types[i], false);
        }
        s.minter.setFeeEmissionRate(0);
        s.minter.grantRole(s.minter.GOVERNOR_ROLE(), address(s.timelock));
        s.minter.grantRole(s.minter.DEFAULT_ADMIN_ROLE(), address(s.timelock));
        s.minter.renounceRole(s.minter.EMITTER_ROLE(), DEPLOYER);
        s.minter.renounceRole(s.minter.GOVERNOR_ROLE(), DEPLOYER);
        s.minter.renounceRole(s.minter.DEFAULT_ADMIN_ROLE(), DEPLOYER);

        // The Governor proposes; the Timelock executes; nobody keeps an admin key.
        s.timelock.grantRole(s.timelock.PROPOSER_ROLE(), address(s.governor));
        s.timelock.grantRole(s.timelock.CANCELLER_ROLE(), address(s.governor));
        s.xsi.grantRole(s.xsi.DEFAULT_ADMIN_ROLE(), address(s.timelock));
        s.xsi.grantRole(s.xsi.EMERGENCY_ROLE(), address(s.timelock));
        s.xsi.renounceRole(s.xsi.EMERGENCY_ROLE(), DEPLOYER);
        s.xsi.renounceRole(s.xsi.DEFAULT_ADMIN_ROLE(), DEPLOYER);
        s.timelock.renounceRole(s.timelock.DEFAULT_ADMIN_ROLE(), DEPLOYER);
        vm.stopPrank();
        s.safe = _installSafe(safeOwner_);
        if (faucet_ != address(0)) {
            s.faucet = faucet_;
            vm.deal(faucet_, FAUCET_ALLOCATION);
        }
        assertSupply(s);
        require(s.governor.quorumFloorCap() == QUORUM_FLOOR, "quorum floor cap");
        require(s.governor.floorShareBps() == 2000, "quorum floor share");
        assertOneClock(s, genesisTimestamp, hasGuardian);
        require(!s.timelock.hasRole(s.timelock.CANCELLER_ROLE(), DEPLOYER), "standing canceller");
        if (hasGuardian) {
            require(!s.timelock.hasRole(s.timelock.PROPOSER_ROLE(), guardian), "guardian role");
            require(!s.timelock.hasRole(s.timelock.CANCELLER_ROLE(), guardian), "guardian role");
        }
        // Every supply is zero at genesis: SI exists only as a deposit of WAI into GovMinter.
    }
}
