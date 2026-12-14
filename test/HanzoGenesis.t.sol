// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {HanzoGenesis} from "../script/HanzoGenesis.s.sol";
import {GenesisClaim} from "../src/genesis/GenesisClaim.sol";
import {Guardian} from "@luxfi/governance/Guardian.sol";

contract HanzoGenesisTest is Test {
    uint64 constant START = 1_789_776_000; // 2026-09-19T00:00:00Z, era 0

    HanzoGenesis g;
    HanzoGenesis.Stack s;
    address deployer;
    uint256 fresh;

    function setUp() public {
        g = new HanzoGenesis();
        deployer = g.DEPLOYER();
        fresh = vm.snapshotState();
        s = g.deploy(START, 36_963, address(0), address(0));
    }

    function _all() internal view returns (address[8] memory a) {
        a = [
            address(s.timelock),
            address(s.wai),
            address(s.si),
            address(s.xsi),
            address(s.vesi),
            address(s.governor),
            address(s.params),
            address(s.minter)
        ];
    }

    // ---- zero premine -------------------------------------------------------------------

    function test_zeroPremine() public view {
        address[8] memory a = _all();
        for (uint256 i; i < a.length; ++i) {
            assertEq(a[i].balance, 0, "native AI at genesis");
        }
        assertEq(deployer.balance, 0);
        assertEq(IERC20(address(s.wai)).totalSupply(), 0, "WAI");
        assertEq(IERC20(address(s.si)).totalSupply(), 0, "SI");
        assertEq(IERC20(address(s.xsi)).totalSupply(), 0, "xSI");
        assertEq(IERC20(address(s.vesi)).totalSupply(), 0, "veSI");
    }

    /// Every role grant on SI emits `RoleGranted`, so the deploy's log is the whole list of SI role holders.
    function test_onlyGovMinterMintsSI() public {
        vm.revertToState(fresh);
        vm.recordLogs();
        s = g.deploy(START, 36_963, address(0), address(0));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 minters;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != address(s.si) || logs[i].topics[0] != IAccessControl.RoleGranted.selector) continue;
            if (logs[i].topics[1] != s.si.MINTER_ROLE()) continue;
            assertEq(logs[i].topics[2], bytes32(uint256(uint160(address(s.minter)))), "minter");
            ++minters;
        }
        assertEq(minters, 1, "one MINTER_ROLE holder");
        assertEq(s.si.totalSupply(), 0);
        assertTrue(s.si.hasRole(s.si.DEFAULT_ADMIN_ROLE(), address(s.timelock)));
        assertFalse(s.si.hasRole(s.si.DEFAULT_ADMIN_ROLE(), deployer));
    }

    /// The same, read from the files genesis ships: SI's only nonzero words are its name, its symbol and two role
    /// bits, so it has no supply, no balance and no other holder of any role.
    function test_committedSIHasNoSupplyAndOneMinter() public view {
        bytes32[4] memory slots = [
            bytes32(uint256(3)), // name
            bytes32(uint256(4)), // symbol
            _roleSlot(s.si.MINTER_ROLE(), address(s.minter)),
            _roleSlot(s.si.DEFAULT_ADMIN_ROLE(), address(s.timelock))
        ];
        string[3] memory files = ["-36962", "", "-36964"];
        for (uint256 f; f < 3; ++f) {
            string memory st = vm.readFile(string.concat("deployments/hanzo-genesis-state", files[f], ".json"));
            string memory key = string.concat('.["', vm.toLowercase(vm.toString(address(s.si))), '"].storage');
            string[] memory all = vm.parseJsonKeys(st, key);
            uint256 set;
            for (uint256 i; i < all.length; ++i) {
                if (vm.parseJsonBytes32(st, string.concat(key, '.["', all[i], '"]')) != 0) ++set;
            }
            assertEq(set, slots.length, "SI nonzero slots");
            for (uint256 i; i < slots.length; ++i) {
                string memory slot = string.concat(key, '.["', vm.toString(slots[i]), '"]');
                assertEq(vm.parseJsonBytes32(st, slot), vm.load(address(s.si), slots[i]), "SI slot");
            }
        }
    }

    /// @dev `AccessControl._roles` is slot 11 of GovToken.
    function _roleSlot(bytes32 role, address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(account, keccak256(abi.encode(role, uint256(11)))));
    }

    function test_names() public view {
        assertEq(s.wai.symbol(), "WAI");
        assertEq(s.si.symbol(), "SI");
        assertEq(s.xsi.symbol(), "xSI");
        assertEq(s.vesi.symbol(), "veSI");
    }

    // ---- no admin key; the Timelock holds the roles --------------------------------------

    function test_deployerHoldsNothing() public view {
        bytes32 admin = s.timelock.DEFAULT_ADMIN_ROLE();
        assertFalse(s.timelock.hasRole(admin, deployer));
        assertFalse(s.timelock.hasRole(s.timelock.PROPOSER_ROLE(), deployer));
        assertFalse(s.timelock.hasRole(s.timelock.CANCELLER_ROLE(), deployer));
        assertFalse(s.xsi.hasRole(s.xsi.DEFAULT_ADMIN_ROLE(), deployer));
        assertFalse(s.xsi.hasRole(s.xsi.EMERGENCY_ROLE(), deployer));
        assertFalse(s.si.hasRole(s.si.DEFAULT_ADMIN_ROLE(), deployer));
        assertFalse(s.minter.hasRole(s.minter.DEFAULT_ADMIN_ROLE(), deployer));
    }

    function test_timelockAdministersItself() public view {
        // OZ TimelockController grants itself the admin role at construction; with the deployer
        // gone, only a passed proposal executing through the Timelock can change roles.
        assertTrue(s.timelock.hasRole(s.timelock.DEFAULT_ADMIN_ROLE(), address(s.timelock)));
    }

    function test_timelockHoldsRoles() public view {
        address tl = address(s.timelock);
        assertTrue(s.xsi.hasRole(s.xsi.DEFAULT_ADMIN_ROLE(), tl));
        assertTrue(s.xsi.hasRole(s.xsi.EMERGENCY_ROLE(), tl));
        assertTrue(s.si.hasRole(s.si.DEFAULT_ADMIN_ROLE(), tl));
        assertTrue(s.minter.hasRole(s.minter.DEFAULT_ADMIN_ROLE(), tl));
        assertTrue(s.minter.hasRole(s.minter.GOVERNOR_ROLE(), tl));
        assertEq(s.vesi.timelock(), tl);
        assertEq(s.params.TIMELOCK(), tl);
        assertEq(s.params.GENESIS_START(), START);
        assertEq(s.timelock.getMinDelay(), g.TIMELOCK_DELAY());
    }

    function test_governorIsSoleProposer() public view {
        bytes32 proposer = s.timelock.PROPOSER_ROLE();
        assertTrue(s.timelock.hasRole(proposer, address(s.governor)));
        assertTrue(s.timelock.hasRole(s.timelock.CANCELLER_ROLE(), address(s.governor)));
        address[8] memory a = _all();
        for (uint256 i; i < a.length; ++i) {
            if (a[i] != address(s.governor)) assertFalse(s.timelock.hasRole(proposer, a[i]));
        }
        assertFalse(s.timelock.hasRole(proposer, deployer));
        assertEq(s.governor.timelock(), address(s.timelock));
        assertEq(address(s.governor.token()), address(s.vesi));
    }

    function test_onlyTimelockSetsParams() public {
        PoAIParamsLike p = PoAIParamsLike(address(s.params));
        PoAIParamsLike.Params memory c = p.current();
        c.epoch = 2;
        vm.expectRevert();
        vm.prank(deployer);
        p.set(c);
        vm.expectRevert();
        p.set(c);
        vm.prank(address(s.timelock));
        p.set(c);
    }

    // ---- emission parameters (owner decisions 2026-12-12) --------------------------------

    function test_emissionDefaults() public view {
        PoAIParamsLike.Params memory c = PoAIParamsLike(address(s.params)).current();
        assertEq(c.ceiling, 1 ether, "per-request ceiling 1 AI");
        assertEq(c.userBps, 7000);
        assertEq(c.providerBps, 3000);
        assertEq(c.eraEpochs, 1461);
        assertEq(c.eraSeconds, 126_230_400);
        assertEq(uint256(c.eraEpochs) * 1 days, c.eraSeconds);
        assertEq(s.params.MAX_SUPPLY(), 1_000_000_000_000 ether);
        assertEq(s.params.eraCap(0), 500_000_000_000 ether);
    }

    // ---- deployment address determinism ---------------------------------------------------

    function test_addressesMatchCommittedJson() public view {
        string memory j = vm.readFile("deployments/hanzo-genesis-addresses.json");
        assertEq(vm.parseJsonUint(j, ".genesisStart"), START);
        assertEq(vm.parseJsonAddress(j, ".deployer"), deployer);
        assertEq(vm.parseJsonAddress(j, ".Timelock"), address(s.timelock));
        assertEq(vm.parseJsonAddress(j, ".WAI"), address(s.wai));
        assertEq(vm.parseJsonAddress(j, ".SI"), address(s.si));
        assertEq(vm.parseJsonAddress(j, ".xSI"), address(s.xsi));
        assertEq(vm.parseJsonAddress(j, ".veSI"), address(s.vesi));
        assertEq(vm.parseJsonAddress(j, ".Governor"), address(s.governor));
        assertEq(vm.parseJsonAddress(j, ".PoAIParams"), address(s.params));
        assertEq(vm.parseJsonAddress(j, ".GovMinter"), address(s.minter));
    }

    function test_addressesAreCreateFromDeployer() public view {
        address[8] memory a = _all();
        for (uint256 i; i < a.length; ++i) {
            assertEq(a[i], vm.computeCreateAddress(deployer, i), "CREATE(deployer, nonce)");
        }
    }

    function test_addressesIndependentOfGenesisStart() public {
        address[8] memory first = _all();
        vm.revertToState(fresh);
        HanzoGenesis.Stack memory t = g.deploy(START + 1 days, 36_963, address(0), address(0));
        address[8] memory second = [
            address(t.timelock),
            address(t.wai),
            address(t.si),
            address(t.xsi),
            address(t.vesi),
            address(t.governor),
            address(t.params),
            address(t.minter)
        ];
        for (uint256 i; i < 8; ++i) {
            assertEq(first[i], second[i]);
        }
        assertEq(t.params.GENESIS_START(), START + 1 days);
    }

    // ---- GenesisClaim in the fragment (GC0 seam) ------------------------------------------

    function test_claimDeployedWithChainRootAndCap() public {
        string memory j = vm.readFile("deployments/genesis-claim-roots.json");
        uint64[3] memory ids = [uint64(36_962), 36_963, 36_964];
        address iam = makeAddr("iam");
        for (uint256 c; c < 3; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = g.deploy(START, ids[c], iam, address(0));
            GenesisClaim gc = t.claim;
            assertEq(address(gc), vm.computeCreateAddress(deployer, 8), "nonce 8");
            assertEq(
                gc.ROOT(), vm.parseJsonBytes32(j, string.concat(".chains.", vm.toString(uint256(ids[c])), ".root"))
            );
            assertEq(gc.CAP(), 64_353_800_000_000_000_000_000);
            assertEq(gc.TIMELOCK(), address(t.timelock));
            assertEq(gc.PRECOMPILE(), 0x0300000000000000000000000000000000000000);
            assertEq(gc.CLAIM_REPLAY(), bytes4(0x0f000000));
            assertEq(
                g.anchorRoot(gc),
                keccak256(abi.encodePacked(bytes32(uint256(uint160(address(gc)))), uint256(64_353.8 ether)))
            );
            assertFalse(gc.funded());
            assertEq(gc.signer(), iam);
            assertEq(address(gc).balance, 0, "no genesis balance");
            assertEq(deployer.balance, 0);
        }
    }

    function test_addressesAreTheSameOnEveryChain() public {
        address[8] memory first = _all();
        uint64[2] memory ids = [uint64(36_962), 36_964];
        for (uint256 c; c < 2; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = g.deploy(START, ids[c], address(0), address(0));
            assertEq(address(t.si), first[2]);
            assertEq(address(t.governor), first[5]);
        }
    }

    /// The committed state must be what this source builds, or genesis ships stale code or storage.
    function test_committedFragmentsMatchBuildOnEveryChain() public {
        uint64[3] memory ids = [uint64(36_962), 36_963, 36_964];
        for (uint256 c; c < 3; ++c) {
            vm.revertToState(fresh);
            string memory sfx = ids[c] == 36_963 ? "" : string.concat("-", vm.toString(uint256(ids[c])));
            string memory st = vm.readFile(string.concat("deployments/hanzo-genesis-state", sfx, ".json"));
            string memory ad = vm.readFile(string.concat("deployments/hanzo-genesis-addresses", sfx, ".json"));
            vm.record();
            HanzoGenesis.Stack memory t = g.deploy(START, ids[c], vm.parseJsonAddress(ad, ".signer"), address(0));
            address[9] memory a = [
                address(t.timelock),
                address(t.wai),
                address(t.si),
                address(t.xsi),
                address(t.vesi),
                address(t.governor),
                address(t.params),
                address(t.minter),
                address(t.claim)
            ];
            string[] memory accounts = vm.parseJsonKeys(st, "$");
            assertEq(accounts.length, 10, "deployer and nine contracts");
            for (uint256 i; i < accounts.length; ++i) {
                assertEq(vm.parseJsonUint(st, string.concat('.["', accounts[i], '"].balance')), 0, "balance");
            }
            for (uint256 i; i < 9; ++i) {
                _assertCommitted(st, a[i]);
            }
            assertEq(vm.parseJsonUint(ad, ".chainId"), ids[c]);
            assertEq(vm.parseJsonAddress(ad, ".Governor"), address(t.governor));
            assertEq(vm.parseJsonAddress(ad, ".GenesisClaim"), address(t.claim));
            assertEq(vm.parseJsonBytes32(ad, ".claimsAnchorRoot"), g.anchorRoot(t.claim));
        }
    }

    function _assertCommitted(string memory st, address a) internal view {
        string memory key = string.concat('.["', vm.toLowercase(vm.toString(a)), '"]');
        assertEq(keccak256(vm.parseJsonBytes(st, string.concat(key, ".code"))), keccak256(a.code), "code");
        string memory at = string.concat(key, ".storage");
        string[] memory slots = vm.parseJsonKeys(st, at);
        for (uint256 i; i < slots.length; ++i) {
            bytes32 v = vm.parseJsonBytes32(st, string.concat(at, '.["', slots[i], '"]'));
            assertEq(vm.load(a, vm.parseBytes32(slots[i])), v, "committed slot");
        }
        (, bytes32[] memory written) = vm.accesses(a);
        for (uint256 i; i < written.length; ++i) {
            bytes32 v = vm.load(a, written[i]);
            if (v == 0) continue;
            string memory slot = string.concat(at, '.["', vm.toString(written[i]), '"]');
            assertEq(vm.parseJsonBytes32(st, slot), v, "built slot");
        }
    }

    // ---- first-mover protection (quorum floor ramp, vote warmup, optional guardian) ----------

    function test_quorumFloorCap() public view {
        assertEq(s.governor.quorumFloorCap(), 100_000 ether);
        assertEq(s.governor.floorShareBps(), 2000);
        assertEq(s.governor.proposalThreshold(), 100_000 ether);
    }

    function test_noGuardianByDefault() public view {
        assertEq(s.governor.guardian(), address(0));
        assertEq(s.minter.guardian(), address(0));
        assertFalse(s.governor.guardianActive());
    }

    function test_guardianHoldsNoRoleAndItsVetoExpires() public {
        vm.revertToState(fresh);
        vm.warp(START);
        address guardian = address(
            new Guardian(
                [
                    bytes32(uint256(1)),
                    bytes32(uint256(2)),
                    bytes32(uint256(3)),
                    bytes32(uint256(4)),
                    bytes32(uint256(5))
                ]
            )
        );
        HanzoGenesis.Stack memory t = g.deploy(START, 36_963, address(0), guardian);
        assertEq(t.governor.guardian(), guardian);
        assertEq(t.minter.guardian(), guardian);
        assertEq(t.governor.guardianUntil(), START + 90 days);
        assertTrue(t.governor.guardianActive());
        assertFalse(t.timelock.hasRole(t.timelock.PROPOSER_ROLE(), guardian));
        assertFalse(t.timelock.hasRole(t.timelock.CANCELLER_ROLE(), guardian));
        assertFalse(t.si.hasRole(t.si.MINTER_ROLE(), guardian));
        assertFalse(t.minter.hasRole(t.minter.GOVERNOR_ROLE(), guardian));
        vm.warp(START + 90 days);
        assertFalse(t.governor.guardianActive());
    }

    function test_aGuardianMustBeAGuardian() public {
        vm.revertToState(fresh);
        address safe = makeAddr("safe");
        vm.expectRevert();
        g.deploy(START, 36_963, address(0), safe);
    }

    function test_onlyTheGovernorCancels() public view {
        bytes32 canceller = s.timelock.CANCELLER_ROLE();
        assertTrue(s.timelock.hasRole(canceller, address(s.governor)));
        address[8] memory a = _all();
        for (uint256 i; i < a.length; ++i) {
            if (a[i] != address(s.governor)) assertFalse(s.timelock.hasRole(canceller, a[i]));
        }
        assertFalse(s.timelock.hasRole(canceller, deployer));
    }

    // ---- H3: the genesis DAO can act ---------------------------------------------------------

    /// An ordinary account deposits WAI day by day up to the mint cap, locks the SI, waits out the warmup and passes
    /// a proposal that sets the GenesisClaim signer through the Timelock. Every SI is backed by WAI in the minter.
    function test_daoActsOnSIMintedByDepositAfterWarmup() public {
        address iam = makeAddr("iam-signer");
        address h = makeAddr("holder");
        uint256 amt = 120_000 ether;
        vm.deal(h, amt);
        vm.startPrank(h);
        s.wai.deposit{value: amt}();
        s.wai.approve(address(s.minter), amt);
        for (uint256 day; day < 12; ++day) {
            if (day != 0) vm.warp(vm.getBlockTimestamp() + 1 days);
            assertEq(s.minter.depositCollateral(10_000 ether), 10_000 ether, "SI issued 1:1");
        }
        assertEq(s.si.totalSupply(), amt);
        assertEq(s.wai.balanceOf(address(s.minter)), amt);
        s.si.approve(address(s.vesi), amt);
        s.vesi.lock(amt, 208 weeks);
        s.vesi.delegate(h);

        address[] memory t = new address[](1);
        uint256[] memory v = new uint256[](1);
        bytes[] memory c = new bytes[](1);
        t[0] = address(s.claim);
        c[0] = abi.encodeCall(GenesisClaim.setSigner, (iam));
        assertEq(s.vesi.getVotes(h), 0, "a fresh lock has no votes");
        vm.expectRevert();
        s.governor.propose(t, v, c, "set claim signer");

        vm.warp(vm.getBlockTimestamp() + 37 days);
        uint256 id = s.governor.propose(t, v, c, "set claim signer");
        vm.warp(vm.getBlockTimestamp() + s.governor.votingDelay() + 1);
        s.governor.castVote(id, 1);
        vm.warp(vm.getBlockTimestamp() + s.governor.votingPeriod() + 1);
        s.governor.queue(t, v, c, keccak256("set claim signer"));
        vm.warp(vm.getBlockTimestamp() + g.TIMELOCK_DELAY() + 1);
        s.governor.execute(t, v, c, keccak256("set claim signer"));
        vm.stopPrank();
        assertEq(s.claim.signer(), iam, "signer set through the Timelock");
    }

    // ---- per-network signers --------------------------------------------------------------------

    address constant SIGNER_36963 = 0x56A1d77B94E75c58872503ccC355C7c78bDD5e6e;
    address constant SIGNER_36962 = 0xE5f77c900D3f119C7E4ACcd92c43A3656638d220;
    address constant SIGNER_36964 = 0xC1F3062694FBc2580E86315519262d5d577e6828;

    function test_committedSignersPerNetwork() public view {
        uint64[3] memory ids = [uint64(36_962), 36_963, 36_964];
        address[3] memory want = [SIGNER_36962, SIGNER_36963, SIGNER_36964];
        for (uint256 c; c < 3; ++c) {
            string memory sfx = ids[c] == 36_963 ? "" : string.concat("-", vm.toString(uint256(ids[c])));
            string memory ad = vm.readFile(string.concat("deployments/hanzo-genesis-addresses", sfx, ".json"));
            assertEq(vm.parseJsonAddress(ad, ".signer"), want[c]);
        }
    }
}

interface PoAIParamsLike {
    struct Params {
        uint64 epoch;
        uint256 ceiling;
        uint8 qualityMin;
        uint16 userBps;
        uint16 providerBps;
        uint64 eraSeconds;
        uint32 eraEpochs;
        uint64 claimTTL;
    }

    function current() external view returns (Params memory);
    function set(Params calldata p) external;
}
