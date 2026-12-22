// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {HanzoGenesis} from "../script/HanzoGenesis.s.sol";
import {IGovernor} from "@openzeppelin/contracts/governance/IGovernor.sol";
import {Governor} from "@luxfi/governance/Governor.sol";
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
        clk = START;
        fresh = vm.snapshotState();
        s = _deploy(START, START, 36_962, _none()); // testnet: mainnet refuses to generate without the Guardian keys
    }

    uint256 clk; // time lives in storage: via_ir would re-read a cached block.timestamp after a warp

    function _adv(uint256 d) internal {
        clk += d;
        vm.warp(clk);
    }

    function _none() internal pure returns (bytes32[5] memory k) {}

    function _keys() internal pure returns (bytes32[5] memory k) {
        // test fixtures only; genesis keys come from the KMS step, never from here
        for (uint256 i; i < 5; ++i) {
            k[i] = keccak256(abi.encodePacked("test-ml-dsa-key", i));
        }
    }

    /// The committed ML-DSA-65 key hashes of a network (public values: keccak256 of the raw public keys).
    function _real(uint64 chainId) internal view returns (bytes32[5] memory k) {
        string memory j = vm.readFile("deployments/guardian-key-hashes.json");
        bytes32[] memory a = vm.parseJsonBytes32Array(j, string.concat('.["', vm.toString(uint256(chainId)), '"]'));
        for (uint256 i; i < 5; ++i) {
            k[i] = a[i];
        }
    }

    /// Committed fragment of a network. Mainnet's is a rehearsal under deployments/rehearsal/ until launch.
    address constant MAINNET_OWNER = 0x9011E888251AB053B7bD1cdB598Db4f9DEd94714;
    address constant TEST_OWNER = address(0x7e57000000000000000000000000000000000001); // in-memory only, never committed
    address constant TEST_FAUCET = address(0x7e57000000000000000000000000000000000002); // in-memory only, never committed

    /// Mainnet takes its fixed owner and no faucet; a test network takes its own owner and a faucet account.
    function _deploy(
        uint64 start,
        uint64 ts,
        uint64 chainId,
        bytes32[5] memory keys
    )
        internal
        returns (HanzoGenesis.Stack memory)
    {
        return chainId == 36_963
            ? g.deploy(start, ts, chainId, MAINNET_OWNER, address(0), keys)
            : g.deploy(start, ts, chainId, TEST_OWNER, TEST_FAUCET, keys);
    }

    function _file(string memory kind, uint64 chainId) internal pure returns (string memory) {
        return string.concat("deployments/", "hanzo-genesis-", kind, "-", vm.toString(uint256(chainId)), ".json");
    }

    /// Rebuild a committed fragment from source with the timestamp and keys it was generated with.
    function _committed(uint64 chainId) internal returns (HanzoGenesis.Stack memory) {
        return _deploy(START, _ts(chainId), chainId, _real(chainId));
    }

    /// The block-0 timestamp a committed fragment was built with.
    function _ts(uint64 chainId) internal view returns (uint64) {
        return uint64(vm.parseJsonUint(vm.readFile(_file("addresses", chainId)), ".genesisTimestamp"));
    }

    /// Mainnet needs the Guardian keys (test fixtures here); the other networks may go without.
    function _gk(uint64 chainId) internal pure returns (bytes32[5] memory) {
        return chainId == 36_963 ? _keys() : _none();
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

    function test_onlyGovMinterMintsSI() public view {
        // SI is issued against collateral through GovMinter alone: no premine, no other minter, no pre-grant.
        assertTrue(s.si.hasRole(s.si.MINTER_ROLE(), address(s.minter)));
        assertFalse(s.si.hasRole(s.si.MINTER_ROLE(), deployer));
        assertFalse(s.si.hasRole(s.si.MINTER_ROLE(), address(s.timelock)));
        assertTrue(s.si.hasRole(s.si.DEFAULT_ADMIN_ROLE(), address(s.timelock)));
        assertFalse(s.si.hasRole(s.si.DEFAULT_ADMIN_ROLE(), deployer));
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
        string memory j = vm.readFile("deployments/hanzo-genesis-addresses-36963.json");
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
        HanzoGenesis.Stack memory t = _deploy(START + 1 days, START + 1 days, 36_962, _none());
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

    /// The committed state must be what this source builds, or genesis ships stale code.
    function test_committedStateMatchesBuild() public {
        uint64[1] memory ids = [uint64(36_963)];
        for (uint256 c; c < ids.length; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = _committed(ids[c]);
            _assertStateIdentical(ids[c], t);
        }
    }

    /// The committed state is exactly what the source builds: the same accounts, and for each the same code,
    /// balance, nonce and every storage slot, in both directions. A tampered slot, an extra slot or a missing
    /// one fails here.
    function _assertStateIdentical(uint64 id, HanzoGenesis.Stack memory t) internal {
        string memory dump = string.concat("cache/rebuild-", vm.toString(uint256(id)), ".json");
        vm.dumpState(dump);
        string memory a = vm.readFile(_file("state", id));
        string memory b = vm.readFile(dump);
        string[] memory accts = vm.parseJsonKeys(a, "$");
        address[15] memory expected = _expected(t);
        assertEq(accts.length, 15, "accounts: deployer + eight contracts + guardian + the Safe set");
        for (uint256 i; i < 15; ++i) {
            address want = expected[i];
            bool found;
            for (uint256 k; k < 15; ++k) {
                if (vm.parseAddress(accts[k]) == want) found = true;
            }
            assertTrue(found, "expected account missing from the committed state");
        }
        for (uint256 i; i < accts.length; ++i) {
            _assertAccount(a, b, accts[i]);
        }
    }

    function _assertAccount(string memory a, string memory b, string memory acct) internal view {
        string memory key = string.concat('.["', acct, '"]');
        address who = vm.parseAddress(acct);
        assertTrue(vm.keyExistsJson(b, key), "account not in the build");
        assertEq(keccak256(vm.parseJsonBytes(a, string.concat(key, ".code"))), keccak256(who.code), "code");
        assertEq(vm.parseJsonUint(a, string.concat(key, ".balance")), who.balance, "balance");
        assertEq(vm.parseJsonUint(a, string.concat(key, ".nonce")), vm.getNonce(who), "nonce");
        string memory sk = string.concat(key, ".storage");
        string[] memory ak = vm.keyExistsJson(a, sk) ? vm.parseJsonKeys(a, sk) : new string[](0);
        string[] memory bk = vm.keyExistsJson(b, sk) ? vm.parseJsonKeys(b, sk) : new string[](0);
        assertEq(ak.length, bk.length, "storage slot count");
        for (uint256 q; q < ak.length; ++q) {
            string memory slot = string.concat(sk, '.["', ak[q], '"]');
            bytes32 want = vm.parseJsonBytes32(a, slot);
            assertEq(want, vm.load(who, vm.parseBytes32(ak[q])), "slot vs build");
            assertEq(want, vm.parseJsonBytes32(b, slot), "slot vs dump");
        }
    }

    function _predeployAddr(string memory name) internal view returns (address) {
        return
            vm.parseJsonAddress(vm.readFile("deployments/safe-predeploys.json"), string.concat(".", name, ".address"));
    }

    function _expected(HanzoGenesis.Stack memory t) internal view returns (address[15] memory) {
        return [
            deployer,
            address(t.timelock),
            address(t.wai),
            address(t.si),
            address(t.xsi),
            address(t.vesi),
            address(t.governor),
            address(t.params),
            address(t.minter),
            address(t.guardian),
            t.safe,
            _predeployAddr("safeSingletonFactory"),
            _predeployAddr("safeL2Singleton"),
            _predeployAddr("safeProxyFactory"),
            _predeployAddr("safeFallbackHandler")
        ];
    }

    /// No committed account carries a solc metadata tail (CBOR keys "ipfs" or "solc"): the tail hashes source
    /// paths, so it would make the code depend on where the repo was checked out.
    function test_committedCodeHasNoMetadataTail() public view {
        uint64[1] memory ids = [uint64(36_963)];
        for (uint256 f; f < ids.length; ++f) {
            string memory j = vm.readFile(_file("state", ids[f]));
            string[] memory accts = vm.parseJsonKeys(j, "$");
            assertEq(accts.length, 15, "deployer + eight contracts + guardian + the Safe set");
            for (uint256 i; i < accts.length; ++i) {
                if (
                    _isVendoredSafe(vm.parseAddress(accts[i]))
                        || vm.parseAddress(accts[i])
                            == vm.parseJsonAddress(vm.readFile(_file("addresses", ids[f])), ".Safe")
                ) continue; // vendored Safe v1.5.0, pinned by code hash
                bytes memory code = vm.parseJsonBytes(j, string.concat('.["', accts[i], '"].code'));
                assertFalse(_has(code, hex"6469706673"), "ipfs metadata");
                assertFalse(_has(code, hex"64736f6c63"), "solc metadata");
            }
        }
    }

    function _isVendoredSafe(address a) internal view returns (bool) {
        return a == _predeployAddr("safeSingletonFactory") || a == _predeployAddr("safeL2Singleton")
            || a == _predeployAddr("safeProxyFactory") || a == _predeployAddr("safeFallbackHandler");
    }

    function _has(bytes memory hay, bytes memory needle) internal pure returns (bool) {
        if (hay.length < needle.length) return false;
        for (uint256 i; i + needle.length <= hay.length; ++i) {
            uint256 k;
            while (k < needle.length && hay[i + k] == needle[k]) ++k;
            if (k == needle.length) return true;
        }
        return false;
    }

    function test_addressesAreTheSameOnEveryChain() public {
        address[8] memory first = _all();
        uint64[2] memory ids = [uint64(36_963), 36_964];
        for (uint256 c; c < 2; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = _deploy(START, START, ids[c], _gk(ids[c]));
            assertEq(address(t.si), first[2]);
            assertEq(address(t.governor), first[5]);
        }
    }

    function test_committedFragmentsMatchBuild() public {
        uint64[1] memory ids = [uint64(36_963)];
        for (uint256 c; c < ids.length; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = _committed(ids[c]);
            string memory ad = vm.readFile(_file("addresses", ids[c]));
            assertEq(vm.parseJsonUint(ad, ".chainId"), ids[c]);
            assertEq(vm.parseJsonAddress(ad, ".Governor"), address(t.governor));
            // the Guardian is the last deployment of every committed fragment, at nonce 8
            assertEq(vm.parseJsonAddress(ad, ".Guardian"), address(t.guardian));
            assertEq(address(t.guardian), vm.computeCreateAddress(deployer, 8));
            assertEq(vm.parseJsonString(ad, ".guardianStatus"), "3-of-5 ML-DSA");
            assertEq(vm.parseJsonUint(ad, ".genesisTimestamp"), g.STAGED_TIMESTAMP(), "staged block-0 value");
            assertEq(vm.parseJsonUint(ad, ".genesisTimestamp"), 1_797_120_000);
            assertEq(vm.parseJsonUint(ad, ".genesisStart"), START);
            // sunset runs from the block-0 timestamp recorded in the fragment
            uint256 ts = vm.parseJsonUint(ad, ".genesisTimestamp");
            assertEq(t.guardian.SUNSET(), ts + 365 days);
            assertEq(t.governor.guardianUntil(), ts + 365 days);
        }
    }

    function test_realKeySetsAreFiveDistinctNonzeroAndDisjoint() public view {
        uint64[3] memory ids = [uint64(36_962), 36_963, 36_964];
        bytes32[15] memory all;
        for (uint256 c; c < 3; ++c) {
            bytes32[5] memory k = _real(ids[c]);
            for (uint256 i; i < 5; ++i) {
                assertTrue(k[i] != bytes32(0));
                all[c * 5 + i] = k[i];
            }
        }
        for (uint256 i; i < 15; ++i) {
            for (uint256 j = i + 1; j < 15; ++j) {
                assertTrue(all[i] != all[j], "keys repeat");
            }
        }
    }

    /// The sunset runs from the block-0 timestamp, whatever the era-0 start is.
    function test_sunsetFollowsTheGenesisTimestampNotEra0() public {
        vm.revertToState(fresh);
        uint64 ts = START + 90 days;
        HanzoGenesis.Stack memory t = _deploy(START, ts, 36_963, _keys());
        assertEq(t.guardian.SUNSET(), uint256(ts) + 365 days);
        assertEq(t.governor.guardianUntil(), uint256(ts) + 365 days);
        assertEq(t.params.GENESIS_START(), START);
        assertEq(address(t.guardian), vm.computeCreateAddress(deployer, 8));
    }

    function test_mainnetRefusesTheRehearsalTimestamp() public {
        vm.revertToState(fresh);
        assertTrue(g.REHEARSAL_TIMESTAMP() != START, "placeholder differs from era 0");
        uint64 ts = g.REHEARSAL_TIMESTAMP();
        vm.expectRevert("mainnet refuses the rehearsal timestamp");
        _deploy(START, ts, 36_963, _keys());
        // testnet and devnet may rehearse
        _deploy(START, ts, 36_962, _none());
    }

    /// The staged block-0 value is accepted as an argument on every chain, and is not the placeholder.
    function test_stagedTimestampIsAcceptedOnAllChains() public {
        uint64 ts = g.STAGED_TIMESTAMP();
        assertEq(ts, 1_797_120_000);
        assertTrue(ts != g.REHEARSAL_TIMESTAMP(), "staged value is not the placeholder");
        uint64[3] memory ids = [uint64(36_962), 36_963, 36_964];
        for (uint256 c; c < 3; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = _deploy(START, ts, ids[c], _real(ids[c]));
            assertEq(t.guardian.SUNSET(), uint256(ts) + 365 days);
            assertEq(t.governor.guardianUntil(), uint256(ts) + 365 days);
        }
    }

    function test_zeroGenesisTimestampIsRefused() public {
        vm.revertToState(fresh);
        vm.expectRevert("genesis timestamp");
        _deploy(START, 0, 36_963, _keys());
    }

    function test_mainnetRefusesFewerThanFiveOrRepeatedKeys() public {
        vm.revertToState(fresh);
        bytes32[5] memory k = _keys();
        k[4] = bytes32(0);
        vm.expectRevert("guardian keys: all or none");
        _deploy(START, START, 36_963, k);
        k = _keys();
        k[3] = k[1];
        vm.expectRevert("guardian keys: distinct");
        _deploy(START, START, 36_963, k);
        vm.expectRevert("mainnet requires the guardian keys");
        _deploy(START, START, 36_963, _none());
    }

    /// One naming rule for every network. The mainnet launch fragment is committed at the block-0 timestamp;
    /// the test networks' fragments are not committed until their Safe owner and faucet exist.
    function test_committedSetIsTheMainnetLaunchFragmentOnly() public view {
        assertTrue(vm.exists("deployments/hanzo-genesis-state-36963.json"), "launch state");
        assertTrue(vm.exists("deployments/hanzo-genesis-addresses-36963.json"), "launch addresses");
        assertFalse(vm.exists("deployments/rehearsal"), "no rehearsal directory");
        for (uint256 i; i < 2; ++i) {
            string memory n = i == 0 ? "36962" : "36964";
            assertFalse(vm.exists(string.concat("deployments/hanzo-genesis-state-", n, ".json")), "test state");
            assertFalse(vm.exists(string.concat("deployments/hanzo-genesis-addresses-", n, ".json")), "test addresses");
        }
        assertFalse(vm.exists("deployments/hanzo-genesis-state.json"), "unsuffixed state");
        assertFalse(vm.exists("deployments/hanzo-chain-config.json"), "unsuffixed config");
        assertEq(_ts(36_963), 1_797_120_000, "the mainnet block-0 timestamp");
    }

    /// The committed veSI carries its 30-day vote warmup and the bound Timelock in storage (slots 11 and 12), so
    /// `setWarmup` is usable by the DAO from block 0; the rebuild equals the file slot by slot (see the state test).
    function test_committedVeSIHasWarmupAndBoundTimelock() public {
        uint64[1] memory ids = [uint64(36_963)];
        for (uint256 c; c < ids.length; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = _committed(ids[c]);
            string memory st = vm.readFile(_file("state", ids[c]));
            string memory ad = vm.readFile(_file("addresses", ids[c]));
            string memory base = string.concat('.["', vm.toLowercase(vm.toString(address(t.vesi))), '"].storage');
            assertEq(vm.parseJsonAddress(ad, ".veSI"), address(t.vesi));
            assertEq(
                vm.parseJsonBytes32(st, string.concat(base, '.["', vm.toString(bytes32(uint256(11))), '"]')),
                bytes32(uint256(30 days)),
                "warmup slot = 30 days"
            );
            assertEq(
                vm.parseJsonBytes32(st, string.concat(base, '.["', vm.toString(bytes32(uint256(12))), '"]')),
                bytes32(uint256(uint160(address(t.timelock)))),
                "timelock slot = the DAO Timelock"
            );
            assertEq(t.vesi.warmup(), 30 days);
            assertEq(t.vesi.timelock(), address(t.timelock));
            assertEq(t.vesi.MAX_WARMUP(), 180 days);
            // usable from block 0: only the Timelock, only upward
            vm.prank(address(t.timelock));
            t.vesi.setWarmup(60 days);
            assertEq(t.vesi.warmup(), 60 days);
        }
    }

    /// `requireGuardian` is a deploy-script check that HanzoGenesis does not use: it builds the Guardian directly,
    /// so the binding is proven here. The committed Guardian is byte-for-byte `new Guardian(keyHashes)` from the
    /// pinned standard tag, built at the fragment's block-0 timestamp, with the pinned key hashes and the sunset
    /// exactly genesisTimestamp + 365 days.
    function test_committedGuardianIsTheKeyBoundGuardianWithTheSunset() public {
        uint64[1] memory ids = [uint64(36_963)];
        for (uint256 c; c < ids.length; ++c) {
            vm.revertToState(fresh);
            string memory ad = vm.readFile(_file("addresses", ids[c]));
            string memory st = vm.readFile(_file("state", ids[c]));
            uint256 ts = _ts(ids[c]);
            bytes32[5] memory keys = _real(ids[c]);
            vm.warp(ts);
            Guardian direct = new Guardian(keys);
            assertEq(direct.SUNSET(), ts + 365 days, "sunset is genesisTimestamp + 365 days");
            bytes memory committed = vm.parseJsonBytes(
                st, string.concat('.["', vm.toLowercase(vm.toString(vm.parseJsonAddress(ad, ".Guardian"))), '"].code')
            );
            assertEq(keccak256(committed), keccak256(address(direct).code), "committed Guardian code");
            assertEq(direct.keyHash0(), keys[0]);
            assertEq(direct.keyHash4(), keys[4]);
        }
    }

    function test_committedFragmentsCarryTheGuardian() public view {
        uint64[1] memory ids = [uint64(36_963)];
        for (uint256 c; c < ids.length; ++c) {
            string memory ad = vm.readFile(_file("addresses", ids[c]));
            assertEq(vm.parseJsonAddress(ad, ".Guardian"), vm.computeCreateAddress(deployer, 8));
        }
    }

    // ---- first-mover protection (standard v1.16.0: quorum floor, 3-of-5 ML-DSA Guardian) -----

    function test_quorumFloor() public view {
        assertEq(s.governor.quorumFloorCap(), 100_000 ether, "cap");
        assertEq(s.governor.floorShareBps(), 2000, "20% of the raw total");
        // no veSI at genesis: the ramp is zero and so is quorum
        assertEq(s.governor.quorumFloor(block.timestamp - 1), 0);
        assertEq(s.governor.quorum(block.timestamp - 1), 0);
    }

    function test_noGuardianWithoutKeys() public view {
        assertEq(address(s.guardian), address(0));
        assertEq(s.governor.guardian(), address(0));
        assertFalse(s.governor.guardianActive());
        assertEq(s.minter.guardian(), address(0));
    }

    function test_guardianWiringWithFiveKeys() public {
        vm.revertToState(fresh);
        HanzoGenesis.Stack memory t = _deploy(START, START, 36_963, _keys());
        address gd = address(t.guardian);
        assertEq(gd, vm.computeCreateAddress(deployer, 8), "nonce 8, last");
        assertEq(t.governor.guardian(), gd);
        assertEq(t.minter.guardian(), gd);
        assertEq(t.governor.guardianUntil(), START + 365 days);
        assertEq(t.guardian.SUNSET(), START + 365 days);
        assertTrue(t.governor.guardianActive());
        assertFalse(t.timelock.hasRole(t.timelock.PROPOSER_ROLE(), gd));
        assertFalse(t.timelock.hasRole(t.timelock.CANCELLER_ROLE(), gd));
        assertFalse(t.timelock.hasRole(t.timelock.DEFAULT_ADMIN_ROLE(), gd));
        vm.warp(START + 365 days);
        assertFalse(t.governor.guardianActive());
    }

    function test_guardianDoesNotMoveAnyOtherAddress() public {
        address[8] memory first = _all();
        address safe0 = s.safe;
        vm.revertToState(fresh);
        HanzoGenesis.Stack memory t = _deploy(START, START, 36_962, _keys());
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
        assertEq(t.safe, safe0);
    }

    function test_guardianKeysAreAllOrNone() public {
        bytes32[5] memory k = _keys();
        k[3] = bytes32(0);
        vm.revertToState(fresh);
        vm.expectRevert();
        _deploy(START, START, 36_963, k);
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

    // ---- SI stays 1:1 against AI: every unbacked emission path is off at genesis ---------------

    function test_unbackedEmissionIsOffAtGenesis() public {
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
            assertFalse(s.minter.getEmissionConfig(types[i]).enabled, "emission type enabled at genesis");
        }
        assertEq(s.minter.feeEmissionRate(), 0);
        // nobody can emit: no EMITTER_ROLE anywhere, and the Timelock's governor role is the only authority
        bytes32 emitter = s.minter.EMITTER_ROLE();
        assertFalse(s.minter.hasRole(emitter, deployer));
        assertFalse(s.minter.hasRole(emitter, address(s.timelock)));
        assertFalse(s.minter.hasRole(emitter, address(s.governor)));
        assertTrue(s.minter.hasRole(s.minter.GOVERNOR_ROLE(), address(s.timelock)));
        assertTrue(s.minter.hasRole(s.minter.DEFAULT_ADMIN_ROLE(), address(s.timelock)));
        assertFalse(s.minter.hasRole(s.minter.GOVERNOR_ROLE(), deployer));
        assertFalse(s.minter.hasRole(s.minter.DEFAULT_ADMIN_ROLE(), deployer));
        // and the calls themselves fail, for the Timelock and for anyone
        address[3] memory who = [address(s.timelock), deployer, makeAddr("anyone")];
        for (uint256 i; i < who.length; ++i) {
            vm.prank(who[i]);
            vm.expectRevert();
            s.minter.emitGov(makeAddr("r"), types[0], 1 ether, bytes32(0));
            vm.prank(who[i]);
            vm.expectRevert();
            s.minter.recordFeeEmission(0, 1000 ether);
        }
        assertEq(s.si.totalSupply(), 0);
    }

    // ---- the daily SI mint cap ---------------------------------------------------------------------

    function test_dailyMintCapBindsAndResets() public {
        address h = makeAddr("minter");
        vm.deal(h, 100_000 ether);
        vm.startPrank(h);
        s.wai.deposit{value: 100_000 ether}();
        s.wai.approve(address(s.minter), type(uint256).max);
        assertEq(s.minter.mintCapRemaining(), 10_000 ether, "day one: the bootstrap allowance");
        vm.expectRevert();
        s.minter.depositCollateral(10_001 ether);
        s.minter.depositCollateral(10_000 ether);
        vm.expectRevert();
        s.minter.depositCollateral(1 ether);
        _adv(1 days);
        s.minter.depositCollateral(10_000 ether); // next UTC day: the allowance renews
        vm.stopPrank();
        assertEq(s.si.totalSupply(), 20_000 ether);
    }

    // ---- H3: the genesis DAO can act, at the cap's pace ------------------------------------------

    /// One account's SI, minted 10,000 a day for `days_` days against its own WAI.
    function _mintOverDays(address h, uint256 days_) internal {
        vm.deal(h, days_ * 10_000 ether);
        vm.startPrank(h);
        s.wai.deposit{value: days_ * 10_000 ether}();
        s.wai.approve(address(s.minter), type(uint256).max);
        for (uint256 d; d < days_; ++d) {
            assertEq(s.minter.depositCollateral(10_000 ether), 10_000 ether, "SI issued 1:1 against collateral");
            _adv(1 days);
        }
        s.si.approve(address(s.vesi), type(uint256).max);
        s.vesi.lock(days_ * 10_000 ether, 208 weeks);
        s.vesi.delegate(h);
        vm.stopPrank();
    }

    function _noopProposal() internal view returns (address[] memory t, uint256[] memory v, bytes[] memory c) {
        t = new address[](1);
        v = new uint256[](1);
        c = new bytes[](1);
        t[0] = address(s.minter);
        c[0] = abi.encodeCall(s.minter.setFeeEmissionRate, (0));
    }

    /// The DAO is reachable from nothing but AI: an ordinary account mints SI against WAI under the daily cap
    /// (eleven days to the 100,000 veSI proposal threshold), locks it, waits out the 30-day veSI warmup, proposes and passes a proposal through
    /// the Timelock.
    function test_ordinaryAccountMintsLocksProposesAndExecutes() public {
        address h = makeAddr("holder");
        assertEq(s.si.totalSupply(), 0);
        _mintOverDays(h, 11); // veSI decays with the lock, so 100,000 SI falls just short of the threshold
        assertEq(s.si.totalSupply(), 110_000 ether);
        _adv(1);
        // veSI votes warm up over 30 days (weekly steps): a fresh lock cannot propose at once
        assertLt(s.vesi.getVotes(h), s.governor.proposalThreshold(), "warmup: not yet");
        _adv(6 weeks);
        assertGe(s.vesi.getVotes(h), s.governor.proposalThreshold(), "holder can propose after the warmup");
        {
            uint256 snap = block.timestamp - 1;
            uint256 raw = s.vesi.getPastTotalSupply(snap);
            uint256 ramp = raw * 2000 / 10_000;
            uint256 floor = ramp < 100_000 ether ? ramp : 100_000 ether;
            uint256 four = raw * 4 / 100;
            assertEq(s.governor.quorum(snap), floor > four ? floor : four, "quorum = max(min(cap, 20% raw), 4% raw)");
            assertEq(s.governor.quorumFloor(snap), floor);
        }

        (address[] memory t, uint256[] memory v, bytes[] memory c) = _noopProposal();
        vm.prank(h);
        uint256 id = s.governor.propose(t, v, c, "noop");
        _adv(s.governor.votingDelay() + 1);
        vm.prank(h);
        s.governor.castVote(id, 1);
        _adv(s.governor.votingPeriod() + 1);
        s.governor.queue(t, v, c, keccak256("noop"));
        _adv(g.TIMELOCK_DELAY() + 1);
        s.governor.execute(t, v, c, keccak256("noop"));
        assertEq(uint256(s.governor.state(id)), 7, "executed through the Timelock");
    }

    /// The floor is at or above the proposal threshold, so clearing the threshold does not by itself carry
    /// quorum; mainnet ships a Guardian besides.
    function test_floorIsAtOrAboveTheProposalThreshold() public view {
        assertGe(s.governor.quorumFloorCap(), s.governor.proposalThreshold());
    }

    // ---- HG1: the committed state carries the v1.15.x Governor --------------------------------

    function _slot(string memory st, string memory key, bytes32 slot) internal view returns (bytes32) {
        string memory k = string.concat(key, '.storage.["', vm.toString(slot), '"]');
        require(vm.keyExistsJson(st, k), "slot absent");
        return vm.parseJsonBytes32(st, k);
    }

    function _assertCheckpoint(
        string memory st,
        string memory key,
        uint256 slot,
        uint256 clockKey,
        uint256 value
    )
        internal
        view
    {
        assertEq(_slot(st, key, bytes32(slot)), bytes32(uint256(1)), "one checkpoint");
        bytes32 entry = _slot(st, key, bytes32(uint256(keccak256(abi.encode(slot))) + 0));
        assertEq(uint256(entry) & ((1 << 48) - 1), clockKey, "clock key");
        assertEq(uint256(entry) >> 48, value, "checkpoint value");
        assertEq(
            vm.keyExistsJson(
                st,
                string.concat(key, '.storage.["', vm.toString(bytes32(uint256(keccak256(abi.encode(slot))) + 1)), '"]')
            ),
            false,
            "no second checkpoint"
        );
    }

    /// Reads the Governor's code out of the committed state file, not out of the build.
    function test_committedGovernorHasTheQuorumFloor() public {
        string memory st = vm.readFile(_file("state", 36_963));
        string memory key = string.concat('.["', vm.toLowercase(vm.toString(address(s.governor))), '"]');
        address probe = makeAddr("committed-governor");
        vm.etch(probe, vm.parseJsonBytes(st, string.concat(key, ".code")));
        Governor gv = Governor(payable(probe));
        // _capHistory = slot 0xd, _shareHistory = slot 0xe, one Trace208 each: the slot is the checkpoint count,
        // checkpoint 0 sits at keccak256(slot) packed as (value << 48) | clockKey
        uint256 ts = _ts(36_963);
        _assertCheckpoint(st, key, 0xd, ts, 100_000 ether);
        _assertCheckpoint(st, key, 0xe, ts, 2000);
        assertEq(gv.guardian(), vm.computeCreateAddress(deployer, 8), "the Guardian, nonce 8");
        assertEq(gv.MAX_GUARDIAN_TERM(), 365 days);
    }

    /// The one-clock assertion passes at the build time and refuses any other clock or any other claimed timestamp.
    function test_oneClockRefusesAMismatch() public {
        uint64 t = uint64(START);
        g.assertOneClock(s, t, false);
        vm.warp(START + 1);
        vm.expectRevert(bytes("clock"));
        g.assertOneClock(s, t, false);
        // the clock now agrees with the claim, but the Governor's checkpoints are keyed to the build time
        vm.expectRevert(bytes("checkpoint key"));
        g.assertOneClock(s, t + 1, false);
    }

    /// A second checkpoint in any of the three histories is refused, even with the clock keys intact.
    function test_oneClockRefusesASecondCheckpoint() public {
        uint64 t = uint64(START);
        uint256[3] memory slots = [uint256(0xa), 0xd, 0xe];
        for (uint256 i; i < 3; ++i) {
            uint256 snap = vm.snapshotState();
            vm.store(address(s.governor), bytes32(slots[i]), bytes32(uint256(2)));
            vm.expectRevert(bytes("one checkpoint"));
            g.assertOneClock(s, t, false);
            vm.revertToState(snap);
        }
    }

    /// With a Guardian present the sunset is checked on its own: the checkpoint keys are rewritten to a later clock
    /// so only the Guardian's immutable SUNSET (fixed at build time) disagrees.
    function test_oneClockRefusesAWrongGuardianSunset() public {
        vm.revertToState(fresh);
        HanzoGenesis.Stack memory t = _deploy(START, START, 36_963, _keys());
        g.assertOneClock(t, uint64(START), true);
        uint256 later = START + 1;
        uint256[3] memory slots = [uint256(0xa), 0xd, 0xe];
        for (uint256 i; i < 3; ++i) {
            bytes32 at = bytes32(uint256(keccak256(abi.encode(slots[i]))));
            uint256 entry = uint256(vm.load(address(t.governor), at));
            vm.store(address(t.governor), at, bytes32((entry >> 48 << 48) | later));
        }
        vm.warp(later);
        vm.expectRevert(bytes("sunset"));
        g.assertOneClock(t, uint64(later), true);
    }

    /// The build itself runs the one-clock and supply assertions: dropping either call from `_build` fails here.
    function test_buildRunsTheOneClockAndSupplyAssertions() public {
        vm.revertToState(fresh);
        vm.expectEmit(address(g));
        emit HanzoGenesis.SupplyChecked(91_314 ether);
        vm.expectEmit(address(g));
        emit HanzoGenesis.OneClockChecked(uint64(START));
        _deploy(START, START, 36_962, _none());
    }

    function test_pinnedStandardIsAtLeastV1151() public view {
        // quorumFloor and veto exist only from v1.15.0; a pin below it would not compile this file
        assertEq(s.governor.quorumFloorCap(), g.QUORUM_FLOOR());
    }

    // ---- the treasury Safe and the genesis supply -----------------------------------------------

    /// proxy = CREATE2(factory, keccak(keccak(initializer) || saltNonce), keccak(proxyCreationCode || singleton))
    function _safeAddress(
        address factory,
        address singleton,
        address handler,
        address owner,
        uint256 saltNonce
    )
        internal
        view
        returns (address)
    {
        bytes memory init = g.safeInitializer(owner, handler);
        bytes32 salt = keccak256(abi.encodePacked(keccak256(init), saltNonce));
        bytes memory code = abi.encodePacked(IProxyFactory(factory).proxyCreationCode(), uint256(uint160(singleton)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), factory, salt, keccak256(code))))));
    }

    /// The Safe set is the released v1.5.0 one at Safe's canonical addresses, reproduced through the Safe Singleton
    /// Factory, with the canonical code hashes.
    function test_safeSetIsTheCanonicalV150() public view {
        assertEq(_predeployAddr("safeSingletonFactory"), 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7);
        assertEq(_predeployAddr("safeL2Singleton"), 0xEdd160fEBBD92E350D4D398fb636302fccd67C7e);
        assertEq(_predeployAddr("safeProxyFactory"), 0x14F2982D601c9458F93bd70B218933A6f8165e7b);
        assertEq(_predeployAddr("safeFallbackHandler"), 0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4);
        assertEq(
            _predeployAddr("safeL2Singleton").codehash,
            0x180193227186ccb85316c94db1f0d156ed932b14712cfaac78901899178572dc,
            "SafeL2 1.5.0"
        );
        assertEq(
            _predeployAddr("safeProxyFactory").codehash,
            0x967dae4cda22b0c9ef7f31b010bdc1ceb0af9904b0c3dc060b5302e4c18a4529,
            "SafeProxyFactory 1.5.0"
        );
        assertEq(
            _predeployAddr("safeFallbackHandler").codehash,
            0x3c6a85bcf7b563daa624b884b4e9a1b9fa5371edde7be945d998071a48f28bbc,
            "CompatibilityFallbackHandler 1.5.0"
        );
        assertEq(
            _predeployAddr("safeSingletonFactory").codehash,
            0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989,
            "Safe Singleton Factory"
        );
        // the singleton is locked by its own constructor
        assertEq(ISafeView(_predeployAddr("safeL2Singleton")).getThreshold(), 1, "singleton locked");
    }

    function test_vendoredProxyCreationCodeIsTheFactorysAndTheSafeIsDerived() public view {
        string memory j = vm.readFile("deployments/safe-predeploys.json");
        address f = _predeployAddr("safeProxyFactory");
        assertEq(
            keccak256(IProxyFactory(f).proxyCreationCode()),
            keccak256(vm.parseJsonBytes(j, ".safeProxyCreationCode")),
            "proxy creation code"
        );
        assertEq(
            _safeAddress(
                f,
                _predeployAddr("safeL2Singleton"),
                _predeployAddr("safeFallbackHandler"),
                TEST_OWNER,
                g.SAFE_SALT_NONCE()
            ),
            s.safe,
            "Hanzo Safe"
        );
    }

    function test_safeIsOneOfOneOwnedAndHoldsTheReplayEmission() public view {
        ISafeView sf = ISafeView(s.safe);
        address[] memory o = sf.getOwners();
        assertEq(o.length, 1);
        assertEq(o[0], TEST_OWNER);
        assertEq(g.SAFE_OWNER_MAINNET(), MAINNET_OWNER);
        assertEq(sf.getThreshold(), 1);
        assertEq(sf.nonce(), 0);
        assertEq(s.safe.balance, 81_314 ether);
        assertEq(uint256(vm.load(s.safe, 0)), uint256(uint160(_predeployAddr("safeL2Singleton"))), "singleton");
        assertEq(
            vm.load(s.safe, bytes32(uint256(keccak256("fallback_manager.handler.address")))),
            bytes32(uint256(uint160(_predeployAddr("safeFallbackHandler")))),
            "fallback handler"
        );
        assertEq(vm.load(s.safe, bytes32(uint256(keccak256("guard_manager.guard.address")))), bytes32(0), "no guard");
    }

    /// Mainnet genesis supply: the sum of every native balance in the committed state is exactly the replay total,
    /// all of it in the Safe, within the 1T ceiling. There is no faucet and no other balance.
    function test_committedSupplyIsTheReplayTotalInTheSafe() public {
        string memory st = vm.readFile(_file("state", 36_963));
        string memory ad = vm.readFile(_file("addresses", 36_963));
        address safeAddr = vm.parseJsonAddress(ad, ".Safe");
        assertEq(vm.parseJsonAddress(ad, ".SafeOwner"), MAINNET_OWNER);
        assertEq(vm.parseJsonAddress(ad, ".Faucet"), address(0), "no mainnet faucet");
        string[] memory accts = vm.parseJsonKeys(st, "$");
        uint256 total;
        for (uint256 i; i < accts.length; ++i) {
            uint256 b = vm.parseJsonUint(st, string.concat('.["', accts[i], '"].balance'));
            total += b;
            if (vm.parseAddress(accts[i]) != safeAddr) assertEq(b, 0, "only the Safe holds native AI");
        }
        assertEq(total, 81_314 ether, "mainnet genesis supply = replay total");
        assertEq(vm.parseJsonUint(ad, ".SafeBalanceWei"), total);
        assertLe(total, g.MAX_SUPPLY());
        emit log_named_decimal_uint("genesis supply 36963", total, 18);
    }

    /// Test networks: the replay credit plus the faucet allocation, on its own account; both under the 1T ceiling.
    function test_testNetworkSupplyIsReplayPlusFaucet() public {
        uint64[2] memory ids = [uint64(36_962), 36_964];
        for (uint256 c; c < 2; ++c) {
            vm.revertToState(fresh);
            HanzoGenesis.Stack memory t = _deploy(START, START, ids[c], _none());
            assertEq(t.safe.balance, 81_314 ether);
            assertEq(t.faucet, TEST_FAUCET);
            assertEq(t.faucet.balance, g.FAUCET_ALLOCATION());
            assertEq(g.FAUCET_ALLOCATION(), 10_000 ether);
            assertEq(t.safe.balance + t.faucet.balance, 91_314 ether);
            assertLe(91_314 ether, g.MAX_SUPPLY());
        }
    }

    function test_ownerAndFaucetRules() public {
        bytes32[5] memory none;
        vm.revertToState(fresh);
        // mainnet: only the fixed owner, no faucet
        vm.expectRevert(bytes("mainnet Safe owner"));
        g.deploy(START, START, 36_963, TEST_OWNER, address(0), _keys());
        vm.expectRevert(bytes("no faucet on mainnet"));
        g.deploy(START, START, 36_963, MAINNET_OWNER, TEST_FAUCET, _keys());
        // test networks: their own owner (never the mainnet one) and a faucet account, both required
        for (uint256 c; c < 2; ++c) {
            uint64 id = c == 0 ? 36_962 : 36_964;
            vm.expectRevert(bytes("test network needs its own Safe owner"));
            g.deploy(START, START, id, MAINNET_OWNER, TEST_FAUCET, none);
            vm.expectRevert(bytes("test network needs its own Safe owner"));
            g.deploy(START, START, id, address(0), TEST_FAUCET, none);
            vm.expectRevert(bytes("test network needs a faucet account"));
            g.deploy(START, START, id, TEST_OWNER, address(0), none);
        }
    }

    function test_supplyAssertionRefusesAnExtraBalanceOrMissingEmission() public {
        vm.deal(deployer, 1);
        vm.expectRevert(bytes("genesis supply"));
        g.assertSupply(s);
        vm.deal(deployer, 0);
        vm.deal(s.safe, 81_313 ether);
        vm.expectRevert(bytes("genesis supply"));
        g.assertSupply(s);
    }

    // ---- chain-config requirements ------------------------------------------------------------

    /// Every network's chain config must carry Shanghai and Cancun from genesis (PUSH0 and MCOPY) and the ML-DSA
    /// precompile, which is absent without `mldsaConfig` and makes every Guardian verify read invalid.
    function test_chainConfigFragmentsCarryTheRequirements() public view {
        uint64[3] memory ids = [uint64(36_962), 36_963, 36_964];
        for (uint256 c; c < 3; ++c) {
            string memory f = string.concat("deployments/hanzo-chain-config-", vm.toString(uint256(ids[c])), ".json");
            assertTrue(vm.exists(f), string.concat("missing ", f));
            string memory j = vm.readFile(f);
            assertEq(vm.parseJsonUint(j, ".chainId"), ids[c]);
            assertEq(vm.parseJsonUint(j, ".durangoTimestamp"), 0, "durango");
            assertEq(vm.parseJsonUint(j, ".quasarTimestamp"), 0, "quasar");
            assertTrue(vm.keyExistsJson(j, ".mldsaConfig.blockTimestamp"), "mldsaConfig absent");
            assertEq(vm.parseJsonUint(j, ".mldsaConfig.blockTimestamp"), 0, "mldsa");
        }
    }
}

interface IProxyFactory {
    function proxyCreationCode() external pure returns (bytes memory);
}

interface ISafeView {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function nonce() external view returns (uint256);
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
