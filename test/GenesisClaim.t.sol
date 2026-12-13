// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {GenesisClaim} from "../src/genesis/GenesisClaim.sol";
import {Funding, MockReplay} from "./MockReplay.sol";
import {IGuardian} from "@luxfi/governance/interfaces/IGuardian.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// Stands in for the Guardian: records the caller it was asked to authorize and fails on demand.
contract MockGuardian is IGuardian {
    address public lastCaller;
    uint8 public lastAction;
    bool public refuse;

    function setRefuse(bool r) external {
        refuse = r;
    }

    function authorize(uint8 action, bytes calldata, Sig[] calldata) external {
        require(!refuse, "below threshold");
        lastCaller = msg.sender;
        lastAction = action;
    }
}

contract GenesisClaimTest is Funding {
    GenesisClaim claim;
    address timelock = makeAddr("timelock");
    uint256 signerKey = 0xA11CE;
    address signer;
    address alice = makeAddr("alice");
    address mallory = makeAddr("mallory");

    bytes32[4] keys;
    uint256[4] amounts = [uint256(100 ether), 7 ether, 42 ether, 1 ether];
    bytes32[4] leaves;
    bytes32 root;
    uint256 constant CAP = 150 ether; // the four entries sum to exactly this

    function _leaf(bytes32 key, uint256 amount) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(keccak256("hanzo/genesis-claim/leaf/v1"), block.chainid, key, amount));
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function setUp() public {
        signer = vm.addr(signerKey);
        for (uint256 i; i < 4; ++i) {
            keys[i] = keccak256(abi.encodePacked("iam-identity", i));
            leaves[i] = _leaf(keys[i], amounts[i]);
        }
        root = _pair(_pair(leaves[0], leaves[1]), _pair(leaves[2], leaves[3]));
        claim = new GenesisClaim(root, timelock, signer, CAP, address(0), CAP);
        _fund(claim);
    }

    function _proof(uint256 i) internal view returns (bytes32[] memory p) {
        p = new bytes32[](2);
        p[0] = leaves[i ^ 1];
        p[1] = _pair(leaves[(i ^ 2) & 2], leaves[((i ^ 2) & 2) + 1]);
    }

    function _attest(
        uint256 pk,
        bytes32 key,
        address to,
        uint256 amount,
        uint256 deadline
    )
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                claim.domainSeparator(),
                keccak256(abi.encode(claim.CLAIM_TYPEHASH(), key, to, amount, deadline))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _claim(uint256 i, address to) internal {
        uint256 dl = block.timestamp + 1 hours;
        claim.claim(keys[i], amounts[i], _proof(i), to, dl, _attest(signerKey, keys[i], to, amounts[i], dl));
    }

    function test_leafFormat() public view {
        assertEq(leaves[0], _leaf(keys[0], amounts[0]));
        assertEq(claim.leaf(keys[0], amounts[0]), leaves[0]);
        assertEq(claim.LEAF_TAG(), keccak256("hanzo/genesis-claim/leaf/v1"));
    }

    function test_claimEveryLeaf() public {
        for (uint256 i; i < 4; ++i) {
            _claim(i, address(uint160(0x1000 + i)));
            assertEq(address(uint160(0x1000 + i)).balance, amounts[i]);
            assertTrue(claim.claimed(keys[i]));
        }
        assertEq(claim.paid(), 150 ether);
    }

    function test_doubleClaimReverts() public {
        _claim(0, alice);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        bytes32[] memory p = _proof(0);
        vm.expectRevert(GenesisClaim.AlreadyClaimed.selector);
        claim.claim(keys[0], amounts[0], p, alice, dl, att);
        // a fresh attestation to another address does not reopen it
        att = _attest(signerKey, keys[0], mallory, amounts[0], dl);
        vm.expectRevert(GenesisClaim.AlreadyClaimed.selector);
        claim.claim(keys[0], amounts[0], p, mallory, dl, att);
        assertEq(claim.paid(), amounts[0]);
    }

    function test_wrongAmountOrProofReverts() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes32[] memory p = _proof(0);
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0] + 1, dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        claim.claim(keys[0], amounts[0] + 1, p, alice, dl, att);

        att = _attest(signerKey, keys[1], alice, amounts[1], dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        claim.claim(keys[1], amounts[1], p, alice, dl, att); // proof of leaf 0
    }

    function test_attestationMustBeIAMs() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes32[] memory p = _proof(0);
        bytes memory att = _attest(0xBAD, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], p, alice, dl, att);
    }

    function test_attestationBindsRecipient() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), mallory, dl, att); // relayer cannot redirect
        // but anyone may relay it to the bound payee
        vm.prank(mallory);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
        assertEq(alice.balance, amounts[0]);
    }

    function test_attestationBindsKeyAndAmount() public {
        uint256 dl = block.timestamp + 1 hours;
        // IAM attested identity 1; it cannot be spent on identity 0
        bytes memory att = _attest(signerKey, keys[1], alice, amounts[1], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
    }

    function test_attestationDeadlineBindsOnlyTheSignature() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        bytes32[] memory p = _proof(0);
        vm.warp(dl + 1);
        vm.expectRevert(GenesisClaim.AttestationExpired.selector);
        claim.claim(keys[0], amounts[0], p, alice, dl, att);
        // the claim itself never expires: years later, a fresh attestation still redeems it
        vm.warp(block.timestamp + 5 * 365 days);
        _claim(0, alice);
        assertEq(alice.balance, amounts[0]);
    }

    function test_malformedSignatureReverts() public {
        uint256 dl = block.timestamp + 1 hours;
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, hex"1234");
    }

    function test_signerRotationIsTimelockOnly() public {
        address next = makeAddr("next");
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        claim.setSigner(next);
        vm.prank(timelock);
        vm.expectRevert(GenesisClaim.ZeroAddress.selector);
        claim.setSigner(address(0));
        vm.prank(timelock);
        claim.setSigner(next);
        assertEq(claim.signer(), next);

        // the old key no longer attests
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attest(signerKey, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
    }

    function test_constructorRejectsZero() public {
        vm.expectRevert(GenesisClaim.ZeroAddress.selector);
        new GenesisClaim(root, address(0), signer, CAP, address(0), CAP);
        vm.expectRevert(GenesisClaim.ZeroAddress.selector);
        new GenesisClaim(root, timelock, signer, 0, address(0), 0);
    }

    // GC1: an internal node (64 bytes) must not verify as a leaf, even for a holder of the signer.
    function test_internalNodeIsNotALeaf() public {
        bytes32 n01 = _pair(leaves[0], leaves[1]);
        bytes32 n23 = _pair(leaves[2], leaves[3]);
        (bytes32 k, bytes32 a) = n01 < n23 ? (n01, n23) : (n23, n01);
        uint256 amt = uint256(a);
        uint256 dl = block.timestamp + 1;
        bytes memory att = _attest(signerKey, k, alice, amt, dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        claim.claim(k, amt, new bytes32[](0), alice, dl, att);
        assertEq(claim.paid(), 0);
    }

    // GC2: the leaf binds the chain; the same root on another chain pays nobody.
    function test_sameRootOtherChainPaysNothing() public {
        vm.chainId(96_369);
        GenesisClaim other = new GenesisClaim(root, timelock, signer, CAP, address(0), CAP);
        _fund(other);
        uint256 dl = block.timestamp + 1 hours;
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                other.domainSeparator(),
                keccak256(abi.encode(other.CLAIM_TYPEHASH(), keys[0], alice, amounts[0], dl))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        other.claim(keys[0], amounts[0], _proof(0), alice, dl, abi.encodePacked(r, s, v));
    }

    // GC3: payouts never pass CAP, even for a tree that sums past it and a signer that attests.
    function test_totalNeverPassesCap() public {
        // root whose two leaves each equal the cap: both verify, only one may pay
        bytes32 la = _leaf(keccak256("a"), 100 ether);
        bytes32 lb = _leaf(keccak256("b"), 100 ether);
        GenesisClaim c = new GenesisClaim(_pair(la, lb), timelock, signer, 150 ether, address(0), 150 ether);
        _fund(c);
        uint256 dl = block.timestamp + 1 hours;
        bytes32[] memory p = new bytes32[](1);
        p[0] = lb;
        bytes32 ka = keccak256("a");
        bytes32 kb = keccak256("b");
        c.claim(ka, 100 ether, p, alice, dl, _attestFor(c, ka, alice, 100 ether, dl));
        p[0] = la;
        bytes memory att = _attestFor(c, kb, alice, 100 ether, dl);
        vm.expectRevert(GenesisClaim.CapExceeded.selector);
        c.claim(kb, 100 ether, p, alice, dl, att);
        assertEq(alice.balance, 100 ether);
        assertEq(c.paid(), 100 ether);
    }

    function test_fullTreePaysExactlyCap() public {
        for (uint256 i; i < 4; ++i) {
            _claim(i, address(uint160(0x1000 + i)));
        }
        assertEq(claim.paid(), CAP);
        assertEq(claim.paid(), CAP);
    }

    // genesis may ship without a signer: claims stay closed until the DAO sets one
    function test_zeroSignerKeepsClaimsClosed() public {
        GenesisClaim c = new GenesisClaim(root, timelock, address(0), CAP, address(0), CAP);
        _fund(c);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attestFor(c, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        c.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
        vm.prank(timelock);
        c.setSigner(signer);
        c.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
        assertEq(alice.balance, amounts[0]);
    }

    // Fail closed: with no signer set, no entry can be claimed, whoever submits and whatever they hold.
    function test_everyClaimRevertsWhileSignerIsZero() public {
        GenesisClaim c = new GenesisClaim(root, timelock, address(0), CAP, address(0), CAP);
        _fund(c);
        uint256 dl = block.timestamp + 1 hours;
        for (uint256 i; i < 4; ++i) {
            bytes memory good = _attestFor(c, keys[i], alice, amounts[i], dl);
            vm.expectRevert(GenesisClaim.BadAttestation.selector);
            c.claim(keys[i], amounts[i], _proof(i), alice, dl, good);
            // an empty or malformed attestation recovers to address(0) or errors; neither passes
            vm.expectRevert(GenesisClaim.BadAttestation.selector);
            c.claim(keys[i], amounts[i], _proof(i), alice, dl, new bytes(65));
        }
        assertEq(c.paid(), 0);
    }

    // setSigner is the Timelock's alone: not the deployer, not an EOA, not the current signer, at any time.
    function testFuzz_setSignerOnlyTimelock(address caller, address next) public {
        vm.assume(caller != timelock && next != address(0));
        GenesisClaim c = new GenesisClaim(root, timelock, address(0), CAP, address(0), CAP);
        _fund(c);
        vm.prank(caller);
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        c.setSigner(next);
        assertEq(c.signer(), address(0));
        vm.prank(timelock);
        c.setSigner(signer);
        // once set, the same holds: no swap except through the Timelock
        vm.prank(caller);
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        c.setSigner(next);
        vm.prank(signer);
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        c.setSigner(next);
        assertEq(c.signer(), signer);
    }

    function test_deployerCannotSetSigner() public {
        address deployer = address(this); // the test contract deploys it
        GenesisClaim c = new GenesisClaim(root, timelock, address(0), CAP, address(0), CAP);
        _fund(c);
        vm.prank(deployer);
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        c.setSigner(signer);
    }

    // ---- fund(): the one-leaf credit from the PoAI precompile ----------------------------

    function _fresh() internal returns (GenesisClaim c) {
        c = new GenesisClaim(root, timelock, signer, CAP, address(0), CAP);
    }

    function test_fundTwiceReverts() public {
        vm.expectRevert(GenesisClaim.AlreadyFunded.selector);
        claim.fund(new bytes32[](0));
    }

    function test_fundCreditsExactlyCapThroughThePrecompile() public {
        GenesisClaim c = _fresh();
        _anchor(c);
        c.fund(new bytes32[](0));
        assertEq(address(c).balance, CAP);
        assertTrue(MockReplay(PRE).done(bytes32(uint256(uint160(address(c))))));
    }

    function test_fundForwardsBoundedGas() public {
        GenesisClaim c = _fresh();
        _anchor(c);
        c.fund{gas: 5_000_000}(new bytes32[](0));
        assertLe(MockReplay(PRE).lastGas(), c.FUND_GAS());
    }

    function test_fundWithWrongProofReverts() public {
        GenesisClaim c = _fresh();
        _anchor(c);
        bytes32[] memory bad = new bytes32[](1);
        bad[0] = keccak256("not a sibling");
        vm.expectRevert(GenesisClaim.FundFailed.selector);
        c.fund(bad);
        assertFalse(c.funded());
    }

    function test_fundBeforeAnchorReverts() public {
        _precompile(); // no root attested yet: ErrNoAnchor
        GenesisClaim c = _fresh();
        vm.expectRevert(GenesisClaim.FundFailed.selector);
        c.fund(new bytes32[](0));
        assertFalse(c.funded());
    }

    function test_fundForAnotherContractsRootReverts() public {
        // the attested root names a different claim contract: this one's leaf is not in it
        GenesisClaim c = _fresh();
        _precompile();
        MockReplay(PRE).attest(keccak256(abi.encodePacked(bytes32(uint256(1)), CAP)));
        vm.expectRevert(GenesisClaim.FundFailed.selector);
        c.fund(new bytes32[](0));
    }

    function test_claimBeforeFundReverts() public {
        GenesisClaim c = _fresh();
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attestFor(c, keys[0], alice, amounts[0], dl);
        vm.expectRevert(GenesisClaim.NotFunded.selector);
        c.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
        assertEq(alice.balance, 0);
    }

    function test_paidNeverExceedsBalanceOrCap() public {
        for (uint256 i; i < 4; ++i) {
            _claim(i, address(uint160(0x2000 + i)));
        }
        assertEq(claim.paid(), CAP);
        assertEq(address(claim).balance, 0);
    }

    // Each network's signer is valid on its own chain only: another chain's key cannot attest here.
    function test_anotherNetworksSignerCannotAttest() public {
        uint256 otherKey = 0xBEEF;
        GenesisClaim c = new GenesisClaim(root, timelock, signer, CAP, address(0), CAP);
        _fund(c);
        uint256 dl = block.timestamp + 1 hours;
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                c.domainSeparator(),
                keccak256(abi.encode(c.CLAIM_TYPEHASH(), keys[0], alice, amounts[0], dl))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(otherKey, digest);
        vm.expectRevert(GenesisClaim.BadAttestation.selector);
        c.claim(keys[0], amounts[0], _proof(0), alice, dl, abi.encodePacked(r, s, v));
    }

    // A valid attestation for one chain's contract is void on another chain's: domain (chain id) and leaf both bind.
    function test_attestationDoesNotCrossChains() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory att = _attestFor(claim, keys[0], alice, amounts[0], dl);
        vm.chainId(36_962);
        GenesisClaim other = new GenesisClaim(root, timelock, signer, CAP, address(0), CAP);
        _fund(other);
        vm.expectRevert(GenesisClaim.BadProof.selector); // the leaf binds the chain first
        other.claim(keys[0], amounts[0], _proof(0), alice, dl, att);
    }

    // H1 (defense in depth): a third party credits the contract through claimReplay first; fund() still lands.
    function test_fundSurvivesAFrontRun() public {
        GenesisClaim c = _fresh();
        _anchor(c);
        bytes32 key = bytes32(uint256(uint160(address(c))));
        vm.prank(makeAddr("front-runner"));
        (bool ok,) = PRE.call(abi.encodePacked(bytes4(0x0f000000), key, CAP));
        assertTrue(ok);
        assertEq(address(c).balance, CAP);
        c.fund(new bytes32[](0)); // the precompile now says already claimed; the balance is already CAP
        assertTrue(c.funded());
        uint256 dl = block.timestamp + 1 hours;
        c.claim(keys[0], amounts[0], _proof(0), alice, dl, _attestFor(c, keys[0], alice, amounts[0], dl));
        assertEq(alice.balance, amounts[0]);
    }

    // A failed precompile call with no balance behind it is still a revert.
    function test_fundWithoutBalanceStillReverts() public {
        GenesisClaim c = _fresh();
        _anchor(c);
        bytes32[] memory bad = new bytes32[](1);
        bad[0] = keccak256("x");
        vm.expectRevert(GenesisClaim.FundFailed.selector);
        c.fund(bad);
    }

    // Coin sent to the contract is never paid out beyond CAP in total.
    function test_donationDoesNotRaisePayoutsAboveCap() public {
        for (uint256 i; i < 4; ++i) {
            _claim(i, address(uint160(0x3000 + i)));
        }
        assertEq(claim.paid(), CAP);
        vm.deal(address(claim), 1000 ether); // a donation, after the cap is spent
        // every key is claimed; a forged extra entry would need the signer and a proof, and the cap is spent
        uint256 dl = block.timestamp + 1 hours;
        bytes32 k = keccak256("extra");
        bytes memory att = _attestFor(claim, k, alice, 1 ether, dl);
        vm.expectRevert(GenesisClaim.BadProof.selector);
        claim.claim(k, 1 ether, new bytes32[](0), alice, dl, att);
        assertEq(claim.paid(), CAP);
        assertEq(address(claim).balance, 1000 ether);
    }

    function test_donationBeforeClaimsStillCapsTotal() public {
        vm.deal(address(claim), address(claim).balance + 500 ether);
        for (uint256 i; i < 4; ++i) {
            _claim(i, address(uint160(0x4000 + i)));
        }
        assertEq(claim.paid(), CAP);
        assertEq(address(claim).balance, 500 ether, "the donation is never paid out");
    }

    function _attestFor(
        GenesisClaim c,
        bytes32 key,
        address to,
        uint256 amount,
        uint256 dl
    )
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01", c.domainSeparator(), keccak256(abi.encode(c.CLAIM_TYPEHASH(), key, to, amount, dl))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        return abi.encodePacked(r, s, v);
    }

    // The committed per-chain roots, rebuilt from the 1,254-leaf ledger by script/claims_tree.py:
    // sampled proofs verify on each chain, only on that chain, and the total is the cap.
    function test_ledgerRootsVerifyPerChain() public {
        string memory j = vm.readFile("deployments/genesis-claim-roots.json");
        assertEq(vm.parseJsonUint(j, ".leaves"), 1254);
        uint256 total = vm.parseUint(vm.parseJsonString(j, ".total_wei"));
        assertEq(total, 64_353_800_000_000_000_000_000);
        uint64[3] memory ids = [uint64(36_962), 36_963, 36_964];
        for (uint256 c; c < 3; ++c) {
            string memory base = string.concat(".chains.", vm.toString(uint256(ids[c])));
            bytes32 r = vm.parseJsonBytes32(j, string.concat(base, ".root"));
            vm.chainId(ids[c]);
            GenesisClaim g = new GenesisClaim(r, timelock, signer, total, address(0), total);
            for (uint256 i; i < 3; ++i) {
                string memory e = string.concat(base, ".sample[", vm.toString(i), "]");
                bytes32 key = vm.parseJsonBytes32(j, string.concat(e, ".key"));
                uint256 amt = vm.parseUint(vm.parseJsonString(j, string.concat(e, ".amount_wei")));
                bytes32[] memory pr = vm.parseJsonBytes32Array(j, string.concat(e, ".proof"));
                assertEq(g.leaf(key, amt), vm.parseJsonBytes32(j, string.concat(e, ".leaf")));
                assertTrue(MerkleProof.verify(pr, r, g.leaf(key, amt)), "own chain");
                bytes32 other =
                    vm.parseJsonBytes32(j, string.concat(".chains.", vm.toString(uint256(ids[(c + 1) % 3])), ".root"));
                assertFalse(MerkleProof.verify(pr, other, g.leaf(key, amt)), "other chain root");
            }
        }
    }

    function test_noWayToForfeit() public view {
        // no owner, no sweep, no root setter: the ABI is the whole story
        assertEq(claim.TIMELOCK(), timelock);
        assertEq(claim.ROOT(), root);
    }

    MockGuardian guardian;
    uint256 f0; // a storage clock: via_ir would re-read block.timestamp after a warp
    uint256 constant LIMIT = 50 ether;

    function _limited() internal {
        guardian = new MockGuardian();
        claim = new GenesisClaim(root, timelock, signer, CAP, address(guardian), LIMIT);
        _fund(claim);
    }

    function test_honestClaimUnderLimit() public {
        _limited();
        _claim(1, alice);
        assertEq(alice.balance, 7 ether);
        assertEq(claim.paidToday(), 7 ether);
    }

    function test_drainIsCappedAtTheDailyLimit() public {
        _limited();
        // a forged signer takes 7 + 42 + 1 = 50 (the limit) directly; the 100 leaf only goes pending, and the DAO cancels it
        _claim(1, mallory);
        _claim(2, mallory);
        _claim(3, mallory);
        _claim(0, mallory);
        assertEq(mallory.balance, 50 ether);
        vm.prank(timelock);
        claim.cancelPending(keys[0]);
        vm.warp(block.timestamp + 7 days);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotPending.selector);
        claim.executePending(keys[0]);
        assertEq(mallory.balance, 50 ether);
    }

    function claimExt(uint256 i, address to) external {
        _claim(i, to);
    }

    function test_largeLeafWaitsFourteenDaysThenPays() public {
        _limited();
        uint256 t0 = block.timestamp;
        _claim(0, alice); // 100 > 50: pending
        assertEq(alice.balance, 0);
        assertEq(claim.reserved(), 100 ether);
        assertEq(claim.paidToday(), 0);
        assertTrue(claim.claimed(keys[0]));
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        vm.warp(t0 + 14 days);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotRecipient.selector);
        claim.executePending(keys[0]);
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
        assertEq(claim.reserved(), 0);
        assertEq(claim.paid(), 100 ether);
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.NotPending.selector);
        claim.executePending(keys[0]);
    }

    function test_pendingCountsNothingAgainstTheDailyLimit() public {
        _limited();
        _claim(0, alice);
        _claim(1, alice);
        _claim(2, alice); // 7 + 42 = 49 direct
        assertEq(claim.paidToday(), 49 ether);
    }

    function test_noDoubleClaimThroughPendingAndDirect() public {
        _limited();
        _claim(0, alice);
        vm.expectRevert(GenesisClaim.AlreadyClaimed.selector);
        this.claimExt(0, alice);
        vm.warp(block.timestamp + 14 days);
        vm.prank(alice);
        claim.executePending(keys[0]);
        vm.expectRevert(GenesisClaim.AlreadyClaimed.selector);
        this.claimExt(0, alice);
        assertEq(alice.balance, 100 ether);
    }

    function test_pauseBlocksExecutionAndExpiryDoesNotCancel() public {
        _limited();
        f0 = block.timestamp;
        _claim(0, alice);
        vm.warp(f0 + 14 days);
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.Paused.selector);
        claim.executePending(keys[0]);
        vm.warp(f0 + 21 days); // pause lapsed, but the claim's clock restarted at the pause
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        vm.warp(f0 + 28 days + 1 hours);
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
    }

    function test_timelockCancelsAndKeyCanBeFiledAgain() public {
        _limited();
        _claim(0, alice);
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        claim.cancelPending(keys[0]);
        vm.prank(timelock);
        claim.cancelPending(keys[0]);
        assertEq(claim.reserved(), 0);
        assertFalse(claim.claimed(keys[0]));
        vm.warp(block.timestamp + 14 days);
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.NotPending.selector);
        claim.executePending(keys[0]);
        _claim(0, alice);
        assertEq(claim.reserved(), 100 ether);
    }

    function test_pendingReservesCap() public {
        _limited();
        _claim(0, alice);
        assertEq(claim.CAP() - claim.paid() - claim.reserved(), 50 ether);
    }

    function test_limitResetsNextDay() public {
        _limited();
        _claim(1, alice);
        _claim(2, alice); // 49
        vm.warp(block.timestamp + 1 days);
        _claim(3, alice); // 1: fresh day
        assertEq(claim.paidToday(), 1 ether);
    }

    function test_setDailyLimitTimelockOnly() public {
        _limited();
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        claim.setDailyLimit(1);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        claim.setDailyLimit(1);
    }

    function test_guardianPauseBlocksClaimsThenLapses() public {
        _limited();
        claim.guardianPause(new IGuardian.Sig[](0));
        assertEq(guardian.lastCaller(), address(claim));
        assertEq(guardian.lastAction(), 2);
        vm.expectRevert(GenesisClaim.Paused.selector);
        this.claimExt(1, alice);
        vm.warp(block.timestamp + 7 days);
        _claim(1, alice);
        assertEq(alice.balance, 7 ether);
    }

    function test_pauseNeedsGuardianAuthorization() public {
        _limited();
        guardian.setRefuse(true);
        vm.expectRevert("below threshold");
        claim.guardianPause(new IGuardian.Sig[](0));
        assertEq(claim.pausedUntil(), 0);
    }

    function test_pauseCannotBeChainedAndDaoCanLiftIt() public {
        _limited();
        uint256 t0 = block.timestamp;
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(t0 + 7 days);
        vm.expectRevert(GenesisClaim.PauseCooldown.selector);
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(t0 + 14 days);
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.prank(timelock);
        claim.unpause();
        _claim(1, alice);
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        claim.unpause();
    }

    function test_noGuardianNoPause() public {
        GenesisClaim c = new GenesisClaim(root, timelock, signer, CAP, address(0), LIMIT);
        vm.expectRevert(GenesisClaim.NoGuardian.selector);
        c.guardianPause(new IGuardian.Sig[](0));
    }

    function test_rotationInvalidatesPendingAndFreesCap() public {
        _limited();
        _claim(0, mallory); // 100 reserved
        assertEq(claim.reserved(), 100 ether);
        address next = makeAddr("next-signer");
        vm.prank(timelock);
        claim.setSigner(next);
        assertEq(claim.reserved(), 0);
        assertEq(claim.signerEpoch(), 1);
        vm.warp(block.timestamp + 14 days);
        vm.prank(mallory);
        claim.executePending(keys[0]); // stale: frees the key, pays nothing
        assertEq(mallory.balance, 0);
        (,,,, uint256 amt) = claim.pending(keys[0]);
        assertEq(amt, 0);
        assertFalse(claim.claimed(keys[0]));
    }

    function test_honestRefileAfterRotation() public {
        _limited();
        _claim(0, mallory);
        uint256 k2 = 0xB0B;
        vm.prank(timelock);
        claim.setSigner(vm.addr(k2));
        uint256 dl = block.timestamp + 1 hours;
        // re-file directly, without a separate release call: the stale claim is freed in place
        claim.claim(keys[0], amounts[0], _proof(0), alice, dl, _attest(k2, keys[0], alice, amounts[0], dl));
        (address r,,, uint64 ep, uint256 amt) = claim.pending(keys[0]);
        assertEq(r, alice);
        assertEq(ep, 1);
        assertEq(amt, 100 ether);
        vm.warp(block.timestamp + 14 days);
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
    }

    /// Stolen signer key: every large leaf is filed pending at t0. The DAO rotates the signer through the
    /// Governor: voting delay 1d + voting period 7d + timelock 2d = 10 days, inside the 14-day pending delay.
    function test_stolenKeyDrainDiesToTheVoteTiming() public {
        _limited();
        uint256 t0 = block.timestamp;
        _claim(0, mallory);
        vm.warp(t0 + 1 days + 7 days + 2 days);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        vm.prank(timelock);
        claim.setSigner(makeAddr("next-signer"));
        vm.warp(t0 + 14 days);
        vm.prank(mallory);
        claim.executePending(keys[0]);
        assertEq(mallory.balance, 0);
        assertEq(claim.reserved(), 0);
    }

    function test_pendingDelayFloorAndTimelockOnly() public {
        _limited();
        vm.expectRevert(GenesisClaim.NotTimelock.selector);
        claim.setPendingDelay(30 days);
        vm.startPrank(timelock);
        vm.expectRevert(GenesisClaim.DelayBelowFloor.selector);
        claim.setPendingDelay(7 days - 1);
        claim.setPendingDelay(7 days);
        vm.stopPrank();
        uint256 t0 = block.timestamp;
        _claim(0, alice);
        vm.warp(t0 + 7 days);
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
    }

    /// A stolen signer files every large leaf at F; the guardian pauses within the hour. Pre-pause claims restart
    /// their delay at the pause, so nothing pays at F+14d even though the guardian is in cooldown.
    function test_pauseEarlyCoversMaturityOfPreFiledClaims() public {
        _limited();
        f0 = block.timestamp;
        uint256 f = f0;
        _claim(0, mallory);
        vm.warp(f0 + 1 hours);
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(f0 + 14 days);
        assertGt(claim.nextPauseAt(), f0 + 14 days); // cooldown: cannot pause again
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        vm.warp(f0 + 2 hours + 14 days);
        vm.prank(mallory);
        claim.executePending(keys[0]);
        assertEq(mallory.balance, 100 ether);
    }

    /// Ordering 1: the guardian re-pauses the moment it is allowed; a batched execution at the same instant
    /// cannot win, because maturity is strictly after the earliest re-pause time.
    function test_repauseLandsBeforeMaturity() public {
        _limited();
        f0 = block.timestamp;
        _claim(0, mallory);
        vm.warp(f0 + 1 hours);
        claim.guardianPause(new IGuardian.Sig[](0)); // P = f0 + 1h
        uint256 again = claim.nextPauseAt(); // P + 14d
        vm.warp(again);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotReady.selector); // not executable at the re-pause instant
        claim.executePending(keys[0]);
        claim.guardianPause(new IGuardian.Sig[](0)); // re-pause first
        vm.warp(again + 1 hours);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.Paused.selector);
        claim.executePending(keys[0]);
        assertEq(mallory.balance, 0);
    }

    /// Ordering 2: nobody re-pauses; the claim pays one margin after the earliest re-pause time.
    /// A claim filed in the very block of the pause (public mempool) restarts like one filed earlier: filing is
    /// impossible once paused, so filedAt == pauseStart means "before the pause".
    function test_sameSecondAsThePauseRestartsTheClock() public {
        _limited();
        f0 = block.timestamp;
        _claim(0, mallory); // filed at f0
        claim.guardianPause(new IGuardian.Sig[](0)); // pauseStart == f0
        assertEq(claim.pauseStart(), f0);
        vm.warp(f0 + 14 days); // would have matured without the restart
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        uint256 again = claim.nextPauseAt();
        vm.warp(again);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotReady.selector); // not at the re-pause instant either
        claim.executePending(keys[0]);
        vm.warp(again + 1 hours);
        vm.prank(mallory);
        claim.executePending(keys[0]);
        assertEq(mallory.balance, 100 ether);
    }

    /// Control: filed one second before the pause behaves the same.
    function test_oneSecondBeforeThePauseRestartsTheClock() public {
        _limited();
        f0 = block.timestamp;
        _claim(0, mallory);
        vm.warp(f0 + 1);
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(f0 + 1 + 14 days);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        vm.warp(claim.nextPauseAt() + 1 hours);
        vm.prank(mallory);
        claim.executePending(keys[0]);
        assertEq(mallory.balance, 100 ether);
    }

    /// L1: at the 7-day floor a claim filed when the pause expires would have tied the guardian's earliest re-pause.
    /// Every claim filed before `nextPauseAt` now matures a margin after it.
    function test_floorDelayPostPauseClaimMaturesAfterTheRepause() public {
        _limited();
        vm.prank(timelock);
        claim.setPendingDelay(7 days);
        f0 = block.timestamp;
        claim.guardianPause(new IGuardian.Sig[](0)); // P = f0, pausedUntil = P + 7d, nextPauseAt = P + 14d
        vm.warp(f0 + 7 days);
        _claim(0, mallory); // filed at pausedUntil: readyAt = P + 14d == nextPauseAt
        uint256 again = claim.nextPauseAt();
        assertEq(again, f0 + 14 days);
        vm.warp(again);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.NotReady.selector); // no tie with the re-pause
        claim.executePending(keys[0]);
        claim.guardianPause(new IGuardian.Sig[](0)); // the guardian lands first
        vm.warp(again + 1 hours);
        vm.prank(mallory);
        vm.expectRevert(GenesisClaim.Paused.selector);
        claim.executePending(keys[0]);
    }

    /// Filed thirty seconds before the guardian's earliest re-pause: still a full margin after it.
    function test_floorDelayFiledJustBeforeNextPauseKeepsTheWindow() public {
        _limited();
        vm.prank(timelock);
        claim.setPendingDelay(7 days);
        f0 = block.timestamp;
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(f0 + 14 days - 30);
        _claim(0, alice); // readyAt = nextPauseAt + 7d - 30s: later than nextPauseAt + margin anyway
        vm.warp(claim.nextPauseAt() + 1 hours);
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.NotReady.selector); // readyAt is still ahead
        claim.executePending(keys[0]);
        vm.warp(f0 + 14 days - 30 + 7 days); // readyAt: still a margin short, it was filed before nextPauseAt
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        vm.warp(f0 + 14 days - 30 + 7 days + 1 hours);
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
    }

    /// Filed at or after the earliest re-pause time, the guardian can pause at once: the plain delay applies.
    function test_filedAfterNextPauseUsesThePlainDelay() public {
        _limited();
        vm.prank(timelock);
        claim.setPendingDelay(7 days);
        f0 = block.timestamp;
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(f0 + 14 days + 30);
        _claim(0, alice);
        vm.warp(f0 + 14 days + 30 + 7 days);
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
    }

    function test_noRepausePaysAfterTheMargin() public {
        _limited();
        f0 = block.timestamp;
        _claim(0, alice);
        vm.warp(f0 + 1 hours);
        claim.guardianPause(new IGuardian.Sig[](0));
        uint256 again = claim.nextPauseAt();
        vm.warp(again + claim.MATURITY_MARGIN() - 1);
        vm.prank(alice);
        vm.expectRevert(GenesisClaim.NotReady.selector);
        claim.executePending(keys[0]);
        vm.warp(again + claim.MATURITY_MARGIN());
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
    }

    function test_pendingDelayCeiling() public {
        _limited();
        vm.startPrank(timelock);
        vm.expectRevert(GenesisClaim.DelayAboveCeiling.selector);
        claim.setPendingDelay(60 days + 1);
        vm.expectRevert(GenesisClaim.DelayAboveCeiling.selector);
        claim.setPendingDelay(type(uint64).max);
        vm.expectRevert(GenesisClaim.DelayAboveCeiling.selector);
        claim.setPendingDelay(type(uint256).max);
        claim.setPendingDelay(60 days);
        vm.stopPrank();
        f0 = block.timestamp;
        _claim(0, alice);
        (,, uint64 ready,,) = claim.pending(keys[0]);
        assertEq(uint256(ready), f0 + 60 days);
    }

    function test_claimFiledAfterThePauseKeepsItsOwnDelay() public {
        _limited();
        uint256 t0 = block.timestamp;
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(t0 + 7 days);
        _claim(0, alice);
        vm.warp(t0 + 21 days);
        vm.prank(alice);
        claim.executePending(keys[0]);
        assertEq(alice.balance, 100 ether);
    }

    function test_unpauseKeepsTheCooldown() public {
        _limited();
        uint256 t0 = block.timestamp;
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.prank(timelock);
        claim.unpause();
        vm.warp(t0 + 1 days);
        vm.expectRevert(GenesisClaim.PauseCooldown.selector);
        claim.guardianPause(new IGuardian.Sig[](0));
        vm.warp(t0 + 14 days);
        claim.guardianPause(new IGuardian.Sig[](0));
    }

    function test_loweringTheLimitBelowTodaysPayoutsDoesNotBrickClaims() public {
        _limited();
        _claim(2, alice); // 42 paid today
        vm.prank(timelock);
        claim.setDailyLimit(10 ether);
        _claim(1, alice); // 7 > 0 left: pending, no revert
        (,,,, uint256 amt) = claim.pending(keys[1]);
        assertEq(amt, 7 ether);
        assertEq(claim.paidToday(), 42 ether);
    }
}
