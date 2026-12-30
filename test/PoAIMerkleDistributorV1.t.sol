// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {PoAIMerkleDistributorV1} from "../src/poai/PoAIMerkleDistributorV1.sol";
import {DeployPoAIMerkleDistributorV1} from "../script/DeployPoAIMerkleDistributorV1.s.sol";

/// @notice Minimal standard ERC-20 mock representing Wrapped AI (`WAI`) for ERC-20 mode tests.
contract MockWAI is ERC20 {
    constructor() ERC20("Wrapped AI", "WAI") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @notice Malicious fee-on-transfer ERC-20 to verify funding guard rejects balance-skewing tokens.
contract MockFeeOnTransferToken is ERC20 {
    constructor() ERC20("Fee Token", "FEE") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function _update(address from, address to, uint256 value) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = value / 100;
            super._update(from, address(0), fee);
            super._update(from, to, value - fee);
        } else {
            super._update(from, to, value);
        }
    }
}

/// @notice Malicious recipient attempting native-coin reentrancy on `claim()`.
contract ReentrantClaimAttacker {
    PoAIMerkleDistributorV1 public immutable SETTLEMENT;
    uint256 public attackEpochId;
    uint256 public attackAmount;
    bytes32[] public attackProof;
    bool public attemptedReentry;
    bool public reentrySucceeded;
    bytes public reentryRevertData;

    constructor(PoAIMerkleDistributorV1 settlement_) {
        SETTLEMENT = settlement_;
    }

    function armAttack(uint256 epochId_, uint256 amount_, bytes32[] calldata proof_) external {
        attackEpochId = epochId_;
        attackAmount = amount_;
        delete attackProof;
        for (uint256 i = 0; i < proof_.length; i++) {
            attackProof.push(proof_[i]);
        }
        attemptedReentry = false;
        reentrySucceeded = false;
        reentryRevertData = "";
    }

    function executeClaim(uint256 epochId_, uint256 amount_, bytes32[] calldata proof_) external {
        SETTLEMENT.claim(epochId_, address(this), amount_, proof_);
    }

    receive() external payable {
        if (!attemptedReentry) {
            attemptedReentry = true;
            try SETTLEMENT.claim(attackEpochId, address(this), attackAmount, attackProof) {
                reentrySucceeded = true;
            } catch (bytes memory data) {
                reentryRevertData = data;
            }
        }
    }
}

/// @notice Recipient contract that always reverts on native `$AI` transfer.
contract RejectNativeRecipient {
    receive() external payable {
        revert("no native");
    }
}

contract PoAIMerkleDistributorV1Test is Test {
    uint256 internal constant HANZO_MAINNET_CHAIN_ID = 36_963;

    // Canonical pool constants
    uint256 internal constant POAI_POOL_CAP = 900_000_000_000 ether;
    uint256 internal constant ERA0_HALVING_CAP = 450_000_000_000 ether;
    uint256 internal constant HISTORICAL_USER_REPLAY_WEI = 64_353_800_000_000_000_000_000; // 64,353.8 AI
    uint256 internal constant HANZO_PROVIDER_SHARE_WEI = 16_960_200_000_000_000_000_000; // 16,960.2 AI (excluded)
    uint256 internal constant DEFAULT_MAX_EPOCH_EMISSION = 308_000_000 ether; // ~450B / 1461 daily epochs
    uint64 internal constant DEFAULT_DISPUTE_WINDOW = 24 hours;

    // Distinct role addresses (zero commingling with Company Safe or DAO Safe)
    address internal constant GOVERNANCE_TIMELOCK = address(0x1001);
    address internal constant PROPOSER = address(0x2002);
    address internal constant GUARDIAN = address(0x3003);
    address internal constant COMPANY_SAFE = address(0x4004);
    address internal constant DAO_SAFE = address(0x5005);
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);
    address internal constant CHARLIE = address(0xC0C0);
    address internal constant DAVE = address(0xDADE);
    address internal constant RELAYER = address(0x9999);
    address internal constant ATTACKER = address(0xBAD);

    bytes32 internal constant EPOCH0_LEDGER_HASH = 0x9c6e5bef63e5400ac6b1ebc9696bcae6f92232755d699fb3aa88a79283c44aab;
    bytes32 internal constant EPOCH1_LEDGER_HASH = keccak256("science.ledger.hanzo.rlvr.epoch.1");

    PoAIMerkleDistributorV1 internal settlement;

    function setUp() public {
        vm.chainId(HANZO_MAINNET_CHAIN_ID);
        vm.warp(1_797_120_000);

        settlement = new PoAIMerkleDistributorV1(
            address(0),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            POAI_POOL_CAP,
            DEFAULT_MAX_EPOCH_EMISSION,
            DEFAULT_DISPUTE_WINDOW
        );

        // Fund strictly the Public Fair-Mined PoAI Pool (no commingling with Company/DAO Safes).
        vm.deal(address(this), 1_000_000 ether);
        settlement.fundPool{value: 500_000 ether}();
    }

    // -------------------------------------------------------------------------
    // Sorted-Pair Merkle Tree Builder Helpers (matches OpenZeppelin MerkleProof)
    // -------------------------------------------------------------------------

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function _leaf(
        uint256 chainId_,
        address contract_,
        uint256 epochId_,
        address recipient_,
        uint256 amount_
    )
        internal
        pure
        returns (bytes32)
    {
        return keccak256(bytes.concat(keccak256(abi.encode(chainId_, contract_, epochId_, recipient_, amount_))));
    }

    /// @dev Builds a balanced sorted-pair Merkle root & proofs for an arbitrary list of leaves (>= 1).
    ///      When a level has an odd number of nodes, the last node is promoted without self-duplication,
    ///      matching standard OpenZeppelin / Go tree builders.
    function _buildMerkleTree(bytes32[] memory leaves) internal pure returns (bytes32 root, bytes32[][] memory proofs) {
        uint256 n = leaves.length;
        require(n > 0, "empty leaves");

        // Maximum depth for up to 256 leaves is 8
        bytes32[][] memory tempProofs = new bytes32[][](n);
        uint256[] memory proofLens = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            tempProofs[i] = new bytes32[](32);
        }

        // Track current index of each original leaf at the active level
        uint256[] memory leafPos = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            leafPos[i] = i;
        }

        bytes32[] memory level = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            level[i] = leaves[i];
        }

        while (level.length > 1) {
            uint256 nextLen = (level.length + 1) / 2;
            bytes32[] memory nextLevel = new bytes32[](nextLen);

            for (uint256 i = 0; i < level.length; i += 2) {
                if (i + 1 < level.length) {
                    nextLevel[i / 2] = _hashPair(level[i], level[i + 1]);
                } else {
                    nextLevel[i / 2] = level[i];
                }
            }

            for (uint256 k = 0; k < n; k++) {
                uint256 pos = leafPos[k];
                uint256 sibling = pos ^ 1;
                if (sibling < level.length) {
                    tempProofs[k][proofLens[k]] = level[sibling];
                    proofLens[k]++;
                }
                leafPos[k] = pos / 2;
            }

            level = nextLevel;
        }

        root = level[0];
        proofs = new bytes32[][](n);
        for (uint256 i = 0; i < n; i++) {
            proofs[i] = new bytes32[](proofLens[i]);
            for (uint256 j = 0; j < proofLens[i]; j++) {
                proofs[i][j] = tempProofs[i][j];
            }
        }
    }

    // -------------------------------------------------------------------------
    // 1. Happy Path: Epoch 0 Historical Replay + Epoch 1 RLVR Mining (Native AI)
    // -------------------------------------------------------------------------

    function test_happyPath_epoch0HistoricalReplay_and_epoch1RLVR() public {
        // Epoch 0: Audited historical user PoAI replay = 64,353.8 AI strictly (no provider share commingling).
        uint256 aliceAmt0 = 40_000 ether;
        uint256 bobAmt0 = 20_000 ether;
        uint256 charlieAmt0 = 4_353_800_000_000_000_000_000; // 4,353.8 AI
        assertEq(aliceAmt0 + bobAmt0 + charlieAmt0, HISTORICAL_USER_REPLAY_WEI);
        assertEq(HISTORICAL_USER_REPLAY_WEI + HANZO_PROVIDER_SHARE_WEI, 81_314 ether);

        bytes32[] memory leaves0 = new bytes32[](3);
        leaves0[0] = settlement.computeLeaf(0, ALICE, aliceAmt0);
        leaves0[1] = settlement.computeLeaf(0, BOB, bobAmt0);
        leaves0[2] = settlement.computeLeaf(0, CHARLIE, charlieAmt0);

        // Verify computeLeaf matches the exact documented double-hash formula byte-for-byte.
        assertEq(leaves0[0], _leaf(HANZO_MAINNET_CHAIN_ID, address(settlement), 0, ALICE, aliceAmt0));

        (bytes32 root0, bytes32[][] memory proofs0) = _buildMerkleTree(leaves0);

        uint64 expectedProposedAt0 = uint64(block.timestamp);
        uint64 expectedFinalizeAt0 = expectedProposedAt0 + DEFAULT_DISPUTE_WINDOW;

        vm.expectEmit(true, true, true, true);
        emit PoAIMerkleDistributorV1.EpochProposed(
            0, root0, EPOCH0_LEDGER_HASH, HISTORICAL_USER_REPLAY_WEI, expectedProposedAt0, expectedFinalizeAt0
        );
        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, root0, HISTORICAL_USER_REPLAY_WEI, EPOCH0_LEDGER_HASH);

        assertTrue(settlement.hasProposedEpoch());
        assertEq(settlement.latestEpochId(), 0);
        assertEq(settlement.totalAllocated(), HISTORICAL_USER_REPLAY_WEI);
        assertFalse(settlement.isEpochFinalized(0));

        // Wait out the 24h dispute window.
        vm.warp(expectedFinalizeAt0);
        assertTrue(settlement.isEpochFinalized(0));

        // Alice claims directly.
        uint256 aliceBalBefore = ALICE.balance;
        vm.expectEmit(true, true, true, true);
        emit PoAIMerkleDistributorV1.Claimed(0, ALICE, ALICE, aliceAmt0);
        vm.prank(ALICE);
        settlement.claim(0, ALICE, aliceAmt0, proofs0[0]);
        assertEq(ALICE.balance - aliceBalBefore, aliceAmt0);
        assertTrue(settlement.claimed(0, ALICE));

        // Relayer submits claim on behalf of Bob -> funds go strictly to Bob.
        uint256 bobBalBefore = BOB.balance;
        uint256 relayerBalBefore = RELAYER.balance;
        vm.expectEmit(true, true, true, true);
        emit PoAIMerkleDistributorV1.Claimed(0, BOB, RELAYER, bobAmt0);
        vm.prank(RELAYER);
        settlement.claim(0, BOB, bobAmt0, proofs0[1]);
        assertEq(BOB.balance - bobBalBefore, bobAmt0);
        assertEq(RELAYER.balance, relayerBalBefore);

        // Charlie claims remaining historical replay.
        vm.prank(CHARLIE);
        settlement.claim(0, CHARLIE, charlieAmt0, proofs0[2]);
        assertEq(CHARLIE.balance, charlieAmt0);
        assertEq(settlement.epochClaimed(0), HISTORICAL_USER_REPLAY_WEI);
        assertEq(settlement.totalClaimed(), HISTORICAL_USER_REPLAY_WEI);
        assertEq(settlement.outstandingObligations(), 0);

        // Epoch 1: RLVR mining settlement.
        uint256 aliceAmt1 = 125_000 ether;
        uint256 daveAmt1 = 75_000 ether;
        uint256 epoch1Total = aliceAmt1 + daveAmt1;

        bytes32[] memory leaves1 = new bytes32[](2);
        leaves1[0] = settlement.computeLeaf(1, ALICE, aliceAmt1);
        leaves1[1] = settlement.computeLeaf(1, DAVE, daveAmt1);
        (bytes32 root1, bytes32[][] memory proofs1) = _buildMerkleTree(leaves1);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(1, root1, epoch1Total, EPOCH1_LEDGER_HASH);
        assertEq(settlement.latestEpochId(), 1);
        assertEq(settlement.totalAllocated(), HISTORICAL_USER_REPLAY_WEI + epoch1Total);

        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        vm.prank(ALICE);
        settlement.claim(1, ALICE, aliceAmt1, proofs1[0]);
        vm.prank(DAVE);
        settlement.claim(1, DAVE, daveAmt1, proofs1[1]);

        assertEq(ALICE.balance, aliceAmt0 + aliceAmt1);
        assertEq(DAVE.balance, daveAmt1);
        assertEq(settlement.epochClaimed(1), epoch1Total);
        assertEq(settlement.totalClaimed(), HISTORICAL_USER_REPLAY_WEI + epoch1Total);
        assertEq(settlement.outstandingObligations(), 0);

        // Zero commingling check: Company Safe and DAO Safe received 0 from the Public PoAI pool.
        assertEq(COMPANY_SAFE.balance, 0);
        assertEq(DAO_SAFE.balance, 0);
    }

    // -------------------------------------------------------------------------
    // 2. Happy Path: ERC-20 (WAI) Mode + Native Rejection + Fee-on-Transfer Guard
    // -------------------------------------------------------------------------

    function test_erc20Mode_happyPath_and_guards() public {
        MockWAI wai = new MockWAI();
        PoAIMerkleDistributorV1 waiSettlement = new PoAIMerkleDistributorV1(
            address(wai),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            ERA0_HALVING_CAP,
            DEFAULT_MAX_EPOCH_EMISSION,
            DEFAULT_DISPUTE_WINDOW
        );

        // Native funding must revert in ERC-20 mode.
        vm.expectRevert(PoAIMerkleDistributorV1.NativeNotAccepted.selector);
        waiSettlement.fundPool{value: 1 ether}();

        vm.expectRevert(PoAIMerkleDistributorV1.NativeNotAccepted.selector);
        (bool ok,) = address(waiSettlement).call{value: 1 ether}("");
        ok;

        // Fund via ERC-20 SafeERC20.
        wai.mint(address(this), 100_000 ether);
        wai.approve(address(waiSettlement), 100_000 ether);
        waiSettlement.fundPoolERC20(100_000 ether);
        assertEq(waiSettlement.poolBalance(), 100_000 ether);

        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = waiSettlement.computeLeaf(0, ALICE, 60_000 ether);
        leaves[1] = waiSettlement.computeLeaf(0, BOB, 40_000 ether);
        (bytes32 root, bytes32[][] memory proofs) = _buildMerkleTree(leaves);

        vm.prank(PROPOSER);
        waiSettlement.proposeEpoch(0, root, 100_000 ether, EPOCH0_LEDGER_HASH);

        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        vm.prank(ALICE);
        waiSettlement.claim(0, ALICE, 60_000 ether, proofs[0]);
        assertEq(wai.balanceOf(ALICE), 60_000 ether);

        vm.prank(BOB);
        waiSettlement.claim(0, BOB, 40_000 ether, proofs[1]);
        assertEq(wai.balanceOf(BOB), 40_000 ether);
        assertEq(waiSettlement.poolBalance(), 0);

        // Fee-on-transfer token must be rejected by fundPoolERC20.
        MockFeeOnTransferToken feeToken = new MockFeeOnTransferToken();
        PoAIMerkleDistributorV1 feeSettlement = new PoAIMerkleDistributorV1(
            address(feeToken),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            ERA0_HALVING_CAP,
            DEFAULT_MAX_EPOCH_EMISSION,
            DEFAULT_DISPUTE_WINDOW
        );
        feeToken.mint(address(this), 1000 ether);
        feeToken.approve(address(feeSettlement), 1000 ether);
        vm.expectRevert(PoAIMerkleDistributorV1.FeeOnTransferNotSupported.selector);
        feeSettlement.fundPoolERC20(1000 ether);
    }

    // -------------------------------------------------------------------------
    // 3. Adversarial: Claim Before Dispute Window Reverts
    // -------------------------------------------------------------------------

    function test_claimBeforeDisputeWindow_reverts() public {
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = settlement.computeLeaf(0, ALICE, 100 ether);
        leaves[1] = settlement.computeLeaf(0, BOB, 200 ether);
        (bytes32 root, bytes32[][] memory proofs) = _buildMerkleTree(leaves);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, root, 300 ether, EPOCH0_LEDGER_HASH);
        uint64 finalizeAt = settlement.getEpoch(0).finalizeAt;

        // Immediately after propose
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.EpochNotFinalized.selector, 0, finalizeAt));
        vm.prank(ALICE);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);

        // 1 second before finalization
        vm.warp(finalizeAt - 1);
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.EpochNotFinalized.selector, 0, finalizeAt));
        vm.prank(ALICE);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);

        // Exactly at finalizeAt succeeds
        vm.warp(finalizeAt);
        vm.prank(ALICE);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);
        assertEq(ALICE.balance, 100 ether);
    }

    // -------------------------------------------------------------------------
    // 4. Adversarial: Challenged/Cancelled Epoch Reverts & Releases Pool Budget
    // -------------------------------------------------------------------------

    function test_challengedEpoch_revertsAndFreesBudget() public {
        PoAIMerkleDistributorV1 tightCap = new PoAIMerkleDistributorV1(
            address(0),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            1000 ether, // totalPoolCap = 1000 AI
            1000 ether,
            DEFAULT_DISPUTE_WINDOW
        );
        tightCap.fundPool{value: 1000 ether}();

        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = tightCap.computeLeaf(0, ALICE, 600 ether);
        leaves[1] = tightCap.computeLeaf(0, BOB, 400 ether);
        (bytes32 root, bytes32[][] memory proofs) = _buildMerkleTree(leaves);

        vm.prank(PROPOSER);
        tightCap.proposeEpoch(0, root, 1000 ether, EPOCH0_LEDGER_HASH);
        assertEq(tightCap.totalAllocated(), 1000 ether);
        assertEq(tightCap.remainingPoolBudget(), 0);

        // Guardian pauses first, then challenges Epoch 0 while paused (must succeed!).
        vm.prank(GUARDIAN);
        tightCap.pause();

        vm.expectEmit(true, true, false, true);
        emit PoAIMerkleDistributorV1.EpochChallenged(0, GUARDIAN, 1000 ether, "fraudulent leaf detected");
        vm.prank(GUARDIAN);
        tightCap.challengeEpoch(0, "fraudulent leaf detected");

        assertEq(tightCap.totalAllocated(), 0);
        assertEq(tightCap.remainingPoolBudget(), 1000 ether);
        assertEq(uint8(tightCap.getEpoch(0).status), uint8(PoAIMerkleDistributorV1.EpochStatus.CANCELLED));

        // Unpause and verify cancelled epoch can NEVER be claimed even after finalizeAt.
        vm.prank(GOVERNANCE_TIMELOCK);
        tightCap.unpause();

        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW + 1);
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.EpochCancelled.selector, 0));
        vm.prank(ALICE);
        tightCap.claim(0, ALICE, 600 ether, proofs[0]);

        // Cancelled epoch ID 0 stays tombstoned and cannot be overwritten.
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.NonMonotonicEpochId.selector, 0, 0));
        vm.prank(PROPOSER);
        tightCap.proposeEpoch(0, root, 1000 ether, EPOCH0_LEDGER_HASH);

        // Corrected Epoch 1 can now use the full 1000 ether released budget!
        bytes32[] memory leaves1 = new bytes32[](2);
        leaves1[0] = tightCap.computeLeaf(1, ALICE, 500 ether);
        leaves1[1] = tightCap.computeLeaf(1, BOB, 500 ether);
        (bytes32 root1, bytes32[][] memory proofs1) = _buildMerkleTree(leaves1);

        vm.prank(PROPOSER);
        tightCap.proposeEpoch(1, root1, 1000 ether, EPOCH1_LEDGER_HASH);
        assertEq(tightCap.totalAllocated(), 1000 ether);

        // Challenging AFTER finalizeAt must revert.
        uint64 finalizeAt1 = tightCap.getEpoch(1).finalizeAt;
        vm.warp(finalizeAt1);
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.DisputeWindowClosed.selector, 1, finalizeAt1));
        vm.prank(GUARDIAN);
        tightCap.challengeEpoch(1, "too late");

        vm.prank(ALICE);
        tightCap.claim(1, ALICE, 500 ether, proofs1[0]);
        assertEq(ALICE.balance, 500 ether);
    }

    // -------------------------------------------------------------------------
    // 5. Adversarial: Double-Claim Reverts
    // -------------------------------------------------------------------------

    function test_doubleClaim_reverts() public {
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = settlement.computeLeaf(0, ALICE, 100 ether);
        leaves[1] = settlement.computeLeaf(0, BOB, 200 ether);
        (bytes32 root, bytes32[][] memory proofs) = _buildMerkleTree(leaves);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, root, 300 ether, EPOCH0_LEDGER_HASH);
        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        vm.prank(ALICE);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);

        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.AlreadyClaimed.selector, 0, ALICE));
        vm.prank(ALICE);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);

        // Even via a different relayer caller, second claim reverts.
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.AlreadyClaimed.selector, 0, ALICE));
        vm.prank(RELAYER);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);
    }

    // -------------------------------------------------------------------------
    // 6. Adversarial: Wrong chainId / contract / epoch / amount / recipient Proof
    // -------------------------------------------------------------------------

    function test_domainSeparation_wrongChainContractEpochAmountRecipient_reverts() public {
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = settlement.computeLeaf(0, ALICE, 100 ether);
        leaves[1] = settlement.computeLeaf(0, BOB, 200 ether);
        (bytes32 root, bytes32[][] memory proofs) = _buildMerkleTree(leaves);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, root, 300 ether, EPOCH0_LEDGER_HASH);

        // Also propose Epoch 1 with a different root to test cross-epoch proof replay.
        bytes32[] memory leaves1 = new bytes32[](2);
        leaves1[0] = settlement.computeLeaf(1, CHARLIE, 50 ether);
        leaves1[1] = settlement.computeLeaf(1, DAVE, 50 ether);
        (bytes32 root1,) = _buildMerkleTree(leaves1);
        vm.prank(PROPOSER);
        settlement.proposeEpoch(1, root1, 100 ether, EPOCH1_LEDGER_HASH);

        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        // 1. Wrong amount
        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        settlement.claim(0, ALICE, 101 ether, proofs[0]);

        // 2. Wrong recipient
        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        settlement.claim(0, ATTACKER, 100 ether, proofs[0]);

        // 3. Wrong epochId (replaying Epoch 0 proof against Epoch 1)
        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        settlement.claim(1, ALICE, 100 ether, proofs[0]);

        // 4. Wrong chainId (e.g. replaying Mainnet 36963 proof on Testnet 36962)
        vm.chainId(36_962);
        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);
        vm.chainId(HANZO_MAINNET_CHAIN_ID);

        // 5. Wrong contract address (deploy a second settlement with the same Epoch 0 root)
        PoAIMerkleDistributorV1 otherSettlement = new PoAIMerkleDistributorV1(
            address(0),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            POAI_POOL_CAP,
            DEFAULT_MAX_EPOCH_EMISSION,
            DEFAULT_DISPUTE_WINDOW
        );
        otherSettlement.fundPool{value: 300 ether}();
        vm.prank(PROPOSER);
        otherSettlement.proposeEpoch(0, root, 300 ether, EPOCH0_LEDGER_HASH);
        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        otherSettlement.claim(0, ALICE, 100 ether, proofs[0]);
    }

    // -------------------------------------------------------------------------
    // 7. Adversarial: Second-Preimage Leaf Attacks Revert
    // -------------------------------------------------------------------------

    function test_secondPreimageLeafAttack_reverts() public {
        // Build a 4-leaf tree:
        //      root = H(N01, N23)
        //   N01 = H(L0, L1), N23 = H(L2, L3)
        bytes32[] memory leaves = new bytes32[](4);
        leaves[0] = settlement.computeLeaf(0, ALICE, 100 ether);
        leaves[1] = settlement.computeLeaf(0, BOB, 200 ether);
        leaves[2] = settlement.computeLeaf(0, CHARLIE, 300 ether);
        leaves[3] = settlement.computeLeaf(0, DAVE, 400 ether);
        (bytes32 root,) = _buildMerkleTree(leaves);

        bytes32 n01 = _hashPair(leaves[0], leaves[1]);
        bytes32 n23 = _hashPair(leaves[2], leaves[3]);
        assertEq(_hashPair(n01, n23), root);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, root, 1000 ether, EPOCH0_LEDGER_HASH);
        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        // Attack A: Truncated proof trying to treat internal node N01 as a forged leaf with proof=[N23].
        bytes32[] memory truncatedProof = new bytes32[](1);
        truncatedProof[0] = n23;
        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        settlement.claim(0, address(uint160(uint256(leaves[0]))), uint256(leaves[1]) % 1000 ether + 1, truncatedProof);

        // Attack B: Empty proof trying to pass root directly as a leaf.
        bytes32[] memory emptyProof = new bytes32[](0);
        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        settlement.claim(0, ALICE, 1000 ether, emptyProof);

        // Attack C: Single-hashed leaf tree (non-double-hashed) must NOT validate against double-hashed claim().
        bytes32 singleHashLeaf =
            keccak256(abi.encode(HANZO_MAINNET_CHAIN_ID, address(settlement), uint256(1), ALICE, uint256(100 ether)));
        vm.prank(PROPOSER);
        settlement.proposeEpoch(1, singleHashLeaf, 100 ether, EPOCH1_LEDGER_HASH);
        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        settlement.claim(1, ALICE, 100 ether, emptyProof);
    }

    // -------------------------------------------------------------------------
    // 8. Adversarial: Over-Cap Epoch Proposals & Epoch Payout Cap Enforcement
    // -------------------------------------------------------------------------

    function test_overCapEpochProposals_and_epochPayoutCap_revert() public {
        // 1. Single epoch exceeding maxEpochEmission reverts.
        vm.expectRevert(
            abi.encodeWithSelector(
                PoAIMerkleDistributorV1.EpochEmissionExceeded.selector,
                DEFAULT_MAX_EPOCH_EMISSION + 1,
                DEFAULT_MAX_EPOCH_EMISSION
            )
        );
        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, keccak256("r0"), DEFAULT_MAX_EPOCH_EMISSION + 1, EPOCH0_LEDGER_HASH);

        // 2. Cumulative pool cap enforcement (Era 0 450B AI halving cap boundary).
        PoAIMerkleDistributorV1 era0 = new PoAIMerkleDistributorV1(
            address(0),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            ERA0_HALVING_CAP,
            ERA0_HALVING_CAP, // allow full era0 in 2 proposals to test exact boundary
            DEFAULT_DISPUTE_WINDOW
        );

        vm.prank(PROPOSER);
        era0.proposeEpoch(0, keccak256("era0-a"), 300_000_000_000 ether, EPOCH0_LEDGER_HASH);

        // Proposing 150B + 1 wei exceeds 450B Era 0 cap.
        vm.expectRevert(
            abi.encodeWithSelector(
                PoAIMerkleDistributorV1.PoolCapExceeded.selector, ERA0_HALVING_CAP + 1, ERA0_HALVING_CAP
            )
        );
        vm.prank(PROPOSER);
        era0.proposeEpoch(1, keccak256("era0-b"), 150_000_000_000 ether + 1, EPOCH1_LEDGER_HASH);

        // Exact 150B succeeds and exhausts remainingPoolBudget to 0.
        vm.prank(PROPOSER);
        era0.proposeEpoch(1, keccak256("era0-b"), 150_000_000_000 ether, EPOCH1_LEDGER_HASH);
        assertEq(era0.remainingPoolBudget(), 0);

        // 3. Constructor rejects totalPoolCap > 900B AI constitutional cap.
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.InvalidPoolCap.selector, POAI_POOL_CAP + 1));
        new PoAIMerkleDistributorV1(
            address(0),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            POAI_POOL_CAP + 1,
            DEFAULT_MAX_EPOCH_EMISSION,
            DEFAULT_DISPUTE_WINDOW
        );

        // 4. Malicious Merkle tree whose valid leaves sum to MORE than epoch.totalAmount:
        //    second claim reverts with EpochCapExceeded.
        bytes32[] memory inflatedLeaves = new bytes32[](2);
        inflatedLeaves[0] = settlement.computeLeaf(0, ALICE, 80 ether);
        inflatedLeaves[1] = settlement.computeLeaf(0, BOB, 80 ether); // sum = 160 > 100
        (bytes32 inflatedRoot, bytes32[][] memory inflatedProofs) = _buildMerkleTree(inflatedLeaves);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, inflatedRoot, 100 ether, EPOCH0_LEDGER_HASH);
        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        vm.prank(ALICE);
        settlement.claim(0, ALICE, 80 ether, inflatedProofs[0]);

        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.EpochCapExceeded.selector, 160 ether, 100 ether));
        vm.prank(BOB);
        settlement.claim(0, BOB, 80 ether, inflatedProofs[1]);
    }

    // -------------------------------------------------------------------------
    // 9. Adversarial: Non-Monotonic Epoch Overwrite Attempts Revert
    // -------------------------------------------------------------------------

    function test_nonMonotonicEpoch_reverts() public {
        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, keccak256("r0"), 100 ether, EPOCH0_LEDGER_HASH);

        // Re-proposing 0 reverts.
        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.NonMonotonicEpochId.selector, 0, 0));
        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, keccak256("r0-overwrite"), 100 ether, EPOCH0_LEDGER_HASH);

        // Proposing 5 succeeds, then 4 or 5 reverts.
        vm.prank(PROPOSER);
        settlement.proposeEpoch(5, keccak256("r5"), 100 ether, EPOCH1_LEDGER_HASH);

        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.NonMonotonicEpochId.selector, 4, 5));
        vm.prank(PROPOSER);
        settlement.proposeEpoch(4, keccak256("r4"), 100 ether, EPOCH1_LEDGER_HASH);

        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.NonMonotonicEpochId.selector, 5, 5));
        vm.prank(PROPOSER);
        settlement.proposeEpoch(5, keccak256("r5-overwrite"), 100 ether, EPOCH1_LEDGER_HASH);

        // Bricking DoS attempt with huge epochId (e.g. type(uint256).max) must revert!
        uint256 maxAllowed = 5 + settlement.MAX_EPOCH_GAP();
        vm.expectRevert(
            abi.encodeWithSelector(PoAIMerkleDistributorV1.EpochIdJumpTooLarge.selector, type(uint256).max, maxAllowed)
        );
        vm.prank(PROPOSER);
        settlement.proposeEpoch(type(uint256).max, keccak256("dos"), 100 ether, EPOCH1_LEDGER_HASH);
    }

    // -------------------------------------------------------------------------
    // 10. Adversarial: Reentrancy Attacker Contract Reverts
    // -------------------------------------------------------------------------

    function test_reentrancyAttack_sameEpoch_and_crossEpoch_reverts() public {
        ReentrantClaimAttacker attacker = new ReentrantClaimAttacker(settlement);

        // Propose Epoch 0 and Epoch 1 both paying the attacker contract.
        bytes32[] memory leaves0 = new bytes32[](2);
        leaves0[0] = settlement.computeLeaf(0, address(attacker), 100 ether);
        leaves0[1] = settlement.computeLeaf(0, BOB, 50 ether);
        (bytes32 root0, bytes32[][] memory proofs0) = _buildMerkleTree(leaves0);

        bytes32[] memory leaves1 = new bytes32[](2);
        leaves1[0] = settlement.computeLeaf(1, address(attacker), 200 ether);
        leaves1[1] = settlement.computeLeaf(1, BOB, 50 ether);
        (bytes32 root1, bytes32[][] memory proofs1) = _buildMerkleTree(leaves1);

        vm.startPrank(PROPOSER);
        settlement.proposeEpoch(0, root0, 150 ether, EPOCH0_LEDGER_HASH);
        settlement.proposeEpoch(1, root1, 250 ether, EPOCH1_LEDGER_HASH);
        vm.stopPrank();

        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        // Case A: Re-enter same epoch during native receive() -> blocked by ReentrancyGuard!
        attacker.armAttack(0, 100 ether, proofs0[0]);
        attacker.executeClaim(0, 100 ether, proofs0[0]);

        assertTrue(attacker.attemptedReentry());
        assertFalse(attacker.reentrySucceeded());
        assertEq(bytes4(attacker.reentryRevertData()), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(address(attacker).balance, 100 ether);

        // Case B: Re-enter a DIFFERENT finalized epoch (Epoch 1 while claiming Epoch 2) -> also blocked by ReentrancyGuard!
        bytes32[] memory leaves2 = new bytes32[](2);
        leaves2[0] = settlement.computeLeaf(2, address(attacker), 300 ether);
        leaves2[1] = settlement.computeLeaf(2, BOB, 50 ether);
        (bytes32 root2, bytes32[][] memory proofs2) = _buildMerkleTree(leaves2);
        vm.prank(PROPOSER);
        settlement.proposeEpoch(2, root2, 350 ether, keccak256("ledger2"));
        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        attacker.armAttack(1, 200 ether, proofs1[0]);
        attacker.executeClaim(2, 300 ether, proofs2[0]);

        assertTrue(attacker.attemptedReentry());
        assertFalse(attacker.reentrySucceeded());
        assertEq(bytes4(attacker.reentryRevertData()), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        // Only Epoch 2 paid out; Epoch 1 remains unclaimed until a legitimate non-reentrant call.
        assertEq(address(attacker).balance, 400 ether);
        assertFalse(settlement.claimed(1, address(attacker)));
    }

    // -------------------------------------------------------------------------
    // 11. Adversarial: Unauthorized Callers & Least Privilege Checks
    // -------------------------------------------------------------------------

    function test_unauthorizedCallers_revert() public {
        // Non-proposer cannot proposeEpoch (not even governance or guardian!).
        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(ATTACKER);
        settlement.proposeEpoch(0, keccak256("r0"), 100 ether, EPOCH0_LEDGER_HASH);

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(GOVERNANCE_TIMELOCK);
        settlement.proposeEpoch(0, keccak256("r0"), 100 ether, EPOCH0_LEDGER_HASH);

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(GUARDIAN);
        settlement.proposeEpoch(0, keccak256("r0"), 100 ether, EPOCH0_LEDGER_HASH);

        // Legitimate proposal
        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, keccak256("r0"), 100 ether, EPOCH0_LEDGER_HASH);

        // Non-guardian / non-governance cannot challenge or pause/unpause.
        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(ATTACKER);
        settlement.challengeEpoch(0, "unauth");

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(PROPOSER);
        settlement.challengeEpoch(0, "proposer cannot self-cancel");

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(ATTACKER);
        settlement.pause();

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(PROPOSER);
        settlement.pause();

        // Guardian pauses, and CANNOT unpause (governance Timelock only).
        vm.prank(GUARDIAN);
        settlement.pause();

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(GUARDIAN);
        settlement.unpause();

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(ATTACKER);
        settlement.unpause();

        vm.prank(GOVERNANCE_TIMELOCK);
        settlement.unpause();

        // Guardian CANNOT alter governance parameters or rotate roles.
        vm.startPrank(GUARDIAN);
        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        settlement.setDisputeWindow(2 hours);

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        settlement.setMaxEpochEmission(1000 ether);

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        settlement.setProposer(ATTACKER);

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        settlement.setGuardian(ATTACKER);

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        settlement.proposeGovernance(ATTACKER);
        vm.stopPrank();

        // Non-pendingGovernance cannot acceptGovernance.
        address newGov = address(0x9001);
        vm.prank(GOVERNANCE_TIMELOCK);
        settlement.proposeGovernance(newGov);

        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(ATTACKER);
        settlement.acceptGovernance();

        vm.prank(newGov);
        settlement.acceptGovernance();
        assertEq(settlement.governance(), newGov);
    }

    // -------------------------------------------------------------------------
    // 12. Emergency Pause / Unpause & Dispute Window Snapshotting & Solvency
    // -------------------------------------------------------------------------

    function test_pauseUnpause_and_disputeWindowSnapshot_and_solvency() public {
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = settlement.computeLeaf(0, ALICE, 100 ether);
        leaves[1] = settlement.computeLeaf(0, BOB, 200 ether);
        (bytes32 root, bytes32[][] memory proofs) = _buildMerkleTree(leaves);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(0, root, 300 ether, EPOCH0_LEDGER_HASH);
        uint64 originalFinalizeAt = settlement.getEpoch(0).finalizeAt;

        // Governance shortening disputeWindow to 1 hour must NOT alter in-flight Epoch 0's finalizeAt!
        vm.prank(GOVERNANCE_TIMELOCK);
        settlement.setDisputeWindow(1 hours);
        assertEq(settlement.getEpoch(0).finalizeAt, originalFinalizeAt);

        // Bounds enforcement on setDisputeWindow
        vm.startPrank(GOVERNANCE_TIMELOCK);
        vm.expectRevert(
            abi.encodeWithSelector(PoAIMerkleDistributorV1.InvalidDisputeWindow.selector, uint64(59 minutes))
        );
        settlement.setDisputeWindow(59 minutes);

        vm.expectRevert(
            abi.encodeWithSelector(PoAIMerkleDistributorV1.InvalidDisputeWindow.selector, uint64(7 days + 1))
        );
        settlement.setDisputeWindow(7 days + 1);
        vm.stopPrank();

        // Pause blocks both proposeEpoch and claim
        vm.warp(originalFinalizeAt);
        vm.prank(GUARDIAN);
        settlement.pause();

        vm.expectRevert(Pausable.EnforcedPause.selector);
        vm.prank(PROPOSER);
        settlement.proposeEpoch(1, keccak256("r1"), 50 ether, EPOCH1_LEDGER_HASH);

        vm.expectRevert(Pausable.EnforcedPause.selector);
        vm.prank(ALICE);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);

        // Guardian cannot unpause; only governance Timelock resumes claims.
        vm.expectRevert(PoAIMerkleDistributorV1.Unauthorized.selector);
        vm.prank(GUARDIAN);
        settlement.unpause();

        vm.prank(GOVERNANCE_TIMELOCK);
        settlement.unpause();
        vm.prank(ALICE);
        settlement.claim(0, ALICE, 100 ether, proofs[0]);
        assertEq(ALICE.balance, 100 ether);

        // Passing amount = type(uint256).max after a partial claim must revert cleanly with EpochCapExceeded (never Panic(0x11)).
        bytes32[] memory emptyProof = new bytes32[](0);
        vm.expectRevert(
            abi.encodeWithSelector(PoAIMerkleDistributorV1.EpochCapExceeded.selector, type(uint256).max, 300 ether)
        );
        vm.prank(BOB);
        settlement.claim(0, BOB, type(uint256).max, emptyProof);

        // Underfunded pool reverts cleanly with InsufficientPoolBalance, then succeeds once funded.
        PoAIMerkleDistributorV1 unfunded = new PoAIMerkleDistributorV1(
            address(0),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            POAI_POOL_CAP,
            DEFAULT_MAX_EPOCH_EMISSION,
            DEFAULT_DISPUTE_WINDOW
        );
        bytes32[] memory uLeaves = new bytes32[](1);
        uLeaves[0] = unfunded.computeLeaf(0, ALICE, 50 ether);
        (bytes32 uRoot, bytes32[][] memory uProofs) = _buildMerkleTree(uLeaves);

        vm.prank(PROPOSER);
        unfunded.proposeEpoch(0, uRoot, 50 ether, EPOCH0_LEDGER_HASH);
        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.InsufficientPoolBalance.selector, 50 ether, 0));
        unfunded.claim(0, ALICE, 50 ether, uProofs[0]);

        // Fund and retry
        unfunded.fundPool{value: 50 ether}();
        unfunded.claim(0, ALICE, 50 ether, uProofs[0]);
        assertEq(ALICE.balance, 150 ether);

        // Reverting recipient triggers NativeTransferFailed without corrupting claimed state
        RejectNativeRecipient badRecipient = new RejectNativeRecipient();
        bytes32[] memory rLeaves = new bytes32[](1);
        rLeaves[0] = settlement.computeLeaf(99, address(badRecipient), 10 ether);
        (bytes32 rRoot, bytes32[][] memory rProofs) = _buildMerkleTree(rLeaves);

        vm.prank(PROPOSER);
        settlement.proposeEpoch(99, rRoot, 10 ether, keccak256("r99"));
        vm.warp(block.timestamp + 1 hours);

        vm.expectRevert(PoAIMerkleDistributorV1.NativeTransferFailed.selector);
        settlement.claim(99, address(badRecipient), 10 ether, rProofs[0]);
        assertFalse(settlement.claimed(99, address(badRecipient)));
    }

    // -------------------------------------------------------------------------
    // 13. Fuzz Tests: Random Recipient / Amount Merkle Trees & Dispute Window
    // -------------------------------------------------------------------------

    function testFuzz_merkleClaims_randomRecipientsAndAmounts(
        address[4] memory recipients,
        uint96[4] memory rawAmounts,
        uint256 epochId
    )
        public
    {
        epochId = bound(epochId, 0, settlement.MAX_EPOCH_GAP());
        // Ensure valid non-zero distinct EOA-like recipients (avoid precompiles / contracts / test contract)
        uint256 total;
        uint256[4] memory amounts;
        for (uint256 i = 0; i < 4; i++) {
            recipients[i] = address(uint160(bound(uint160(recipients[i]), 0x10000, type(uint160).max - 10)));
            for (uint256 j = 0; j < i; j++) {
                vm.assume(recipients[i] != recipients[j]);
            }
            vm.assume(recipients[i].code.length == 0);
            amounts[i] = bound(uint256(rawAmounts[i]), 1, 1_000_000 ether);
            total += amounts[i];
        }

        PoAIMerkleDistributorV1 fuzzSettlement = new PoAIMerkleDistributorV1(
            address(0),
            GOVERNANCE_TIMELOCK,
            PROPOSER,
            GUARDIAN,
            POAI_POOL_CAP,
            DEFAULT_MAX_EPOCH_EMISSION,
            DEFAULT_DISPUTE_WINDOW
        );
        vm.deal(address(fuzzSettlement), total);

        bytes32[] memory leaves = new bytes32[](4);
        for (uint256 i = 0; i < 4; i++) {
            leaves[i] = fuzzSettlement.computeLeaf(epochId, recipients[i], amounts[i]);
        }
        (bytes32 root, bytes32[][] memory proofs) = _buildMerkleTree(leaves);

        vm.prank(PROPOSER);
        fuzzSettlement.proposeEpoch(epochId, root, total, keccak256(abi.encode("ledger", epochId)));

        vm.warp(block.timestamp + DEFAULT_DISPUTE_WINDOW);

        // Tampered amount on leaf 0 must revert.
        vm.expectRevert(PoAIMerkleDistributorV1.InvalidMerkleProof.selector);
        fuzzSettlement.claim(epochId, recipients[0], amounts[0] + 1, proofs[0]);

        // Every legitimate recipient claims exact balance.
        for (uint256 i = 0; i < 4; i++) {
            uint256 beforeBal = recipients[i].balance;
            fuzzSettlement.claim(epochId, recipients[i], amounts[i], proofs[i]);
            assertEq(recipients[i].balance - beforeBal, amounts[i]);
            assertTrue(fuzzSettlement.claimed(epochId, recipients[i]));
        }

        assertEq(fuzzSettlement.epochClaimed(epochId), total);
        assertEq(fuzzSettlement.totalClaimed(), total);
        assertEq(fuzzSettlement.outstandingObligations(), 0);
        assertEq(fuzzSettlement.poolBalance(), 0);
    }

    function testFuzz_disputeWindowBounds(uint64 window) public {
        if (window < settlement.MIN_DISPUTE_WINDOW() || window > settlement.MAX_DISPUTE_WINDOW()) {
            vm.expectRevert(abi.encodeWithSelector(PoAIMerkleDistributorV1.InvalidDisputeWindow.selector, window));
            vm.prank(GOVERNANCE_TIMELOCK);
            settlement.setDisputeWindow(window);
        } else {
            vm.prank(GOVERNANCE_TIMELOCK);
            settlement.setDisputeWindow(window);
            assertEq(settlement.disputeWindow(), window);
        }
    }

    // -------------------------------------------------------------------------
    // 14. Dry-Run Deployment Script Verification
    // -------------------------------------------------------------------------

    function test_deployScript_loadConfigAndDryRun() public {
        vm.setEnv("GOVERNANCE_TIMELOCK", vm.toString(GOVERNANCE_TIMELOCK));
        vm.setEnv("PROPOSER", vm.toString(PROPOSER));
        vm.setEnv("GUARDIAN", vm.toString(GUARDIAN));
        vm.setEnv("MAX_EPOCH_EMISSION", vm.toString(DEFAULT_MAX_EPOCH_EMISSION));

        DeployPoAIMerkleDistributorV1 deployer = new DeployPoAIMerkleDistributorV1();
        DeployPoAIMerkleDistributorV1.DeployConfig memory cfg = deployer.loadConfig();

        assertEq(cfg.expectedChainId, HANZO_MAINNET_CHAIN_ID);
        assertEq(cfg.rewardToken, address(0));
        assertEq(cfg.governanceTimelock, GOVERNANCE_TIMELOCK);
        assertEq(cfg.proposer, PROPOSER);
        assertEq(cfg.guardian, GUARDIAN);
        assertEq(cfg.totalPoolCap, POAI_POOL_CAP);
        assertEq(cfg.maxEpochEmission, DEFAULT_MAX_EPOCH_EMISSION);
        assertEq(cfg.disputeWindow, DEFAULT_DISPUTE_WINDOW);

        // Wrong chainId must revert.
        vm.chainId(36_962);
        vm.expectRevert("unexpected chainId");
        deployer.loadConfig();
        vm.chainId(HANZO_MAINNET_CHAIN_ID);

        // Colliding roles must revert.
        vm.setEnv("GUARDIAN", vm.toString(PROPOSER));
        vm.expectRevert("roles must be distinct");
        deployer.loadConfig();
        vm.setEnv("GUARDIAN", vm.toString(GUARDIAN));
    }
}
