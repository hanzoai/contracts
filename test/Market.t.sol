// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Market} from "../src/Market.sol";

contract ReentrantReceiver {
    Market public immutable market;
    uint256 public assetId;
    bool public attackWithdraw;
    bool public attackCredit;
    uint256 public creditAmount;
    bool public attempted;

    constructor(Market _market) {
        market = _market;
    }

    function armWithdraw() external {
        attackWithdraw = true;
        attackCredit = false;
        attempted = false;
    }

    function armCredit(uint256 _assetId, uint256 _amount) external {
        assetId = _assetId;
        creditAmount = _amount;
        attackCredit = true;
        attackWithdraw = false;
        attempted = false;
    }

    function depositCredit(uint256 _assetId) external payable {
        market.depositCredit{value: msg.value}(_assetId);
    }

    function triggerWithdraw() external {
        market.withdraw();
    }

    function triggerCreditWithdraw(uint256 _assetId, uint256 _amount) external {
        market.withdrawUnusedCredit(_assetId, _amount);
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            if (attackWithdraw) {
                market.withdraw();
            } else if (attackCredit) {
                market.withdrawUnusedCredit(assetId, creditAmount);
            }
        }
    }
}

contract MarketTest is Test {
    Market internal market;

    address internal governor = makeAddr("siTimelockGovernor");
    address internal siToken = 0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709; // Hanzo 36963 SI GovToken
    address internal treasury = makeAddr("xsiTreasury");
    address internal settler = makeAddr("poaiSettler");
    address internal creator = makeAddr("creator");
    address internal buyer1 = makeAddr("buyer1");
    address internal buyer2 = makeAddr("buyer2");
    address internal caller = makeAddr("caller");
    address internal servingNode = makeAddr("servingNode");
    address internal contribA = makeAddr("contribA");
    address internal contribB = makeAddr("contribB");
    address internal attacker = makeAddr("attacker");

    bytes32 internal constant KIND_HMEM = keccak256("hmem");
    bytes32 internal constant KIND_AGENT = keccak256("agent");
    bytes32 internal constant KIND_EXPERT = keccak256("expert");
    bytes32 internal constant KIND_SKILL = keccak256("skill");
    bytes32 internal constant KIND_NFT = keccak256("nft");

    bytes32 internal constant HMEM_SHA = keccak256("hanzo.hmem.bank.v1:rust-systems-v1");
    bytes32 internal constant MODEL_SHA = keccak256("zen7-35b-base-checkpoint-sha256");
    bytes32 internal constant AGENT_SHA = keccak256("hanzo.agent:code-auditor-v1");
    bytes32 internal constant EXPERT_SHA = keccak256("hanzo.sensei:distributed-systems-l7");
    bytes32 internal constant NFT_SHA = keccak256("hanzo.nft:genesis-artifact-001");

    uint256 internal constant PRICE_PER_CALL = 1e15; // 0.001 AI
    uint256 internal constant LICENSE_PRICE = 1 ether;
    uint256 internal constant SALE_PRICE = 10 ether;
    uint16 internal constant NODE_SHARE_BPS = 2000; // 20%
    uint16 internal constant PROTOCOL_FEE_BPS = 500; // 5%
    uint16 internal constant ROYALTY_BPS = 750; // 7.5%

    function setUp() public {
        market = new Market(governor, siToken, treasury, settler);
        vm.deal(creator, 20 ether);
        vm.deal(buyer1, 50 ether);
        vm.deal(buyer2, 50 ether);
        vm.deal(caller, 50 ether);
        vm.deal(attacker, 10 ether);
    }

    function _registerHmem() internal returns (uint256 assetId) {
        vm.prank(creator);
        assetId = market.registerAsset(
            KIND_HMEM,
            HMEM_SHA,
            MODEL_SHA,
            "org/hanzo",
            "s3://hanzo-market/hmem/rust-systems-v1.json",
            PRICE_PER_CALL,
            LICENSE_PRICE,
            SALE_PRICE,
            NODE_SHARE_BPS,
            PROTOCOL_FEE_BPS,
            ROYALTY_BPS
        );
    }

    function test_registerAllAssetKinds_and_enumeration() public {
        assertEq(market.assetCount(), 0);
        vm.expectRevert(abi.encodeWithSelector(Market.IndexOutOfBounds.selector, 0, 0));
        market.assetIdAt(0);

        // 1. .hmem memory bank (requires non-zero parentSha256 = baseModelSha256)
        uint256 hmemId = _registerHmem();
        assertEq(hmemId, market.computeAssetId(KIND_HMEM, HMEM_SHA, MODEL_SHA, "org/hanzo", creator));

        // 2. AI Agent (parentSha256 optional)
        vm.prank(creator);
        uint256 agentId = market.registerAsset(
            KIND_AGENT,
            AGENT_SHA,
            bytes32(0),
            "public",
            "s3://hanzo-market/agents/code-auditor.json",
            5e15,
            2 ether,
            0,
            1500,
            500,
            500
        );

        // 3. Human Expert / Sensei (metered milestones, 0 node share)
        vm.prank(creator);
        uint256 expertId = market.registerAsset(
            KIND_EXPERT,
            EXPERT_SHA,
            bytes32(0),
            "sensei",
            "s3://hanzo-market/experts/l7.json",
            0.1 ether,
            0,
            0,
            0,
            500,
            0
        );

        // 4. 1-of-1 NFT (buyout + secondary creator royalty, no license/metering)
        vm.prank(creator);
        uint256 nftId = market.registerAsset(
            KIND_NFT, NFT_SHA, bytes32(0), "art", "s3://hanzo-market/nft/001.json", 0, 0, SALE_PRICE, 0, 500, 1000
        );

        assertEq(market.assetCount(), 4);
        assertEq(market.assetIdAt(0), hmemId);
        assertEq(market.assetIdAt(1), agentId);
        assertEq(market.assetIdAt(2), expertId);
        assertEq(market.assetIdAt(3), nftId);

        Market.Asset memory h = market.getAsset(hmemId);
        assertEq(h.creator, creator);
        assertEq(h.owner, creator);
        assertEq(h.assetKind, KIND_HMEM);
        assertEq(h.contentSha256, HMEM_SHA);
        assertEq(h.parentSha256, MODEL_SHA);
        assertEq(h.royaltyBps, ROYALTY_BPS);
    }

    function test_registerAsset_revertsInvalidInputs() public {
        vm.startPrank(creator);

        vm.expectRevert(Market.ZeroKind.selector);
        market.registerAsset(bytes32(0), HMEM_SHA, MODEL_SHA, "", "uri", 1, 1, 0, 1000, 500, 500);

        vm.expectRevert(Market.ZeroDigest.selector);
        market.registerAsset(KIND_AGENT, bytes32(0), bytes32(0), "", "uri", 1, 1, 0, 1000, 500, 500);

        // .hmem MUST bind non-zero parentSha256 (baseModelSha256)
        vm.expectRevert(Market.ZeroDigest.selector);
        market.registerAsset(KIND_HMEM, HMEM_SHA, bytes32(0), "", "uri", 1, 1, 0, 1000, 500, 500);

        // Protocol fee cap exceeded (> 2000 default)
        vm.expectRevert(abi.encodeWithSelector(Market.ProtocolFeeExceedsCap.selector, 2001, 2000));
        market.registerAsset(KIND_AGENT, AGENT_SHA, bytes32(0), "", "uri", 1, 1, 0, 1000, 2001, 500);

        // Usage bps > 10_000
        vm.expectRevert(abi.encodeWithSelector(Market.InvalidBpsTotal.selector, 10_001));
        market.registerAsset(KIND_AGENT, AGENT_SHA, bytes32(0), "", "uri", 1, 1, 0, 9501, 500, 500);

        // Sale royalty + protocol fee > 10_000
        vm.expectRevert(abi.encodeWithSelector(Market.InvalidBpsTotal.selector, 10_001));
        market.registerAsset(KIND_NFT, NFT_SHA, bytes32(0), "", "uri", 0, 0, 1 ether, 0, 500, 9501);

        // Duplicate registration reverts
        uint256 id = market.registerAsset(KIND_NFT, NFT_SHA, bytes32(0), "", "uri", 0, 0, 1 ether, 0, 500, 500);
        vm.expectRevert(abi.encodeWithSelector(Market.AssetAlreadyRegistered.selector, id));
        market.registerAsset(KIND_NFT, NFT_SHA, bytes32(0), "", "uri", 0, 0, 1 ether, 0, 500, 500);

        vm.stopPrank();
    }

    function test_buyAsset_primaryAndSecondaryRoyalties() public {
        vm.prank(creator);
        uint256 nftId = market.registerAsset(
            KIND_NFT,
            NFT_SHA,
            bytes32(0),
            "art",
            "s3://hanzo-market/nft/001.json",
            0,
            0,
            10 ether,
            0,
            500, // 5% protocol fee
            1000 // 10% secondary royalty to original creator
        );

        // Owner cannot buy own asset
        vm.prank(creator);
        vm.expectRevert(abi.encodeWithSelector(Market.CannotBuyOwnAsset.selector, nftId));
        market.buyAsset{value: 10 ether}(nftId);

        // Wrong price reverts
        vm.prank(buyer1);
        vm.expectRevert(abi.encodeWithSelector(Market.IncorrectPayment.selector, 10 ether, 9 ether));
        market.buyAsset{value: 9 ether}(nftId);

        // Primary sale: seller == creator -> 5% protocol fee (0.5 AI), 95% creator (9.5 AI), 0 extra royalty
        vm.expectEmit(true, true, true, true);
        emit Market.AssetPurchased(nftId, creator, buyer1, 10 ether, 9.5 ether, 0, 0.5 ether);
        vm.prank(buyer1);
        market.buyAsset{value: 10 ether}(nftId);

        Market.Asset memory a = market.getAsset(nftId);
        assertEq(a.owner, buyer1);
        assertEq(a.creator, creator);
        assertEq(a.salePriceWei, 0); // auto-delisted after buyout
        assertEq(market.claimable(creator), 9.5 ether);
        assertEq(market.claimable(treasury), 0.5 ether);

        // Buying while delisted reverts NotForSale
        vm.prank(buyer2);
        vm.expectRevert(abi.encodeWithSelector(Market.NotForSale.selector, nftId));
        market.buyAsset{value: 10 ether}(nftId);

        // buyer1 relists for 20 AI; buyer2 buys on secondary market
        // Secondary sale: 5% protocol fee (1 AI), 10% original creator royalty (2 AI), 85% seller buyer1 (17 AI)
        vm.prank(buyer1);
        market.setSalePrice(nftId, 20 ether);

        vm.expectEmit(true, true, true, true);
        emit Market.AssetPurchased(nftId, buyer1, buyer2, 20 ether, 17 ether, 2 ether, 1 ether);
        vm.prank(buyer2);
        market.buyAsset{value: 20 ether}(nftId);

        assertEq(market.getAsset(nftId).owner, buyer2);
        assertEq(market.getAsset(nftId).creator, creator);
        assertEq(market.claimable(buyer1), 17 ether);
        assertEq(market.claimable(creator), 11.5 ether); // 9.5 + 2.0 royalty
        assertEq(market.claimable(treasury), 1.5 ether); // 0.5 + 1.0 fee

        // transferOwnership clears any active sale listing
        vm.prank(buyer2);
        market.setSalePrice(nftId, 30 ether);
        vm.prank(buyer2);
        market.transferOwnership(nftId, buyer1);
        assertEq(market.getAsset(nftId).owner, buyer1);
        assertEq(market.getAsset(nftId).salePriceWei, 0);
    }

    function test_purchaseAndTransferLicense_withContributors() public {
        uint256 hmemId = _registerHmem();

        address[] memory cs = new address[](2);
        cs[0] = contribA;
        cs[1] = contribB;
        uint16[] memory bs = new uint16[](2);
        bs[0] = 1500; // 15%
        bs[1] = 1000; // 10%

        vm.prank(creator);
        market.setContributors(hmemId, cs, bs);

        // License = 1 AI -> protocol 5% (0.05), contribA 15% (0.15), contribB 10% (0.10), owner 70% (0.70)
        vm.prank(buyer1);
        market.purchaseLicense{value: LICENSE_PRICE}(hmemId);

        assertTrue(market.hasLicense(hmemId, buyer1));
        assertEq(market.claimable(treasury), 0.05 ether);
        assertEq(market.claimable(contribA), 0.15 ether);
        assertEq(market.claimable(contribB), 0.1 ether);
        assertEq(market.claimable(creator), 0.7 ether);

        // Transfer license access pass to buyer2
        vm.prank(buyer1);
        market.transferLicense(hmemId, buyer2);
        assertFalse(market.hasLicense(hmemId, buyer1));
        assertTrue(market.hasLicense(hmemId, buyer2));
    }

    function test_meteredCreditAndSettleUsage_withReplayProtection() public {
        uint256 hmemId = _registerHmem();

        vm.prank(caller);
        market.depositCredit{value: 1 ether}(hmemId);
        assertEq(market.creditBalance(hmemId, caller), 1 ether);

        uint256 callerBefore = caller.balance;
        vm.prank(caller);
        market.withdrawUnusedCredit(hmemId, 0.2 ether);
        assertEq(caller.balance - callerBefore, 0.2 ether);
        assertEq(market.creditBalance(hmemId, caller), 0.8 ether);

        // Unauthorized settler reverts
        bytes32 receiptRoot = keccak256("achain-mldsa65-epoch-1-batch-1");
        vm.prank(attacker);
        vm.expectRevert(Market.Unauthorized.selector);
        market.settleUsage(hmemId, caller, servingNode, 100, receiptRoot);

        // Settle 100 calls -> gross = 0.1 AI (node 20% = 0.02, protocol 5% = 0.005, owner 75% = 0.075)
        vm.expectEmit(true, true, true, true);
        emit Market.UsageSettled(
            hmemId, caller, servingNode, 100, 0.1 ether, 0.075 ether, 0.02 ether, 0.005 ether, receiptRoot
        );
        vm.prank(settler);
        market.settleUsage(hmemId, caller, servingNode, 100, receiptRoot);

        assertTrue(market.usedReceiptRoots(receiptRoot));
        assertEq(market.creditBalance(hmemId, caller), 0.7 ether);
        assertEq(market.getAsset(hmemId).totalSettledUnits, 100);
        assertEq(market.claimable(creator), 0.075 ether);
        assertEq(market.claimable(servingNode), 0.02 ether);
        assertEq(market.claimable(treasury), 0.005 ether);

        // Replay MUST revert
        vm.prank(settler);
        vm.expectRevert(abi.encodeWithSelector(Market.ReceiptAlreadySettled.selector, receiptRoot));
        market.settleUsage(hmemId, caller, servingNode, 100, receiptRoot);

        // Pull-payment withdrawals
        uint256 creatorBefore = creator.balance;
        vm.prank(creator);
        market.withdraw();
        assertEq(creator.balance - creatorBefore, 0.075 ether);
        vm.prank(servingNode);
        market.withdraw();
        assertEq(servingNode.balance, 0.02 ether);
        vm.prank(treasury);
        market.withdraw();
        assertEq(treasury.balance, 0.005 ether);
    }

    function test_hasAccess_allModes() public {
        assertFalse(market.hasAccess(999, creator));

        // 1. Paid .hmem bank
        uint256 hmemId = _registerHmem();
        assertTrue(market.hasAccess(hmemId, creator));
        assertFalse(market.hasAccess(hmemId, buyer1));

        vm.prank(buyer1);
        market.purchaseLicense{value: LICENSE_PRICE}(hmemId);
        assertTrue(market.hasAccess(hmemId, buyer1));

        vm.prank(caller);
        market.depositCredit{value: PRICE_PER_CALL - 1}(hmemId);
        assertFalse(market.hasAccess(hmemId, caller));
        vm.prank(caller);
        market.depositCredit{value: 1}(hmemId);
        assertTrue(market.hasAccess(hmemId, caller));

        // 2. 1-of-1 NFT for sale only (license=0, call=0, sale>0): NOT free public access!
        vm.prank(creator);
        uint256 nftId = market.registerAsset(KIND_NFT, NFT_SHA, bytes32(0), "art", "uri", 0, 0, 5 ether, 0, 500, 500);
        assertTrue(market.hasAccess(nftId, creator));
        assertFalse(market.hasAccess(nftId, attacker));

        // 3. Open free skill (0, 0, 0): anyone has access
        vm.prank(creator);
        uint256 freeSkill =
            market.registerAsset(KIND_SKILL, keccak256("open-skill"), bytes32(0), "public", "uri", 0, 0, 0, 0, 0, 0);
        assertTrue(market.hasAccess(freeSkill, attacker));
    }

    function test_siGovernance_curationFreezeAndBuyerRefund() public {
        uint256 hmemId = _registerHmem();

        vm.prank(buyer1);
        market.purchaseLicense{value: LICENSE_PRICE}(hmemId);
        vm.prank(caller);
        market.depositCredit{value: 1 ether}(hmemId);
        vm.prank(settler);
        market.settleUsage(hmemId, caller, servingNode, 10, keccak256("pre-freeze"));

        // Non-governor rejected
        vm.startPrank(attacker);
        vm.expectRevert(Market.Unauthorized.selector);
        market.setAssetCurated(hmemId, true);
        vm.expectRevert(Market.Unauthorized.selector);
        market.freezeAsset(hmemId, true, "spoof");
        vm.expectRevert(Market.Unauthorized.selector);
        market.setMaxProtocolFeeBps(1000);
        vm.stopPrank();

        // $SI governor curates, updates fee cap, and freezes poisoned asset
        vm.startPrank(governor);
        market.setAssetCurated(hmemId, true);
        assertTrue(market.isAssetCurated(hmemId));

        market.setMaxProtocolFeeBps(750);
        assertEq(market.maxProtocolFeeBps(), 750);

        market.freezeAsset(hmemId, true, "decontam-proof-revoked");
        vm.stopPrank();

        assertTrue(market.isAssetFrozen(hmemId));
        assertEq(market.assetFreezeReason(hmemId), "decontam-proof-revoked");

        // All access & active commerce fail closed
        assertFalse(market.hasAccess(hmemId, creator));
        assertFalse(market.hasAccess(hmemId, buyer1));
        assertFalse(market.hasAccess(hmemId, caller));

        vm.prank(buyer2);
        vm.expectRevert(abi.encodeWithSelector(Market.AssetFrozen.selector, hmemId));
        market.buyAsset{value: SALE_PRICE}(hmemId);

        vm.prank(buyer2);
        vm.expectRevert(abi.encodeWithSelector(Market.AssetFrozen.selector, hmemId));
        market.purchaseLicense{value: LICENSE_PRICE}(hmemId);

        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(Market.AssetFrozen.selector, hmemId));
        market.depositCredit{value: 0.1 ether}(hmemId);

        vm.prank(settler);
        vm.expectRevert(abi.encodeWithSelector(Market.AssetFrozen.selector, hmemId));
        market.settleUsage(hmemId, caller, servingNode, 1, keccak256("post-freeze"));

        // CRITICAL: Buyer MUST still withdraw unused $AI credit while frozen!
        uint256 rem = market.creditBalance(hmemId, caller);
        assertEq(rem, 1 ether - 10 * PRICE_PER_CALL);
        uint256 before = caller.balance;
        vm.prank(caller);
        market.withdrawUnusedCredit(hmemId, rem);
        assertEq(caller.balance - before, rem);
        assertEq(market.creditBalance(hmemId, caller), 0);

        // Already-settled claimable balances remain withdrawable
        uint256 nodeClaim = market.claimable(servingNode);
        vm.prank(servingNode);
        market.withdraw();
        assertEq(servingNode.balance, nodeClaim);
    }

    function test_reentrancyProtection() public {
        ReentrantReceiver evil = new ReentrantReceiver(market);
        vm.deal(address(evil), 5 ether);

        vm.prank(address(evil));
        uint256 id = market.registerAsset(
            KIND_AGENT,
            keccak256("evil-agent"),
            bytes32(0),
            "",
            "uri",
            PRICE_PER_CALL,
            LICENSE_PRICE,
            0,
            NODE_SHARE_BPS,
            PROTOCOL_FEE_BPS,
            0
        );

        vm.prank(buyer1);
        market.purchaseLicense{value: LICENSE_PRICE}(id);

        evil.armWithdraw();
        vm.expectRevert(Market.TransferFailed.selector);
        evil.triggerWithdraw();
        assertEq(market.claimable(address(evil)), 0.95 ether);

        evil.depositCredit{value: 1 ether}(id);
        evil.armCredit(id, 0.4 ether);
        vm.expectRevert(Market.TransferFailed.selector);
        evil.triggerCreditWithdraw(id, 0.4 ether);
        assertEq(market.creditBalance(id, address(evil)), 1 ether);
    }

    function testFuzz_usageSplitConservation(
        uint64 units,
        uint96 pricePerCall,
        uint16 nodeBps,
        uint16 feeBps,
        uint16 contribBps
    )
        public
    {
        units = uint64(bound(units, 1, 1_000_000));
        pricePerCall = uint96(bound(pricePerCall, 1, 1e18));
        nodeBps = uint16(bound(nodeBps, 0, 5000));
        feeBps = uint16(bound(feeBps, 0, 2000));
        contribBps = uint16(bound(contribBps, 0, 10_000 - nodeBps - feeBps));

        vm.prank(creator);
        uint256 id = market.registerAsset(
            KIND_HMEM,
            keccak256(abi.encode(units, pricePerCall, nodeBps, feeBps, contribBps)),
            MODEL_SHA,
            "fuzz",
            "uri",
            pricePerCall,
            0,
            0,
            nodeBps,
            feeBps,
            0
        );

        if (contribBps > 0) {
            address[] memory cs = new address[](1);
            cs[0] = contribA;
            uint16[] memory bs = new uint16[](1);
            bs[0] = contribBps;
            vm.prank(creator);
            market.setContributors(id, cs, bs);
        }

        uint256 gross = uint256(units) * uint256(pricePerCall);
        vm.deal(caller, gross);
        vm.prank(caller);
        market.depositCredit{value: gross}(id);

        vm.prank(settler);
        market.settleUsage(id, caller, servingNode, units, keccak256(abi.encode("fuzz-usage", id, units)));

        uint256 total = market.claimable(creator) + market.claimable(servingNode) + market.claimable(treasury)
            + market.claimable(contribA);
        assertEq(total, gross);
        assertEq(market.creditBalance(id, caller), 0);
    }

    function testFuzz_saleSplitConservation(uint96 salePrice, uint16 feeBps, uint16 royaltyBps) public {
        salePrice = uint96(bound(salePrice, 1, 1e24));
        feeBps = uint16(bound(feeBps, 0, 2000));
        royaltyBps = uint16(bound(royaltyBps, 0, 10_000 - feeBps));

        vm.prank(creator);
        uint256 id = market.registerAsset(
            KIND_NFT,
            keccak256(abi.encode("sale-fuzz", salePrice, feeBps, royaltyBps)),
            bytes32(0),
            "art",
            "uri",
            0,
            0,
            salePrice,
            0,
            feeBps,
            royaltyBps
        );

        // Transfer to buyer1 first so buyer2 purchase triggers secondary creator royalty
        vm.prank(creator);
        market.transferOwnership(id, buyer1);
        vm.prank(buyer1);
        market.setSalePrice(id, salePrice);

        vm.deal(buyer2, salePrice);
        vm.prank(buyer2);
        market.buyAsset{value: salePrice}(id);

        uint256 total = market.claimable(buyer1) + market.claimable(creator) + market.claimable(treasury);
        assertEq(total, salePrice);
        assertEq(market.getAsset(id).owner, buyer2);
    }
}
