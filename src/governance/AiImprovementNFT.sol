// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {IMlDsa65Verifier} from "./IMlDsa65Verifier.sol";

/**
 * @title AiImprovementNFT
 * @author Hanzo AI Research & Zoo Labs Foundation
 * @notice Unified ERC-721 + ERC-1155 license + ERC-2981 royalty NFT registry for HIP-0312 / ZIP-0607
 *         AI improvement primitives:
 *         1. `RftDiscovery` (verified frontier reasoning trajectories on p0/p1-p3 bounties)
 *         2. `SkillDelta` (hot-mountable BitDelta / L24..35 specialist modules, 0 GiB duplicate expert RAM)
 *         3. `PleBank` (zero-VRAM NVMe-mmap `.plebank` / `.hmem` knowledge banks)
 *         4. `HumanCuratedDataset` (expert-curated high-signal datasets)
 *         Plus strictly soulbound `VerifierAttestationReceipt` records backed by M-of-N VRF
 *         NIST FIPS 204 `ML-DSA-65` verifier quorums.
 */
contract AiImprovementNFT {
    // ============ Constants ============

    /// @notice Dead burn address for 50% of slashed canary/privacy bonds.
    address public constant BURN_ADDRESS = 0x000000000000000000000000000000000000dEaD;

    /// @notice Basis points denominator (100% = 10_000 bps).
    uint256 public constant BPS = 10_000;

    /// @notice Maximum ERC-2981 royalty fraction (20% = 2000 bps).
    uint16 public constant MAX_ROYALTY_BPS = 2000;

    /// @notice Hard constitutional maximum single-domain regression (2.0 pts = 200 bps).
    uint16 public constant CONSTITUTIONAL_MAX_DOMAIN_REGRESSION_BPS = 200;

    /// @notice Hard constitutional contamination cap (0% = 0 bps).
    uint16 public constant CONSTITUTIONAL_CONTAMINATION_CAP_BPS = 0;

    /// @notice ERC-165 interface IDs.
    bytes4 private constant _INTERFACE_ID_ERC165 = 0x01ffc9a7;
    bytes4 private constant _INTERFACE_ID_ERC721 = 0x80ac58cd;
    bytes4 private constant _INTERFACE_ID_ERC721_METADATA = 0x5b5e139f;
    bytes4 private constant _INTERFACE_ID_ERC1155 = 0xd9b67a26;
    bytes4 private constant _INTERFACE_ID_ERC2981 = 0x2a55205a;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    // ============ Errors ============

    error Unauthorized();
    error ZeroAddress();
    error ZeroDigest();
    error InsufficientBond(uint256 provided, uint256 required);
    error ContributorBanned(address contributor, bytes32 pqKeyHash);
    error DuplicateContentDigest(bytes32 contentDigest, uint256 existingTokenId);
    error RoyaltyTooHigh(uint16 requestedBps, uint16 maxBps);
    error TokenNotFound(uint256 tokenId);
    error InvalidTokenStatus(uint256 tokenId, AssetStatus current);
    error VerifierNotActive(address verifier);
    error VerifierKeyMismatch(bytes32 expected, bytes32 actual);
    error InvalidMlDsa65Signature();
    error DuplicateVerifierAttestation(uint256 tokenId, address verifier);
    error ConstitutionalAttestationFailure(string reason);
    error SoulboundReceiptNonTransferable();
    error NotTokenOwnerOrApproved();
    error LicenseNotAllowedForAssetKind();
    error InsufficientLicenseBalance(uint256 available, uint256 requested);
    error ArrayLengthMismatch();
    error NothingToClaim();
    error TransferFailed();
    error Reentrancy();

    // ============ Types ============

    enum AssetKind {
        RftDiscovery,
        SkillDelta,
        PleBank,
        HumanCuratedDataset
    }

    enum AssetStatus {
        PendingVerification,
        Verified,
        Rejected,
        Slashed
    }

    struct ImprovementAsset {
        uint256 tokenId;
        AssetKind kind;
        AssetStatus status;
        address contributor;
        bytes32 contributorPqKeyHash;
        bytes32 contentDigest;
        bytes32 blake3Digest;
        bytes32 parentCheckpointDigest;
        uint64 committedAt;
        uint256 bondWei;
        address royaltyReceiver;
        uint16 royaltyBps;
        string metadataUri;
        // Chamber 3 quorum proof fields (< 500 B compact on-chain record)
        bytes32 evalTranscriptDigest;
        uint16 lowerCiGainBps;
        uint16 maxDomainRegressionBps;
        uint16 contaminationBps;
        uint8 quorumApprovals;
        bool gate12Passed;
    }

    struct VerifierInfo {
        bool active;
        bool slashed;
        bytes32 pqKeyHash;
        uint256 stakeWei;
        uint32 attestationsCount;
    }

    /// @notice Strictly soulbound verifier attestation receipt.
    struct VerifierAttestationReceipt {
        uint256 receiptId;
        uint256 tokenId;
        address verifier;
        bytes32 verifierPqKeyHash;
        bytes32 evalTranscriptDigest;
        uint64 attestedAt;
        bool gate12Passed;
        uint16 contaminationBps;
        uint16 maxDomainRegressionBps;
        uint16 lowerCiGainBps;
        uint16 routedExpertsTouched;
    }

    // ============ Storage ============

    string public constant name = "Hanzo AI Improvement NFT";
    string public constant symbol = "HAINFT";

    /// @notice NIST FIPS 204 ML-DSA-65 verifier (Lux/Hanzo ACI precompile adapter or mock).
    IMlDsa65Verifier public immutable mlDsaVerifier;

    /// @notice Chamber 1 DAO / governor authority for non-constitutional parameters.
    address public admin;

    /// @notice Authorized `ZenEpochGovernor` contract allowed to release bonds on epoch merge.
    address public epochGovernor;

    /// @notice Minimum refundable submission bond (`stake`).
    uint256 public minSubmissionBondWei;

    /// @notice Deterministic verification compute fee charged on non-malicious rejected submissions.
    uint256 public verificationComputeFeeWei;

    /// @notice Minimum `lowerCiGainBps` required for Tier-2 verification approval.
    uint16 public minGainBps;

    /// @notice Required `M` distinct VRF verifiers for quorum certification.
    uint8 public quorumM;

    /// @notice Next sequential NFT tokenId.
    uint256 public nextTokenId = 1;

    /// @notice Next sequential soulbound `VerifierAttestationReceipt` ID.
    uint256 public nextReceiptId = 1;

    /// @notice Total slashed wei burned to `BURN_ADDRESS`.
    uint256 public totalBurnedWei;

    /// @notice Accumulated verifier fee pool from compute slashes and canary/privacy slashes.
    uint256 public verifierFeePoolWei;

    // Core registries
    mapping(uint256 => ImprovementAsset) private _assets;
    mapping(bytes32 => uint256) public contentDigestToTokenId;
    mapping(bytes32 => uint64) public contentDigestCommittedAt;
    mapping(address => bool) public bannedContributors;
    mapping(bytes32 => bool) public bannedPqKeys;

    // Verifiers & soulbound receipts
    mapping(address => VerifierInfo) public verifiers;
    mapping(bytes32 => address) public pqKeyToVerifier;
    mapping(uint256 => mapping(address => bool)) public hasVerifierAttested;
    mapping(uint256 => mapping(bytes32 => uint8)) public transcriptApprovalCount;
    mapping(uint256 => VerifierAttestationReceipt) public attestationReceipts;
    mapping(address => uint256[]) private _verifierReceiptIds;

    // ERC-721 storage
    mapping(uint256 => address) private _owners;
    mapping(address => uint256) private _balances;
    mapping(uint256 => address) private _tokenApprovals;
    mapping(address => mapping(address => bool)) private _operatorApprovals;

    // ERC-1155 license edition storage (for RftDiscovery & PleBank mount licenses)
    mapping(uint256 => mapping(address => uint256)) private _licenseBalances;

    // Pull-payment balances
    mapping(address => uint256) public claimableRoyalties;
    mapping(address => uint256) public claimableRefunds;

    uint256 private _reentrancy = _UNLOCKED;

    // ============ Events ============

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Approval(address indexed owner, address indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);
    event TransferSingle(address indexed operator, address indexed from, address indexed to, uint256 id, uint256 value);

    event ImprovementSubmitted(
        uint256 indexed tokenId,
        AssetKind indexed kind,
        address indexed contributor,
        bytes32 contentDigest,
        bytes32 blake3Digest,
        uint256 bondWei
    );
    event VerifierRegistered(address indexed verifier, bytes32 pqKeyHash, uint256 stakeWei);
    event VerifierSlashed(address indexed verifier, uint256 stakeSlashedWei);
    event VerifierAttestationIssued(
        uint256 indexed receiptId,
        uint256 indexed tokenId,
        address indexed verifier,
        bytes32 evalTranscriptDigest,
        uint16 lowerCiGainBps
    );
    event ImprovementVerified(
        uint256 indexed tokenId,
        bytes32 evalTranscriptDigest,
        uint8 quorumApprovals,
        uint16 lowerCiGainBps
    );
    event ImprovementRejected(uint256 indexed tokenId, uint256 computeFeePaidWei, uint256 refundedBondWei);
    event CanaryOrPrivacySlashed(
        uint256 indexed tokenId,
        address indexed contributor,
        bytes32 contributorPqKeyHash,
        uint256 burnedWei,
        uint256 verifierPoolWei,
        bytes32 proofDigest
    );
    event MountRoyaltyPaid(uint256 indexed tokenId, address indexed payer, address indexed receiver, uint256 royaltyWei);
    event Claimed(address indexed account, uint256 amountWei, bool isRoyalty);

    // ============ Modifiers ============

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancy == _LOCKED) revert Reentrancy();
        _reentrancy = _LOCKED;
        _;
        _reentrancy = _UNLOCKED;
    }

    // ============ Constructor ============

    constructor(
        address _admin,
        IMlDsa65Verifier _mlDsaVerifier,
        uint256 _minSubmissionBondWei,
        uint256 _verificationComputeFeeWei,
        uint16 _minGainBps,
        uint8 _quorumM
    ) {
        if (_admin == address(0) || address(_mlDsaVerifier) == address(0)) revert ZeroAddress();
        admin = _admin;
        mlDsaVerifier = _mlDsaVerifier;
        minSubmissionBondWei = _minSubmissionBondWei;
        verificationComputeFeeWei = _verificationComputeFeeWei;
        minGainBps = _minGainBps;
        quorumM = _quorumM == 0 ? 2 : _quorumM;
    }

    // ============ Admin & Verifier Management ============

    function setEpochGovernor(address _epochGovernor) external onlyAdmin {
        if (_epochGovernor == address(0)) revert ZeroAddress();
        epochGovernor = _epochGovernor;
    }

    function registerVerifier(address verifier, bytes32 pqKeyHash) external payable onlyAdmin {
        if (verifier == address(0)) revert ZeroAddress();
        if (pqKeyHash == bytes32(0)) revert ZeroDigest();
        verifiers[verifier] = VerifierInfo({
            active: true,
            slashed: false,
            pqKeyHash: pqKeyHash,
            stakeWei: msg.value,
            attestationsCount: 0
        });
        pqKeyToVerifier[pqKeyHash] = verifier;
        emit VerifierRegistered(verifier, pqKeyHash, msg.value);
    }

    /// @notice Slash a VRF verifier caught submitting outlier/dishonest attestations.
    function slashOutlierVerifier(address verifier) external onlyAdmin nonReentrant {
        VerifierInfo storage v = verifiers[verifier];
        if (!v.active) revert VerifierNotActive(verifier);
        v.active = false;
        v.slashed = true;
        uint256 stake = v.stakeWei;
        v.stakeWei = 0;

        if (stake > 0) {
            uint256 burnShare = stake / 2;
            uint256 poolShare = stake - burnShare;
            totalBurnedWei += burnShare;
            verifierFeePoolWei += poolShare;
            (bool ok, ) = payable(BURN_ADDRESS).call{value: burnShare}("");
            if (!ok) revert TransferFailed();
        }
        emit VerifierSlashed(verifier, stake);
    }

    /// @notice Check if a verifier address and ML-DSA-65 public key are currently active and unslashed.
    function isActiveVerifierKey(bytes calldata publicKey) external view returns (bool, address) {
        bytes32 pkHash = mlDsaVerifier.publicKeyHash(publicKey);
        address vAddr = pqKeyToVerifier[pkHash];
        if (vAddr == address(0)) return (false, address(0));
        VerifierInfo storage v = verifiers[vAddr];
        return (v.active && !v.slashed && v.pqKeyHash == pkHash, vAddr);
    }

    // ============ Tier 1: Bonded Submission + First-to-Commit Sybil Guard ============

    function submitImprovement(
        AssetKind kind,
        bytes32 contentDigest,
        bytes32 blake3Digest,
        bytes32 parentCheckpointDigest,
        bytes32 contributorPqKeyHash,
        address royaltyReceiver,
        uint16 royaltyBps,
        string calldata metadataUri
    ) external payable returns (uint256 tokenId) {
        if (bannedContributors[msg.sender] || bannedPqKeys[contributorPqKeyHash]) {
            revert ContributorBanned(msg.sender, contributorPqKeyHash);
        }
        if (contentDigest == bytes32(0) || blake3Digest == bytes32(0) || parentCheckpointDigest == bytes32(0) || contributorPqKeyHash == bytes32(0)) {
            revert ZeroDigest();
        }
        if (msg.value < minSubmissionBondWei) {
            revert InsufficientBond(msg.value, minSubmissionBondWei);
        }
        if (royaltyBps > MAX_ROYALTY_BPS) {
            revert RoyaltyTooHigh(royaltyBps, MAX_ROYALTY_BPS);
        }
        // First-to-commit Sybil deduplication
        uint256 existingId = contentDigestToTokenId[contentDigest];
        if (existingId != 0) {
            revert DuplicateContentDigest(contentDigest, existingId);
        }

        tokenId = nextTokenId++;
        address receiver = royaltyReceiver == address(0) ? msg.sender : royaltyReceiver;

        contentDigestToTokenId[contentDigest] = tokenId;
        contentDigestCommittedAt[contentDigest] = uint64(block.timestamp);

        _assets[tokenId] = ImprovementAsset({
            tokenId: tokenId,
            kind: kind,
            status: AssetStatus.PendingVerification,
            contributor: msg.sender,
            contributorPqKeyHash: contributorPqKeyHash,
            contentDigest: contentDigest,
            blake3Digest: blake3Digest,
            parentCheckpointDigest: parentCheckpointDigest,
            committedAt: uint64(block.timestamp),
            bondWei: msg.value,
            royaltyReceiver: receiver,
            royaltyBps: royaltyBps,
            metadataUri: metadataUri,
            evalTranscriptDigest: bytes32(0),
            lowerCiGainBps: 0,
            maxDomainRegressionBps: 0,
            contaminationBps: 0,
            quorumApprovals: 0,
            gate12Passed: false
        });

        // Mint ERC-721 provenance NFT to contributor
        _owners[tokenId] = msg.sender;
        _balances[msg.sender] += 1;
        emit Transfer(address(0), msg.sender, tokenId);

        emit ImprovementSubmitted(tokenId, kind, msg.sender, contentDigest, blake3Digest, msg.value);
    }

    // ============ Tier 2: M-of-N VRF Verifier Quorum Attestation (ML-DSA-65) ============

    /// @notice Compute the domain-separated digest signed by VRF verifiers for an asset attestation.
    function computeAttestationDigest(
        uint256 tokenId,
        bytes32 evalTranscriptDigest,
        bool gate12Passed,
        uint16 contaminationBps,
        uint16 maxDomainRegressionBps,
        uint16 lowerCiGainBps,
        uint16 routedExpertsTouched
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "HIP-0312:ATTESTATION:v1",
                block.chainid,
                address(this),
                tokenId,
                evalTranscriptDigest,
                gate12Passed,
                contaminationBps,
                maxDomainRegressionBps,
                lowerCiGainBps,
                routedExpertsTouched
            )
        );
    }

    /// @notice Submit a NIST FIPS 204 ML-DSA-65 signed verifier attestation over a submitted asset.
    /// @dev Enforces Chamber 3 invariants fail-closed and mints a soulbound `VerifierAttestationReceipt`.
    function submitVerifierAttestation(
        uint256 tokenId,
        bytes32 evalTranscriptDigest,
        bool gate12Passed,
        uint16 contaminationBps,
        uint16 maxDomainRegressionBps,
        uint16 lowerCiGainBps,
        uint16 routedExpertsTouched,
        bytes calldata verifierPublicKey,
        bytes calldata mlDsaSignature
    ) external returns (uint256 receiptId) {
        ImprovementAsset storage asset = _assets[tokenId];
        if (asset.tokenId == 0) revert TokenNotFound(tokenId);
        if (asset.status != AssetStatus.PendingVerification) {
            revert InvalidTokenStatus(tokenId, asset.status);
        }
        if (evalTranscriptDigest == bytes32(0)) revert ZeroDigest();

        bytes32 pkHash = mlDsaVerifier.publicKeyHash(verifierPublicKey);
        address verifier = pqKeyToVerifier[pkHash];
        VerifierInfo storage v = verifiers[verifier];
        if (verifier == address(0) || !v.active || v.slashed) {
            revert VerifierNotActive(verifier);
        }
        if (hasVerifierAttested[tokenId][verifier]) {
            revert DuplicateVerifierAttestation(tokenId, verifier);
        }

        bytes32 digest = computeAttestationDigest(
            tokenId,
            evalTranscriptDigest,
            gate12Passed,
            contaminationBps,
            maxDomainRegressionBps,
            lowerCiGainBps,
            routedExpertsTouched
        );
        if (!mlDsaVerifier.verifyDigest(verifierPublicKey, digest, mlDsaSignature)) {
            revert InvalidMlDsa65Signature();
        }

        // Enforce Chamber 3 constitutional verification thresholds fail-closed
        if (!gate12Passed) revert ConstitutionalAttestationFailure("gate12Passed=false");
        if (contaminationBps > CONSTITUTIONAL_CONTAMINATION_CAP_BPS) {
            revert ConstitutionalAttestationFailure("contaminationBps>0");
        }
        if (maxDomainRegressionBps > CONSTITUTIONAL_MAX_DOMAIN_REGRESSION_BPS) {
            revert ConstitutionalAttestationFailure("maxDomainRegressionBps>200");
        }
        if (lowerCiGainBps < minGainBps) {
            revert ConstitutionalAttestationFailure("lowerCiGainBps<minGainBps");
        }
        if (routedExpertsTouched != 0) {
            revert ConstitutionalAttestationFailure("routedExpertsTouched!=0");
        }

        hasVerifierAttested[tokenId][verifier] = true;
        v.attestationsCount += 1;

        // Issue strictly soulbound VerifierAttestationReceipt
        receiptId = nextReceiptId++;
        attestationReceipts[receiptId] = VerifierAttestationReceipt({
            receiptId: receiptId,
            tokenId: tokenId,
            verifier: verifier,
            verifierPqKeyHash: pkHash,
            evalTranscriptDigest: evalTranscriptDigest,
            attestedAt: uint64(block.timestamp),
            gate12Passed: gate12Passed,
            contaminationBps: contaminationBps,
            maxDomainRegressionBps: maxDomainRegressionBps,
            lowerCiGainBps: lowerCiGainBps,
            routedExpertsTouched: routedExpertsTouched
        });
        _verifierReceiptIds[verifier].push(receiptId);

        emit VerifierAttestationIssued(receiptId, tokenId, verifier, evalTranscriptDigest, lowerCiGainBps);

        uint8 approvals = transcriptApprovalCount[tokenId][evalTranscriptDigest] + 1;
        transcriptApprovalCount[tokenId][evalTranscriptDigest] = approvals;

        if (approvals >= quorumM) {
            asset.status = AssetStatus.Verified;
            asset.evalTranscriptDigest = evalTranscriptDigest;
            asset.lowerCiGainBps = lowerCiGainBps;
            asset.maxDomainRegressionBps = maxDomainRegressionBps;
            asset.contaminationBps = contaminationBps;
            asset.quorumApprovals = approvals;
            asset.gate12Passed = true;

            // Refund contributor bond into pull-payment claimable balance on verified pass
            uint256 bond = asset.bondWei;
            asset.bondWei = 0;
            if (bond > 0) {
                claimableRefunds[asset.contributor] += bond;
            }

            emit ImprovementVerified(tokenId, evalTranscriptDigest, approvals, lowerCiGainBps);
        }
    }

    /// @notice Soulbound `VerifierAttestationReceipt` cannot be transferred; ALWAYS reverts.
    function transferAttestationReceipt(uint256, address) external pure {
        revert SoulboundReceiptNonTransferable();
    }

    // ============ Anti-Cheat: Canary Trap / Privacy Leak Instant Full Slash ============

    /// @notice Compute the domain-separated digest signed for a canary-trap or privacy-leak slash report.
    function computeCanarySlashDigest(uint256 tokenId, bytes32 proofDigest) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("HIP-0312:CANARY-PRIVACY-SLASH:v1", block.chainid, address(this), tokenId, proofDigest)
        );
    }

    /// @notice Instant 100% bond slash (50% burn / 50% verifier fee pool) + permanent contributor & PQ key ban.
    function reportCanaryOrPrivacyViolation(
        uint256 tokenId,
        bytes32 proofDigest,
        bytes calldata verifierPublicKey,
        bytes calldata mlDsaSignature
    ) external nonReentrant {
        ImprovementAsset storage asset = _assets[tokenId];
        if (asset.tokenId == 0) revert TokenNotFound(tokenId);
        if (asset.status == AssetStatus.Slashed) revert InvalidTokenStatus(tokenId, asset.status);
        if (proofDigest == bytes32(0)) revert ZeroDigest();

        bytes32 pkHash = mlDsaVerifier.publicKeyHash(verifierPublicKey);
        address verifier = pqKeyToVerifier[pkHash];
        VerifierInfo storage v = verifiers[verifier];
        if (verifier == address(0) || !v.active || v.slashed) revert VerifierNotActive(verifier);

        bytes32 digest = computeCanarySlashDigest(tokenId, proofDigest);
        if (!mlDsaVerifier.verifyDigest(verifierPublicKey, digest, mlDsaSignature)) {
            revert InvalidMlDsa65Signature();
        }

        asset.status = AssetStatus.Slashed;
        bannedContributors[asset.contributor] = true;
        bannedPqKeys[asset.contributorPqKeyHash] = true;

        uint256 bond = asset.bondWei;
        asset.bondWei = 0;

        uint256 burnShare = bond / 2;
        uint256 poolShare = bond - burnShare;

        if (burnShare > 0) {
            totalBurnedWei += burnShare;
            (bool ok, ) = payable(BURN_ADDRESS).call{value: burnShare}("");
            if (!ok) revert TransferFailed();
        }
        if (poolShare > 0) {
            verifierFeePoolWei += poolShare;
        }

        emit CanaryOrPrivacySlashed(
            tokenId,
            asset.contributor,
            asset.contributorPqKeyHash,
            burnShare,
            poolShare,
            proofDigest
        );
    }

    /// @notice Finalize a non-malicious rejected submission: deduct compute fee to verifier pool, refund remainder.
    function finalizeRejectedSubmission(uint256 tokenId) external onlyAdmin {
        ImprovementAsset storage asset = _assets[tokenId];
        if (asset.tokenId == 0) revert TokenNotFound(tokenId);
        if (asset.status != AssetStatus.PendingVerification) {
            revert InvalidTokenStatus(tokenId, asset.status);
        }

        asset.status = AssetStatus.Rejected;
        uint256 bond = asset.bondWei;
        asset.bondWei = 0;

        uint256 computeFee = bond < verificationComputeFeeWei ? bond : verificationComputeFeeWei;
        uint256 refund = bond - computeFee;

        if (computeFee > 0) {
            verifierFeePoolWei += computeFee;
        }
        if (refund > 0) {
            claimableRefunds[asset.contributor] += refund;
        }

        emit ImprovementRejected(tokenId, computeFee, refund);
    }

    // ============ ERC-2981 Perpetual Royalties & Pull Withdrawals ============

    /// @notice ERC-2981 royalty lookup.
    function royaltyInfo(
        uint256 tokenId,
        uint256 salePrice
    ) external view returns (address receiver, uint256 royaltyAmount) {
        ImprovementAsset storage asset = _assets[tokenId];
        if (asset.tokenId == 0) revert TokenNotFound(tokenId);
        receiver = asset.royaltyReceiver;
        royaltyAmount = (salePrice * asset.royaltyBps) / BPS;
    }

    /// @notice Route inference or `.plebank` mount royalty fee to a verified NFT's royalty receiver.
    function payMountRoyalty(uint256 tokenId) external payable {
        ImprovementAsset storage asset = _assets[tokenId];
        if (asset.tokenId == 0) revert TokenNotFound(tokenId);
        if (asset.status != AssetStatus.Verified) revert InvalidTokenStatus(tokenId, asset.status);

        uint256 royaltyAmount = (msg.value * asset.royaltyBps) / BPS;
        uint256 protocolRemainder = msg.value - royaltyAmount;

        if (royaltyAmount > 0) {
            claimableRoyalties[asset.royaltyReceiver] += royaltyAmount;
        }
        if (protocolRemainder > 0) {
            verifierFeePoolWei += protocolRemainder;
        }

        emit MountRoyaltyPaid(tokenId, msg.sender, asset.royaltyReceiver, royaltyAmount);
    }

    function claimRoyalties() external nonReentrant {
        uint256 amount = claimableRoyalties[msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimableRoyalties[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Claimed(msg.sender, amount, true);
    }

    function claimBondRefund() external nonReentrant {
        uint256 amount = claimableRefunds[msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimableRefunds[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Claimed(msg.sender, amount, false);
    }

    // ============ ERC-1155 Mount / Replay License Editions ============

    /// @notice Mint ERC-1155 license editions for a verified `RftDiscovery` or `PleBank` NFT.
    function mintLicenseEdition(uint256 tokenId, address to, uint256 amount) external {
        if (to == address(0)) revert ZeroAddress();
        ImprovementAsset storage asset = _assets[tokenId];
        if (asset.tokenId == 0) revert TokenNotFound(tokenId);
        if (_owners[tokenId] != msg.sender) revert NotTokenOwnerOrApproved();
        if (asset.status != AssetStatus.Verified) revert InvalidTokenStatus(tokenId, asset.status);
        if (asset.kind != AssetKind.RftDiscovery && asset.kind != AssetKind.PleBank) {
            revert LicenseNotAllowedForAssetKind();
        }

        _licenseBalances[tokenId][to] += amount;
        emit TransferSingle(msg.sender, address(0), to, tokenId, amount);
    }

    function balanceOf(address account, uint256 id) external view returns (uint256) {
        if (account == address(0)) revert ZeroAddress();
        return _licenseBalances[id][account];
    }

    function balanceOfBatch(
        address[] calldata accounts,
        uint256[] calldata ids
    ) external view returns (uint256[] memory batchBalances) {
        if (accounts.length != ids.length) revert ArrayLengthMismatch();
        batchBalances = new uint256[](accounts.length);
        for (uint256 i = 0; i < accounts.length; ++i) {
            batchBalances[i] = _licenseBalances[ids[i]][accounts[i]];
        }
    }

    function safeTransferFrom(
        address from,
        address to,
        uint256 id,
        uint256 value,
        bytes calldata
    ) external {
        if (to == address(0)) revert ZeroAddress();
        if (from != msg.sender && !_operatorApprovals[from][msg.sender]) {
            revert NotTokenOwnerOrApproved();
        }
        uint256 bal = _licenseBalances[id][from];
        if (bal < value) revert InsufficientLicenseBalance(bal, value);
        unchecked {
            _licenseBalances[id][from] = bal - value;
        }
        _licenseBalances[id][to] += value;
        emit TransferSingle(msg.sender, from, to, id, value);
    }

    // ============ ERC-721 Standard Interface ============

    function ownerOf(uint256 tokenId) public view returns (address owner) {
        owner = _owners[tokenId];
        if (owner == address(0)) revert TokenNotFound(tokenId);
    }

    function balanceOf(address owner) external view returns (uint256) {
        if (owner == address(0)) revert ZeroAddress();
        return _balances[owner];
    }

    function tokenURI(uint256 tokenId) external view returns (string memory) {
        if (_owners[tokenId] == address(0)) revert TokenNotFound(tokenId);
        return _assets[tokenId].metadataUri;
    }

    function approve(address to, uint256 tokenId) external {
        address owner = ownerOf(tokenId);
        if (msg.sender != owner && !_operatorApprovals[owner][msg.sender]) {
            revert NotTokenOwnerOrApproved();
        }
        _tokenApprovals[tokenId] = to;
        emit Approval(owner, to, tokenId);
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        if (_owners[tokenId] == address(0)) revert TokenNotFound(tokenId);
        return _tokenApprovals[tokenId];
    }

    function setApprovalForAll(address operator, bool approved) external {
        _operatorApprovals[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    function isApprovedForAll(address owner, address operator) external view returns (bool) {
        return _operatorApprovals[owner][operator];
    }

    function transferFrom(address from, address to, uint256 tokenId) public {
        if (to == address(0)) revert ZeroAddress();
        address owner = ownerOf(tokenId);
        if (owner != from) revert NotTokenOwnerOrApproved();
        if (
            msg.sender != owner &&
            _tokenApprovals[tokenId] != msg.sender &&
            !_operatorApprovals[owner][msg.sender]
        ) {
            revert NotTokenOwnerOrApproved();
        }

        delete _tokenApprovals[tokenId];
        unchecked {
            _balances[from] -= 1;
            _balances[to] += 1;
        }
        _owners[tokenId] = to;
        emit Transfer(from, to, tokenId);
    }

    function safeTransferFrom(address from, address to, uint256 tokenId) external {
        transferFrom(from, to, tokenId);
    }

    function safeTransferFrom(address from, address to, uint256 tokenId, bytes calldata) external {
        transferFrom(from, to, tokenId);
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return
            interfaceId == _INTERFACE_ID_ERC165 ||
            interfaceId == _INTERFACE_ID_ERC721 ||
            interfaceId == _INTERFACE_ID_ERC721_METADATA ||
            interfaceId == _INTERFACE_ID_ERC1155 ||
            interfaceId == _INTERFACE_ID_ERC2981;
    }

    // ============ Read Helpers for ZenEpochGovernor ============

    function getAsset(uint256 tokenId) external view returns (ImprovementAsset memory) {
        if (_assets[tokenId].tokenId == 0) revert TokenNotFound(tokenId);
        return _assets[tokenId];
    }

    function isVerifiedAsset(uint256 tokenId) external view returns (bool) {
        return _assets[tokenId].tokenId != 0 && _assets[tokenId].status == AssetStatus.Verified;
    }

    function getVerifierReceiptIds(address verifier) external view returns (uint256[] memory) {
        return _verifierReceiptIds[verifier];
    }
}
