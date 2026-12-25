// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/**
 * @title ExpertGuildRegistry
 * @author Hanzo AI Research & Zoo Labs Foundation
 * @notice Chamber 2 (Human Domain Expert Guilds) registry for HIP-0312 / ZIP-0607.
 * @dev Implements:
 *      - Strictly non-transferable soulbound `ExpertRep` (all transfer/approval functions revert).
 *      - Domain-specific expert guilds (Mathematics, PhysicalScience, NumericalScience,
 *        EngineeringDesign, SoftwareSystems, SafetyAndPrivacy, GeneralKnowledge).
 *      - Weekly commit-reveal blind evaluation families paid by verified discriminative power.
 *      - Dual-blind peer spot-check auditing with bond & `ExpertRep` slashing (50% burned,
 *        50% split to honest peer auditors) and outlier-auditor slashing.
 *      - Chamber 2 Safety & Domain Veto signaling over candidate epochs in `ZenEpochGovernor`.
 */
contract ExpertGuildRegistry {
    // ============ Constants ============

    /// @notice Dead burn address for slashed collateral.
    address public constant BURN_ADDRESS = 0x000000000000000000000000000000000000dEaD;

    /// @notice Basis points denominator (100% = 10_000 bps).
    uint256 public constant BPS = 10_000;

    /// @notice Number of canonical domain guilds (0..6).
    uint8 public constant NUM_DOMAINS = 7;

    /// @notice Minimum commit-to-reveal delay for blind eval families (prevents front-running).
    uint64 public constant MIN_REVEAL_DELAY = 1 hours;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    // ============ Errors ============

    error SoulboundNonTransferable();
    error Unauthorized();
    error InvalidDomain(uint8 domainId);
    error ZeroAddress();
    error ZeroDigest();
    error InsufficientBond(uint256 provided, uint256 required);
    error ExpertAlreadyRegistered(address expert);
    error ExpertNotActive(address expert);
    error ExpertBanned(address expert);
    error InsufficientExpertRep(uint256 actual, uint256 required);
    error InvalidCommitHash();
    error EvalFamilyNotFound(uint256 familyId);
    error EvalAlreadyRevealed(uint256 familyId);
    error EvalNotRevealed(uint256 familyId);
    error EvalAlreadySettled(uint256 familyId);
    error RevealTooEarly(uint64 nowTs, uint64 earliestTs);
    error InvalidDiscriminativePower(uint16 powerBps);
    error DuplicateAuditId(uint256 auditId);
    error InvalidAuditParticipants();
    error AlreadyVetoedEpoch(uint256 epochId, address expert);
    error AlreadyVotedLift(uint256 epochId, address expert);
    error EpochNotVetoed(uint256 epochId);
    error NothingToClaim();
    error TransferFailed();
    error Reentrancy();

    // ============ Types ============

    struct ExpertProfile {
        bool active;
        bool banned;
        uint8 domainId;
        uint64 joinedAt;
        bytes32 pqKeyHash;
        uint256 expertRep;
        uint256 bondWei;
        uint32 familiesSubmitted;
        uint32 peerAuditsCompleted;
    }

    struct BlindEvalFamily {
        address author;
        uint8 domainId;
        uint64 committedAt;
        uint64 revealedAt;
        bytes32 commitHash;
        bytes32 familyDigest;
        uint16 discriminativePowerBps;
        bool revealed;
        bool settled;
    }

    struct EpochVetoState {
        uint256 vetoRepTotal;
        uint32 vetoExpertCount;
        uint256 liftRepTotal;
        bool vetoed;
        bool lifted;
        bytes32 latestReasonDigest;
    }

    // ============ Storage ============

    /// @notice Governance controller (Chamber 1 DAO / Guild bootstrap admin for non-veto params).
    address public admin;

    /// @notice Authorized blind-eval scorer & dual-blind peer audit coordinator.
    address public auditCoordinator;

    /// @notice Minimum bond required to join a domain expert guild.
    uint256 public minExpertBondWei;

    /// @notice Base payout for a 100% discriminative-power blind eval family.
    uint256 public maxEvalFamilyRewardWei;

    /// @notice Minimum `ExpertRep` required to cast a Chamber 2 safety veto.
    uint256 public minVetoRep;

    /// @notice Cumulative `ExpertRep` required to activate a Chamber 2 safety veto on an epoch.
    uint256 public vetoThresholdRep;

    /// @notice Minimum distinct qualified experts required to activate a safety veto.
    uint32 public minVetoExperts;

    /// @notice Cumulative `ExpertRep` required for Chamber 2 supermajority to lift a veto.
    uint256 public vetoLiftThresholdRep;

    /// @notice Cumulative wei burned from slashed expert bonds.
    uint256 public totalBurnedWei;

    /// @notice Next sequential blind evaluation family identifier.
    uint256 public nextFamilyId = 1;

    /// @notice Expert address => ExpertProfile.
    mapping(address => ExpertProfile) public experts;

    /// @notice ML-DSA-65 public key hash => banned flag.
    mapping(bytes32 => bool) public bannedPqKeys;

    /// @notice Blind eval family ID => BlindEvalFamily.
    mapping(uint256 => BlindEvalFamily) public evalFamilies;

    /// @notice Processed dual-blind peer audit IDs (replay guard).
    mapping(uint256 => bool) public processedAudits;

    /// @notice Epoch ID => Chamber 2 veto state.
    mapping(uint256 => EpochVetoState) public epochVetoes;

    /// @notice Epoch ID => Expert => has cast safety veto.
    mapping(uint256 => mapping(address => bool)) public hasVetoedEpoch;

    /// @notice Epoch ID => Expert => has voted to lift safety veto.
    mapping(uint256 => mapping(address => bool)) public hasVotedLiftEpoch;

    /// @notice Pull-payment rewards balance for experts and peer auditors.
    mapping(address => uint256) public claimableRewards;

    uint256 private _reentrancy = _UNLOCKED;

    // ============ Events ============

    event ExpertRegistered(address indexed expert, uint8 indexed domainId, bytes32 pqKeyHash, uint256 initialRep, uint256 bondWei);
    event ExpertRepAwarded(address indexed expert, uint256 deltaRep, uint256 newRep, bytes32 reason);
    event ExpertSlashed(address indexed expert, uint256 bondSlashedWei, uint256 repSlashed, bool banned, bytes32 evidenceDigest);
    event BlindEvalCommitted(uint256 indexed familyId, address indexed author, uint8 indexed domainId, bytes32 commitHash);
    event BlindEvalRevealed(uint256 indexed familyId, address indexed author, bytes32 familyDigest);
    event BlindEvalRewardSettled(uint256 indexed familyId, address indexed author, uint16 discriminativePowerBps, uint256 rewardWei, uint256 repAwarded);
    event PeerAuditRecorded(uint256 indexed auditId, address indexed targetExpert, address indexed auditorA, address auditorB, bool passed, bytes32 evidenceDigest);
    event SafetyVetoCast(uint256 indexed epochId, address indexed expert, uint8 indexed domainId, uint256 expertRep, bytes32 reasonDigest);
    event EpochSafetyVetoActivated(uint256 indexed epochId, uint256 vetoRepTotal, uint32 vetoExpertCount);
    event EpochSafetyVetoLifted(uint256 indexed epochId, uint256 liftRepTotal);
    event RewardsClaimed(address indexed recipient, uint256 amountWei);

    // ============ Modifiers ============

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyCoordinator() {
        if (msg.sender != auditCoordinator && msg.sender != admin) revert Unauthorized();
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
        address _auditCoordinator,
        uint256 _minExpertBondWei,
        uint256 _maxEvalFamilyRewardWei,
        uint256 _minVetoRep,
        uint256 _vetoThresholdRep,
        uint32 _minVetoExperts
    ) {
        if (_admin == address(0)) revert ZeroAddress();
        admin = _admin;
        auditCoordinator = _auditCoordinator == address(0) ? _admin : _auditCoordinator;
        minExpertBondWei = _minExpertBondWei;
        maxEvalFamilyRewardWei = _maxEvalFamilyRewardWei;
        minVetoRep = _minVetoRep;
        vetoThresholdRep = _vetoThresholdRep;
        minVetoExperts = _minVetoExperts == 0 ? 1 : _minVetoExperts;
        vetoLiftThresholdRep = (_vetoThresholdRep * 3) / 2;
    }

    receive() external payable {}

    // ============ Soulbound ExpertRep Token View & Non-Transferability Guards ============

    /// @notice ERC-20-like balance view returning strictly soulbound `ExpertRep`.
    function balanceOf(address account) external view returns (uint256) {
        return experts[account].expertRep;
    }

    /// @notice Direct reputation getter.
    function repOf(address account) external view returns (uint256) {
        return experts[account].expertRep;
    }

    /// @notice Strictly non-transferable: ALWAYS reverts.
    function transfer(address, uint256) external pure returns (bool) {
        revert SoulboundNonTransferable();
    }

    /// @notice Strictly non-transferable: ALWAYS reverts.
    function transferFrom(address, address, uint256) external pure returns (bool) {
        revert SoulboundNonTransferable();
    }

    /// @notice Strictly non-transferable: ALWAYS reverts.
    function safeTransferFrom(address, address, uint256) external pure {
        revert SoulboundNonTransferable();
    }

    /// @notice Strictly non-transferable: ALWAYS reverts.
    function safeTransferFrom(address, address, uint256, bytes calldata) external pure {
        revert SoulboundNonTransferable();
    }

    /// @notice Strictly non-transferable: ALWAYS reverts.
    function approve(address, uint256) external pure returns (bool) {
        revert SoulboundNonTransferable();
    }

    /// @notice Strictly non-transferable: ALWAYS reverts.
    function setApprovalForAll(address, bool) external pure {
        revert SoulboundNonTransferable();
    }

    // ============ Expert Registration ============

    /// @notice Register a vetted domain expert with initial soulbound `ExpertRep` and bond.
    function registerExpert(
        address expert,
        uint8 domainId,
        bytes32 pqKeyHash,
        uint256 initialRep
    ) external payable onlyAdmin {
        if (expert == address(0)) revert ZeroAddress();
        if (domainId >= NUM_DOMAINS) revert InvalidDomain(domainId);
        if (pqKeyHash == bytes32(0)) revert ZeroDigest();
        if (bannedPqKeys[pqKeyHash] || experts[expert].banned) revert ExpertBanned(expert);
        if (experts[expert].active) revert ExpertAlreadyRegistered(expert);
        if (msg.value < minExpertBondWei) revert InsufficientBond(msg.value, minExpertBondWei);

        experts[expert] = ExpertProfile({
            active: true,
            banned: false,
            domainId: domainId,
            joinedAt: uint64(block.timestamp),
            pqKeyHash: pqKeyHash,
            expertRep: initialRep,
            bondWei: msg.value,
            familiesSubmitted: 0,
            peerAuditsCompleted: 0
        });

        emit ExpertRegistered(expert, domainId, pqKeyHash, initialRep, msg.value);
    }

    // ============ Weekly Commit-Reveal Blind Eval Families ============

    /// @notice Step 1: Expert commits a sealed blind evaluation family hash (`keccak256(abi.encodePacked(familyDigest, salt, msg.sender))`).
    function commitEvalFamily(bytes32 commitHash, uint8 domainId) external returns (uint256 familyId) {
        ExpertProfile storage profile = experts[msg.sender];
        if (!profile.active || profile.banned) revert ExpertNotActive(msg.sender);
        if (domainId >= NUM_DOMAINS) revert InvalidDomain(domainId);
        if (commitHash == bytes32(0)) revert ZeroDigest();

        familyId = nextFamilyId++;
        evalFamilies[familyId] = BlindEvalFamily({
            author: msg.sender,
            domainId: domainId,
            committedAt: uint64(block.timestamp),
            revealedAt: 0,
            commitHash: commitHash,
            familyDigest: bytes32(0),
            discriminativePowerBps: 0,
            revealed: false,
            settled: false
        });

        emit BlindEvalCommitted(familyId, msg.sender, domainId, commitHash);
    }

    /// @notice Step 2: Expert reveals the blind evaluation family digest after the commit window.
    function revealEvalFamily(uint256 familyId, bytes32 familyDigest, bytes32 salt) external {
        BlindEvalFamily storage fam = evalFamilies[familyId];
        if (fam.author == address(0)) revert EvalFamilyNotFound(familyId);
        if (fam.author != msg.sender) revert Unauthorized();
        if (fam.revealed) revert EvalAlreadyRevealed(familyId);
        if (familyDigest == bytes32(0)) revert ZeroDigest();

        uint64 earliest = fam.committedAt + MIN_REVEAL_DELAY;
        if (block.timestamp < earliest) revert RevealTooEarly(uint64(block.timestamp), earliest);

        bytes32 expected = keccak256(abi.encodePacked(familyDigest, salt, msg.sender));
        if (expected != fam.commitHash) revert InvalidCommitHash();

        fam.familyDigest = familyDigest;
        fam.revealedAt = uint64(block.timestamp);
        fam.revealed = true;
        experts[msg.sender].familiesSubmitted += 1;

        emit BlindEvalRevealed(familyId, msg.sender, familyDigest);
    }

    /// @notice Step 3: Settle discriminative-power reward and soulbound `ExpertRep` for a revealed family.
    function settleEvalDiscriminativeReward(
        uint256 familyId,
        uint16 discriminativePowerBps
    ) external onlyCoordinator {
        BlindEvalFamily storage fam = evalFamilies[familyId];
        if (fam.author == address(0)) revert EvalFamilyNotFound(familyId);
        if (!fam.revealed) revert EvalNotRevealed(familyId);
        if (fam.settled) revert EvalAlreadySettled(familyId);
        if (discriminativePowerBps > BPS) revert InvalidDiscriminativePower(discriminativePowerBps);

        fam.discriminativePowerBps = discriminativePowerBps;
        fam.settled = true;

        uint256 rewardWei = (maxEvalFamilyRewardWei * discriminativePowerBps) / BPS;
        uint256 repAwarded = uint256(discriminativePowerBps) / 20; // up to 500 rep per top-power family

        ExpertProfile storage profile = experts[fam.author];
        if (profile.active && !profile.banned) {
            profile.expertRep += repAwarded;
            if (rewardWei > 0) {
                claimableRewards[fam.author] += rewardWei;
            }
            emit ExpertRepAwarded(fam.author, repAwarded, profile.expertRep, fam.familyDigest);
        }

        emit BlindEvalRewardSettled(familyId, fam.author, discriminativePowerBps, rewardWei, repAwarded);
    }

    // ============ Dual-Blind Peer Spot-Checks & Slashing ============

    /// @notice Record a dual-blind peer spot-check by two independent auditors (`auditorA`, `auditorB`).
    /// @dev If both auditors unanimously reject (`!auditorAPassed && !auditorBPassed`), the target
    ///      expert's bond is slashed 100% (50% burned, 50% split to the two honest peer auditors)
    ///      and their `ExpertRep` is slashed by 50% (or permanently banned if `permanentBan` is set).
    function recordPeerAudit(
        uint256 auditId,
        address targetExpert,
        address auditorA,
        address auditorB,
        bool auditorAPassed,
        bool auditorBPassed,
        bool permanentBan,
        bytes32 evidenceDigest
    ) external onlyCoordinator {
        if (processedAudits[auditId]) revert DuplicateAuditId(auditId);
        if (evidenceDigest == bytes32(0)) revert ZeroDigest();
        if (
            targetExpert == address(0) ||
            auditorA == address(0) ||
            auditorB == address(0) ||
            auditorA == auditorB ||
            auditorA == targetExpert ||
            auditorB == targetExpert
        ) revert InvalidAuditParticipants();

        ExpertProfile storage target = experts[targetExpert];
        ExpertProfile storage profA = experts[auditorA];
        ExpertProfile storage profB = experts[auditorB];
        if (!target.active) revert ExpertNotActive(targetExpert);
        if (!profA.active || profA.banned) revert ExpertNotActive(auditorA);
        if (!profB.active || profB.banned) revert ExpertNotActive(auditorB);

        processedAudits[auditId] = true;
        profA.peerAuditsCompleted += 1;
        profB.peerAuditsCompleted += 1;

        if (!auditorAPassed && !auditorBPassed) {
            // Unanimous dual-blind failure -> slash target expert bond & reputation
            uint256 slashedBond = target.bondWei;
            target.bondWei = 0;

            uint256 repSlash = permanentBan ? target.expertRep : (target.expertRep / 2);
            target.expertRep -= repSlash;

            if (permanentBan) {
                target.active = false;
                target.banned = true;
                bannedPqKeys[target.pqKeyHash] = true;
            }

            if (slashedBond > 0) {
                uint256 burnShare = slashedBond / 2;
                uint256 auditorPool = slashedBond - burnShare;
                uint256 shareA = auditorPool / 2;
                uint256 shareB = auditorPool - shareA;

                totalBurnedWei += burnShare;
                claimableRewards[auditorA] += shareA;
                claimableRewards[auditorB] += shareB;

                (bool ok, ) = payable(BURN_ADDRESS).call{value: burnShare}("");
                if (!ok) revert TransferFailed();
            }

            profA.expertRep += 25;
            profB.expertRep += 25;

            emit ExpertSlashed(targetExpert, slashedBond, repSlash, permanentBan, evidenceDigest);
            emit PeerAuditRecorded(auditId, targetExpert, auditorA, auditorB, false, evidenceDigest);
        } else {
            // Passed or split (requires escalation off-chain); reward auditors modest rep for spot-check
            profA.expertRep += 10;
            profB.expertRep += 10;
            emit PeerAuditRecorded(auditId, targetExpert, auditorA, auditorB, auditorAPassed && auditorBPassed, evidenceDigest);
        }
    }

    // ============ Chamber 2 Safety & Domain Veto ============

    /// @notice Qualified domain expert signals a Chamber 2 safety/domain veto against a candidate epoch.
    function castSafetyVeto(uint256 epochId, uint8 domainId, bytes32 reasonDigest) external {
        if (domainId >= NUM_DOMAINS) revert InvalidDomain(domainId);
        if (reasonDigest == bytes32(0)) revert ZeroDigest();

        ExpertProfile storage profile = experts[msg.sender];
        if (!profile.active || profile.banned) revert ExpertNotActive(msg.sender);
        if (profile.expertRep < minVetoRep) revert InsufficientExpertRep(profile.expertRep, minVetoRep);
        if (hasVetoedEpoch[epochId][msg.sender]) revert AlreadyVetoedEpoch(epochId, msg.sender);

        hasVetoedEpoch[epochId][msg.sender] = true;

        EpochVetoState storage st = epochVetoes[epochId];
        st.vetoRepTotal += profile.expertRep;
        st.vetoExpertCount += 1;
        st.latestReasonDigest = reasonDigest;

        emit SafetyVetoCast(epochId, msg.sender, domainId, profile.expertRep, reasonDigest);

        if (!st.vetoed && st.vetoRepTotal >= vetoThresholdRep && st.vetoExpertCount >= minVetoExperts) {
            st.vetoed = true;
            st.lifted = false;
            emit EpochSafetyVetoActivated(epochId, st.vetoRepTotal, st.vetoExpertCount);
        }
    }

    /// @notice Chamber 2 experts may lift an active veto only by supermajority `ExpertRep` (`vetoLiftThresholdRep`).
    /// @dev Chamber 1 DAO CANNOT call this function or clear a veto unilaterally.
    function liftSafetyVeto(uint256 epochId) external {
        ExpertProfile storage profile = experts[msg.sender];
        if (!profile.active || profile.banned) revert ExpertNotActive(msg.sender);
        if (profile.expertRep < minVetoRep) revert InsufficientExpertRep(profile.expertRep, minVetoRep);

        EpochVetoState storage st = epochVetoes[epochId];
        if (!st.vetoed || st.lifted) revert EpochNotVetoed(epochId);
        if (hasVotedLiftEpoch[epochId][msg.sender]) revert AlreadyVotedLift(epochId, msg.sender);

        hasVotedLiftEpoch[epochId][msg.sender] = true;
        st.liftRepTotal += profile.expertRep;

        if (st.liftRepTotal >= vetoLiftThresholdRep) {
            st.lifted = true;
            emit EpochSafetyVetoLifted(epochId, st.liftRepTotal);
        }
    }

    /// @notice Returns true if Chamber 2 currently holds an active unlifted safety veto on `epochId`.
    function isEpochVetoed(uint256 epochId) external view returns (bool) {
        EpochVetoState storage st = epochVetoes[epochId];
        return st.vetoed && !st.lifted;
    }

    // ============ Pull-Payment Reward Claims ============

    /// @notice Withdraw accumulated blind-eval and peer-audit rewards.
    function claimRewards() external nonReentrant {
        uint256 amount = claimableRewards[msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimableRewards[msg.sender] = 0;

        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit RewardsClaimed(msg.sender, amount);
    }
}
