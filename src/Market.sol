// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/**
 * @title Market
 * @author Hanzo AI
 * @notice Canonical unified Web3 marketplace and PoAI metering escrow on Hanzo L1 (chainID 36963,
 *         RPC `/v1/chain/hanzo/rpc`) for every asset kind: `.hmem` memory banks, AI agents, human
 *         experts, datasets, skills, 1-of-1 NFTs, and compute passes.
 * @dev Implements HIP-1489 and HIP-1480 with a clean dual-token split:
 *      - `$AI` (native Hanzo L1 coin, 0-premine PoAI-only): 1-of-1 buyouts, secondary creator
 *        royalties, perpetual access licenses, prepaid metered escrow, and deterministic PoAI
 *        usage settlement across owners, data contributors, serving nodes, and protocol treasury.
 *      - `$SI` (`siToken` / `veSI` -> `Governor` -> `Timelock` wired as `governor`): protocol
 *        governance over authorized PoAI settlers, treasury destination (`xSI` / DAO Safe),
 *        protocol fee cap (`maxProtocolFeeBps`), verified curation (`setAssetCurated`), and
 *        emergency asset freezing (`freezeAsset`, never blocking buyer `withdrawUnusedCredit`
 *        or pull-payment `withdraw`).
 *      Zero external dependencies, strict Checks-Effects-Interactions, storage reentrancy lock,
 *      pull-payment accounting (`claimable` + `withdraw`), and strict post-quantum transaction
 *      compatibility (native `msg.sender` from EIP-2718 `0x50` ML-DSA-65/SLH-DSA envelopes;
 *      zero classical `ecrecover` assumptions).
 */
contract Market {
    uint16 public constant BPS_DENOMINATOR = 10_000;
    uint16 public constant DEFAULT_MAX_PROTOCOL_FEE_BPS = 2000; // 20% initial $SI-governed cap
    uint256 public constant MAX_CONTRIBUTORS = 16;

    bytes32 public constant KIND_HMEM = keccak256("hmem");
    bytes32 public constant KIND_AGENT = keccak256("agent");
    bytes32 public constant KIND_EXPERT = keccak256("expert");
    bytes32 public constant KIND_DATASET = keccak256("dataset");
    bytes32 public constant KIND_SKILL = keccak256("skill");
    bytes32 public constant KIND_NFT = keccak256("nft");
    bytes32 public constant KIND_COMPUTE = keccak256("compute");

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;

    struct Asset {
        address creator;
        address owner;
        bytes32 assetKind;
        bytes32 contentSha256;
        bytes32 parentSha256;
        string namespace;
        string metadataUri;
        uint256 pricePerCallWei;
        uint256 licensePriceWei;
        uint256 salePriceWei;
        uint16 nodeShareBps;
        uint16 protocolFeeBps;
        uint16 royaltyBps;
        uint256 totalSettledUnits;
    }

    struct Contributor {
        address account;
        uint16 shareBps;
    }

    /// @notice `$SI` governance token reference on Hanzo L1 (HIP-1480).
    address public immutable siToken;
    /// @notice Active `$SI` governance authority (Timelock / Governor executor).
    address public governor;
    /// @notice Protocol fee destination (e.g., DAO Safe or `xSI` fee vault).
    address public treasury;
    /// @notice Upper bound on `protocolFeeBps` enforced at registration (`$SI`-governed).
    uint16 public maxProtocolFeeBps;

    uint256 private _lockStatus;

    mapping(address => bool) public isSettler;
    mapping(uint256 => Asset) public assets;
    uint256[] private _assetIds;
    mapping(uint256 => Contributor[]) private _contributors;
    mapping(uint256 => bool) public isAssetCurated;
    mapping(uint256 => bool) public isAssetFrozen;
    mapping(uint256 => string) public assetFreezeReason;
    mapping(uint256 => mapping(address => bool)) public hasLicense;
    mapping(uint256 => mapping(address => uint256)) public creditBalance;
    mapping(address => uint256) public claimable;
    mapping(bytes32 => bool) public usedReceiptRoots;

    event GovernorTransferred(address indexed previousGovernor, address indexed newGovernor);
    event TreasuryUpdated(address indexed previousTreasury, address indexed newTreasury);
    event SettlerUpdated(address indexed settler, bool allowed);
    event MaxProtocolFeeBpsUpdated(uint16 previousMaxBps, uint16 newMaxBps);
    event AssetCuratedUpdated(uint256 indexed assetId, bool curated);
    event AssetFreezeUpdated(uint256 indexed assetId, bool frozen, string reason);
    event AssetRegistered(
        uint256 indexed assetId,
        bytes32 indexed assetKind,
        address indexed creator,
        bytes32 contentSha256,
        bytes32 parentSha256,
        string namespace,
        string metadataUri,
        uint256 pricePerCallWei,
        uint256 licensePriceWei,
        uint256 salePriceWei,
        uint16 nodeShareBps,
        uint16 protocolFeeBps,
        uint16 royaltyBps
    );
    event AssetOwnershipTransferred(uint256 indexed assetId, address indexed previousOwner, address indexed newOwner);
    event AssetSalePriceUpdated(uint256 indexed assetId, uint256 salePriceWei);
    event AssetPricingUpdated(uint256 indexed assetId, uint256 pricePerCallWei, uint256 licensePriceWei);
    event AssetContributorsUpdated(uint256 indexed assetId, address[] contributors, uint16[] shareBps);
    event AssetPurchased(
        uint256 indexed assetId,
        address indexed seller,
        address indexed buyer,
        uint256 pricePaidWei,
        uint256 sellerProceedsWei,
        uint256 royaltyWei,
        uint256 protocolFeeWei
    );
    event LicensePurchased(
        uint256 indexed assetId,
        address indexed buyer,
        uint256 pricePaidWei,
        uint256 ownerShareWei,
        uint256 protocolFeeWei
    );
    event LicenseTransferred(uint256 indexed assetId, address indexed from, address indexed to);
    event CreditDeposited(uint256 indexed assetId, address indexed caller, uint256 amountWei, uint256 newBalanceWei);
    event CreditWithdrawn(uint256 indexed assetId, address indexed caller, uint256 amountWei, uint256 newBalanceWei);
    event UsageSettled(
        uint256 indexed assetId,
        address indexed caller,
        address indexed servingNode,
        uint64 units,
        uint256 grossWei,
        uint256 ownerShareWei,
        uint256 nodeShareWei,
        uint256 protocolFeeWei,
        bytes32 receiptRoot
    );
    event Withdrawn(address indexed account, uint256 amountWei);

    error Unauthorized();
    error ZeroAddress();
    error ZeroKind();
    error ZeroDigest();
    error ZeroAmount();
    error AssetAlreadyRegistered(uint256 assetId);
    error AssetNotFound(uint256 assetId);
    error AssetFrozen(uint256 assetId);
    error IndexOutOfBounds(uint256 index, uint256 length);
    error InvalidBpsTotal(uint256 totalBps);
    error ProtocolFeeExceedsCap(uint16 feeBps, uint16 maxFeeBps);
    error InvalidContributors();
    error NotForSale(uint256 assetId);
    error CannotBuyOwnAsset(uint256 assetId);
    error LicenseDisabled(uint256 assetId);
    error LicenseAlreadyOwned(uint256 assetId, address account);
    error LicenseNotOwned(uint256 assetId, address account);
    error IncorrectPayment(uint256 expected, uint256 actual);
    error InsufficientCredit(uint256 available, uint256 required);
    error ReceiptAlreadySettled(bytes32 receiptRoot);
    error NothingToWithdraw();
    error Reentrancy();
    error TransferFailed();

    modifier onlyGovernor() {
        if (msg.sender != governor) revert Unauthorized();
        _;
    }

    modifier onlySettler() {
        if (!isSettler[msg.sender]) revert Unauthorized();
        _;
    }

    modifier nonReentrant() {
        if (_lockStatus == _LOCKED) revert Reentrancy();
        _lockStatus = _LOCKED;
        _;
        _lockStatus = _UNLOCKED;
    }

    constructor(address _governor, address _siToken, address _treasury, address _initialSettler) {
        if (_governor == address(0) || _siToken == address(0) || _treasury == address(0)) revert ZeroAddress();
        governor = _governor;
        siToken = _siToken;
        treasury = _treasury;
        maxProtocolFeeBps = DEFAULT_MAX_PROTOCOL_FEE_BPS;
        _lockStatus = _UNLOCKED;

        if (_initialSettler != address(0)) {
            isSettler[_initialSettler] = true;
            emit SettlerUpdated(_initialSettler, true);
        }
    }

    // -------------------------------------------------------------------------
    // $SI Governance (HIP-1480)
    // -------------------------------------------------------------------------

    function transferGovernor(address newGovernor) external onlyGovernor {
        if (newGovernor == address(0)) revert ZeroAddress();
        address prev = governor;
        governor = newGovernor;
        emit GovernorTransferred(prev, newGovernor);
    }

    function setTreasury(address newTreasury) external onlyGovernor {
        if (newTreasury == address(0)) revert ZeroAddress();
        address prev = treasury;
        treasury = newTreasury;
        emit TreasuryUpdated(prev, newTreasury);
    }

    function setSettler(address settler, bool allowed) external onlyGovernor {
        if (settler == address(0)) revert ZeroAddress();
        isSettler[settler] = allowed;
        emit SettlerUpdated(settler, allowed);
    }

    function setMaxProtocolFeeBps(uint16 newMaxProtocolFeeBps) external onlyGovernor {
        if (newMaxProtocolFeeBps > BPS_DENOMINATOR) revert InvalidBpsTotal(newMaxProtocolFeeBps);
        uint16 prev = maxProtocolFeeBps;
        maxProtocolFeeBps = newMaxProtocolFeeBps;
        emit MaxProtocolFeeBpsUpdated(prev, newMaxProtocolFeeBps);
    }

    function setAssetCurated(uint256 assetId, bool curated) external onlyGovernor {
        _requireAsset(assetId);
        isAssetCurated[assetId] = curated;
        emit AssetCuratedUpdated(assetId, curated);
    }

    function freezeAsset(uint256 assetId, bool frozen, string calldata reason) external onlyGovernor {
        _requireAsset(assetId);
        isAssetFrozen[assetId] = frozen;
        assetFreezeReason[assetId] = frozen ? reason : "";
        emit AssetFreezeUpdated(assetId, frozen, frozen ? reason : "");
    }

    // -------------------------------------------------------------------------
    // Registration & Ownership
    // -------------------------------------------------------------------------

    function computeAssetId(
        bytes32 assetKind,
        bytes32 contentSha256,
        bytes32 parentSha256,
        string memory namespace,
        address creator
    )
        public
        pure
        returns (uint256)
    {
        return uint256(keccak256(abi.encode(assetKind, contentSha256, parentSha256, namespace, creator)));
    }

    function registerAsset(
        bytes32 assetKind,
        bytes32 contentSha256,
        bytes32 parentSha256,
        string calldata namespace,
        string calldata metadataUri,
        uint256 pricePerCallWei,
        uint256 licensePriceWei,
        uint256 salePriceWei,
        uint16 nodeShareBps,
        uint16 protocolFeeBps,
        uint16 royaltyBps
    )
        external
        returns (uint256 assetId)
    {
        if (assetKind == bytes32(0)) revert ZeroKind();
        if (contentSha256 == bytes32(0)) revert ZeroDigest();
        if (assetKind == KIND_HMEM && parentSha256 == bytes32(0)) revert ZeroDigest();
        if (protocolFeeBps > maxProtocolFeeBps) revert ProtocolFeeExceedsCap(protocolFeeBps, maxProtocolFeeBps);

        uint256 usageBps = uint256(nodeShareBps) + uint256(protocolFeeBps);
        if (usageBps > BPS_DENOMINATOR) revert InvalidBpsTotal(usageBps);

        uint256 saleBps = uint256(royaltyBps) + uint256(protocolFeeBps);
        if (saleBps > BPS_DENOMINATOR) revert InvalidBpsTotal(saleBps);

        assetId = computeAssetId(assetKind, contentSha256, parentSha256, namespace, msg.sender);
        if (assets[assetId].creator != address(0)) revert AssetAlreadyRegistered(assetId);

        assets[assetId] = Asset({
            creator: msg.sender,
            owner: msg.sender,
            assetKind: assetKind,
            contentSha256: contentSha256,
            parentSha256: parentSha256,
            namespace: namespace,
            metadataUri: metadataUri,
            pricePerCallWei: pricePerCallWei,
            licensePriceWei: licensePriceWei,
            salePriceWei: salePriceWei,
            nodeShareBps: nodeShareBps,
            protocolFeeBps: protocolFeeBps,
            royaltyBps: royaltyBps,
            totalSettledUnits: 0
        });
        _assetIds.push(assetId);

        emit AssetRegistered(
            assetId,
            assetKind,
            msg.sender,
            contentSha256,
            parentSha256,
            namespace,
            metadataUri,
            pricePerCallWei,
            licensePriceWei,
            salePriceWei,
            nodeShareBps,
            protocolFeeBps,
            royaltyBps
        );
    }

    function transferOwnership(uint256 assetId, address to) external {
        Asset storage asset = _requireOwner(assetId);
        if (to == address(0)) revert ZeroAddress();
        address prev = asset.owner;
        asset.owner = to;
        asset.salePriceWei = 0;
        emit AssetOwnershipTransferred(assetId, prev, to);
    }

    function setSalePrice(uint256 assetId, uint256 salePriceWei) external {
        Asset storage asset = _requireOwner(assetId);
        asset.salePriceWei = salePriceWei;
        emit AssetSalePriceUpdated(assetId, salePriceWei);
    }

    function updatePricing(uint256 assetId, uint256 pricePerCallWei, uint256 licensePriceWei) external {
        Asset storage asset = _requireOwner(assetId);
        asset.pricePerCallWei = pricePerCallWei;
        asset.licensePriceWei = licensePriceWei;
        emit AssetPricingUpdated(assetId, pricePerCallWei, licensePriceWei);
    }

    function setContributors(uint256 assetId, address[] calldata contributors, uint16[] calldata shareBps) external {
        Asset storage asset = _requireOwner(assetId);
        uint256 len = contributors.length;
        if (len != shareBps.length || len > MAX_CONTRIBUTORS) revert InvalidContributors();

        uint256 contribBps = 0;
        for (uint256 i = 0; i < len; ++i) {
            if (contributors[i] == address(0)) revert ZeroAddress();
            if (shareBps[i] == 0) revert InvalidContributors();
            contribBps += shareBps[i];
        }

        uint256 totalBps = contribBps + uint256(asset.nodeShareBps) + uint256(asset.protocolFeeBps);
        if (totalBps > BPS_DENOMINATOR) revert InvalidBpsTotal(totalBps);

        delete _contributors[assetId];
        for (uint256 i = 0; i < len; ++i) {
            _contributors[assetId].push(Contributor({account: contributors[i], shareBps: shareBps[i]}));
        }

        emit AssetContributorsUpdated(assetId, contributors, shareBps);
    }

    // -------------------------------------------------------------------------
    // Mode 1: 1-of-1 Sale & Secondary Creator Royalties
    // -------------------------------------------------------------------------

    function buyAsset(uint256 assetId) external payable {
        Asset storage asset = _requireActiveAsset(assetId);
        uint256 price = asset.salePriceWei;
        if (price == 0) revert NotForSale(assetId);
        if (msg.value != price) revert IncorrectPayment(price, msg.value);

        address seller = asset.owner;
        if (msg.sender == seller) revert CannotBuyOwnAsset(assetId);

        asset.owner = msg.sender;
        asset.salePriceWei = 0;

        uint256 protocolFee = (price * asset.protocolFeeBps) / BPS_DENOMINATOR;
        uint256 royalty =
            (seller != asset.creator && asset.royaltyBps > 0) ? (price * asset.royaltyBps) / BPS_DENOMINATOR : 0;
        uint256 sellerProceeds = price - protocolFee - royalty;

        if (protocolFee > 0) claimable[treasury] += protocolFee;
        if (royalty > 0) claimable[asset.creator] += royalty;
        if (sellerProceeds > 0) claimable[seller] += sellerProceeds;

        emit AssetPurchased(assetId, seller, msg.sender, price, sellerProceeds, royalty, protocolFee);
        emit AssetOwnershipTransferred(assetId, seller, msg.sender);
    }

    // -------------------------------------------------------------------------
    // Mode 2: Perpetual / Transferable Licensing & Access Passes
    // -------------------------------------------------------------------------

    function purchaseLicense(uint256 assetId) external payable {
        Asset storage asset = _requireActiveAsset(assetId);
        uint256 price = asset.licensePriceWei;
        if (price == 0) revert LicenseDisabled(assetId);
        if (msg.value != price) revert IncorrectPayment(price, msg.value);
        if (hasLicense[assetId][msg.sender]) revert LicenseAlreadyOwned(assetId, msg.sender);

        hasLicense[assetId][msg.sender] = true;

        uint256 protocolFee = (price * asset.protocolFeeBps) / BPS_DENOMINATOR;
        uint256 contributorTotal = _creditContributors(assetId, price);
        uint256 ownerShare = price - protocolFee - contributorTotal;

        if (protocolFee > 0) claimable[treasury] += protocolFee;
        if (ownerShare > 0) claimable[asset.owner] += ownerShare;

        emit LicensePurchased(assetId, msg.sender, price, ownerShare, protocolFee);
    }

    function transferLicense(uint256 assetId, address to) external {
        _requireActiveAsset(assetId);
        if (to == address(0)) revert ZeroAddress();
        if (!hasLicense[assetId][msg.sender]) revert LicenseNotOwned(assetId, msg.sender);
        if (hasLicense[assetId][to]) revert LicenseAlreadyOwned(assetId, to);

        hasLicense[assetId][msg.sender] = false;
        hasLicense[assetId][to] = true;

        emit LicenseTransferred(assetId, msg.sender, to);
    }

    // -------------------------------------------------------------------------
    // Mode 3: Metered Escrow & Batch PoAI Usage Settlement
    // -------------------------------------------------------------------------

    function depositCredit(uint256 assetId) external payable {
        _requireActiveAsset(assetId);
        if (msg.value == 0) revert ZeroAmount();
        uint256 nextBalance = creditBalance[assetId][msg.sender] + msg.value;
        creditBalance[assetId][msg.sender] = nextBalance;
        emit CreditDeposited(assetId, msg.sender, msg.value, nextBalance);
    }

    /// @notice Withdraw unused prepaid `$AI` credit. Always permitted even if the asset is frozen.
    function withdrawUnusedCredit(uint256 assetId, uint256 amount) external nonReentrant {
        _requireAsset(assetId);
        if (amount == 0) revert ZeroAmount();
        uint256 balance = creditBalance[assetId][msg.sender];
        if (balance < amount) revert InsufficientCredit(balance, amount);

        uint256 nextBalance = balance - amount;
        creditBalance[assetId][msg.sender] = nextBalance;

        emit CreditWithdrawn(assetId, msg.sender, amount, nextBalance);

        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    function settleUsage(
        uint256 assetId,
        address caller,
        address servingNode,
        uint64 units,
        bytes32 receiptRoot
    )
        external
        onlySettler
    {
        Asset storage asset = _requireActiveAsset(assetId);
        if (caller == address(0) || servingNode == address(0)) revert ZeroAddress();
        if (units == 0) revert ZeroAmount();
        if (receiptRoot == bytes32(0)) revert ZeroDigest();
        if (usedReceiptRoots[receiptRoot]) revert ReceiptAlreadySettled(receiptRoot);

        uint256 gross = uint256(units) * asset.pricePerCallWei;
        uint256 balance = creditBalance[assetId][caller];
        if (balance < gross) revert InsufficientCredit(balance, gross);

        usedReceiptRoots[receiptRoot] = true;
        creditBalance[assetId][caller] = balance - gross;
        asset.totalSettledUnits += units;

        uint256 nodeShare = (gross * asset.nodeShareBps) / BPS_DENOMINATOR;
        uint256 protocolFee = (gross * asset.protocolFeeBps) / BPS_DENOMINATOR;
        uint256 contributorTotal = _creditContributors(assetId, gross);
        uint256 ownerShare = gross - nodeShare - protocolFee - contributorTotal;

        if (nodeShare > 0) claimable[servingNode] += nodeShare;
        if (protocolFee > 0) claimable[treasury] += protocolFee;
        if (ownerShare > 0) claimable[asset.owner] += ownerShare;

        emit UsageSettled(assetId, caller, servingNode, units, gross, ownerShare, nodeShare, protocolFee, receiptRoot);
    }

    function withdraw() external nonReentrant {
        uint256 amount = claimable[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        claimable[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);

        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // -------------------------------------------------------------------------
    // Enumeration & On-Chain Access Gate Views
    // -------------------------------------------------------------------------

    function assetCount() external view returns (uint256) {
        return _assetIds.length;
    }

    function assetIdAt(uint256 index) external view returns (uint256) {
        uint256 len = _assetIds.length;
        if (index >= len) revert IndexOutOfBounds(index, len);
        return _assetIds[index];
    }

    function getAsset(uint256 assetId) external view returns (Asset memory) {
        return assets[assetId];
    }

    function getContributors(uint256 assetId) external view returns (Contributor[] memory) {
        return _contributors[assetId];
    }

    function hasAccess(uint256 assetId, address user) external view returns (bool) {
        Asset storage asset = assets[assetId];
        if (asset.creator == address(0) || isAssetFrozen[assetId]) return false;
        if (user == asset.owner) return true;
        if (asset.licensePriceWei == 0 && asset.pricePerCallWei == 0 && asset.salePriceWei == 0) return true;
        if (hasLicense[assetId][user]) return true;
        if (asset.pricePerCallWei > 0 && creditBalance[assetId][user] >= asset.pricePerCallWei) return true;
        return false;
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _requireAsset(uint256 assetId) internal view returns (Asset storage asset) {
        asset = assets[assetId];
        if (asset.creator == address(0)) revert AssetNotFound(assetId);
    }

    function _requireActiveAsset(uint256 assetId) internal view returns (Asset storage asset) {
        asset = _requireAsset(assetId);
        if (isAssetFrozen[assetId]) revert AssetFrozen(assetId);
    }

    function _requireOwner(uint256 assetId) internal view returns (Asset storage asset) {
        asset = _requireAsset(assetId);
        if (msg.sender != asset.owner) revert Unauthorized();
    }

    function _creditContributors(uint256 assetId, uint256 gross) internal returns (uint256 total) {
        Contributor[] storage list = _contributors[assetId];
        uint256 len = list.length;
        for (uint256 i = 0; i < len; ++i) {
            uint256 share = (gross * list[i].shareBps) / BPS_DENOMINATOR;
            if (share > 0) {
                claimable[list[i].account] += share;
                total += share;
            }
        }
    }
}
