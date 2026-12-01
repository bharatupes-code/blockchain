// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AssetRegistry} from "./AssetRegistry.sol";
import {CredentialRegistry} from "./CredentialRegistry.sol";
import {DIDRegistry} from "./DIDRegistry.sol";

/// @title AccessPolicy — attribute-based access grants with expiry, revocation and audit
/// @notice An asset owner sets a policy (which credential type, which issuer, maximum
///         duration). A grant can only be created when the grantee holds a credential
///         that satisfies the policy *on-chain*, so even a compromised backend cannot
///         hand out access to someone without a valid credential.
///         Access is re-checked live: revoking the credential, de-trusting its issuer,
///         deactivating the DID or reaching the expiry time all end access instantly.
///         Every grant, revoke, use and denied attempt is an on-chain audit event.
contract AccessPolicy {
    enum AccessStatus {
        Granted,
        NoGrant,
        Revoked,
        Expired,
        CredentialInvalid,
        AssetInactive,
        DIDDeactivated
    }

    struct Policy {
        bytes32 requiredCredType;
        address requiredIssuer; // address(0) = any trusted issuer
        uint64 maxDuration; // seconds
        bool enabled;
    }

    struct Grant {
        bytes32 credId;
        uint64 grantedAt;
        uint64 expiresAt;
        address grantedBy;
        bool revoked;
    }

    AssetRegistry public immutable assets;
    CredentialRegistry public immutable credentials;
    DIDRegistry public immutable dids;

    mapping(bytes32 => Policy) private _policies;
    mapping(bytes32 => mapping(address => Grant)) private _grants;

    event PolicySet(bytes32 indexed assetId, bytes32 requiredCredType, address requiredIssuer, uint64 maxDuration);
    event AccessGranted(bytes32 indexed assetId, address indexed grantee, bytes32 credId, uint64 expiresAt, address indexed grantedBy);
    event AccessRevoked(bytes32 indexed assetId, address indexed grantee, address indexed by, string reason);
    event AccessUsed(bytes32 indexed assetId, address indexed user, bytes32 requestHash);
    event AccessDenied(bytes32 indexed assetId, address indexed user, string reason);

    error NotAssetOwner();
    error PolicyMissing();
    error InvalidDuration();
    error CredentialNotValid();
    error SubjectMismatch();
    error CredentialTypeMismatch();
    error IssuerMismatch();
    error NoActiveAccess();

    constructor(AssetRegistry assets_, CredentialRegistry credentials_, DIDRegistry dids_) {
        assets = assets_;
        credentials = credentials_;
        dids = dids_;
    }

    modifier onlyAssetOwner(bytes32 assetId) {
        (address owner, bool active) = assets.ownerOf(assetId);
        if (owner != msg.sender || !active) revert NotAssetOwner();
        _;
    }

    function setPolicy(bytes32 assetId, bytes32 requiredCredType, address requiredIssuer, uint64 maxDuration)
        external
        onlyAssetOwner(assetId)
    {
        if (maxDuration == 0) revert InvalidDuration();
        _policies[assetId] = Policy(requiredCredType, requiredIssuer, maxDuration, true);
        emit PolicySet(assetId, requiredCredType, requiredIssuer, maxDuration);
    }

    function grantAccess(bytes32 assetId, address grantee, bytes32 credId, uint64 duration) external onlyAssetOwner(assetId) {
        Policy memory p = _policies[assetId];
        if (!p.enabled) revert PolicyMissing();
        if (duration == 0 || duration > p.maxDuration) revert InvalidDuration();
        if (!credentials.isValid(credId)) revert CredentialNotValid();

        CredentialRegistry.Credential memory c = credentials.get(credId);
        if (c.subject != grantee) revert SubjectMismatch();
        if (c.credType != p.requiredCredType) revert CredentialTypeMismatch();
        if (p.requiredIssuer != address(0) && c.issuer != p.requiredIssuer) revert IssuerMismatch();

        uint64 expiresAt = uint64(block.timestamp) + duration;
        // access can never outlive the credential that justified it
        if (expiresAt > c.expiresAt) expiresAt = c.expiresAt;

        _grants[assetId][grantee] = Grant(credId, uint64(block.timestamp), expiresAt, msg.sender, false);
        emit AccessGranted(assetId, grantee, credId, expiresAt, msg.sender);
    }

    function revokeAccess(bytes32 assetId, address grantee, string calldata reason) external onlyAssetOwner(assetId) {
        Grant storage g = _grants[assetId][grantee];
        if (g.grantedAt == 0 || g.revoked) revert NoActiveAccess();
        g.revoked = true;
        emit AccessRevoked(assetId, grantee, msg.sender, reason);
    }

    /// @notice Called by the asset owner's gateway each time a file is actually served.
    function recordAccess(bytes32 assetId, address user, bytes32 requestHash) external onlyAssetOwner(assetId) {
        if (accessStatus(assetId, user) != AccessStatus.Granted) revert NoActiveAccess();
        emit AccessUsed(assetId, user, requestHash);
    }

    /// @notice Puts failed / suspicious attempts on the tamper-evident audit trail too.
    function recordDenied(bytes32 assetId, address user, string calldata reason) external onlyAssetOwner(assetId) {
        emit AccessDenied(assetId, user, reason);
    }

    // ------------------------------------------------------------------ views

    function accessStatus(bytes32 assetId, address user) public view returns (AccessStatus) {
        (, bool active) = assets.ownerOf(assetId);
        if (!active) return AccessStatus.AssetInactive;
        Grant storage g = _grants[assetId][user];
        if (g.grantedAt == 0) return AccessStatus.NoGrant;
        if (g.revoked) return AccessStatus.Revoked;
        if (block.timestamp >= g.expiresAt) return AccessStatus.Expired;
        if (!dids.isActive(user)) return AccessStatus.DIDDeactivated;
        if (!credentials.isValid(g.credId)) return AccessStatus.CredentialInvalid;
        return AccessStatus.Granted;
    }

    function hasAccess(bytes32 assetId, address user) external view returns (bool) {
        return accessStatus(assetId, user) == AccessStatus.Granted;
    }

    function policyOf(bytes32 assetId) external view returns (Policy memory) {
        return _policies[assetId];
    }

    function grantOf(bytes32 assetId, address user) external view returns (Grant memory) {
        return _grants[assetId][user];
    }
}
