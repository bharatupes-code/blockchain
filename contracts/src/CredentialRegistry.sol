// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TrustRegistry} from "./TrustRegistry.sol";
import {DIDRegistry} from "./DIDRegistry.sol";

/// @title CredentialRegistry — on-chain status list for Verifiable Credentials
/// @notice Stores only a hash of each credential (no personal data). The credential
///         id is keccak256 of the canonical credential JSON, so any edit to the
///         credential produces a different id that the registry does not know.
///         Anyone can check status; only trusted issuers can issue; only the issuer
///         (or a governor) can revoke.
contract CredentialRegistry {
    enum Status {
        Valid,
        Unknown,
        Revoked,
        Expired,
        IssuerUntrusted,
        SubjectDeactivated
    }

    struct Credential {
        address issuer;
        address subject;
        bytes32 credType;
        uint64 issuedAt;
        uint64 expiresAt;
        bool revoked;
    }

    TrustRegistry public immutable trust;
    DIDRegistry public immutable dids;

    mapping(bytes32 => Credential) private _creds;
    uint256 public totalIssued;
    uint256 public totalRevoked;

    event CredentialIssued(bytes32 indexed credId, address indexed issuer, address indexed subject, bytes32 credType, uint64 expiresAt);
    event CredentialRevoked(bytes32 indexed credId, address indexed revokedBy, string reason);

    error NotTrustedIssuer();
    error AlreadyExists();
    error UnknownCredential();
    error NotAuthorizedToRevoke();
    error InvalidExpiry();
    error AlreadyRevoked();
    error InvalidSubject();

    constructor(TrustRegistry trust_, DIDRegistry dids_) {
        trust = trust_;
        dids = dids_;
    }

    function issue(bytes32 credId, address subject, bytes32 credType, uint64 expiresAt) external {
        if (!trust.hasRole(trust.ISSUER(), msg.sender)) revert NotTrustedIssuer();
        if (_creds[credId].issuedAt != 0) revert AlreadyExists();
        if (expiresAt <= block.timestamp) revert InvalidExpiry();
        if (subject == address(0) || !dids.isActive(subject)) revert InvalidSubject();
        _creds[credId] = Credential({
            issuer: msg.sender,
            subject: subject,
            credType: credType,
            issuedAt: uint64(block.timestamp),
            expiresAt: expiresAt,
            revoked: false
        });
        totalIssued++;
        emit CredentialIssued(credId, msg.sender, subject, credType, expiresAt);
    }

    function revoke(bytes32 credId, string calldata reason) external {
        Credential storage c = _creds[credId];
        if (c.issuedAt == 0) revert UnknownCredential();
        if (c.revoked) revert AlreadyRevoked();
        if (msg.sender != c.issuer && !trust.hasRole(trust.GOVERNOR(), msg.sender)) revert NotAuthorizedToRevoke();
        c.revoked = true;
        totalRevoked++;
        emit CredentialRevoked(credId, msg.sender, reason);
    }

    function get(bytes32 credId) external view returns (Credential memory) {
        return _creds[credId];
    }

    /// @notice Full status check. Order matters: the most specific reason wins.
    function status(bytes32 credId) public view returns (Status) {
        Credential storage c = _creds[credId];
        if (c.issuedAt == 0) return Status.Unknown;
        if (c.revoked) return Status.Revoked;
        if (block.timestamp >= c.expiresAt) return Status.Expired;
        if (!trust.hasRole(trust.ISSUER(), c.issuer)) return Status.IssuerUntrusted;
        if (!dids.isActive(c.subject)) return Status.SubjectDeactivated;
        return Status.Valid;
    }

    function isValid(bytes32 credId) external view returns (bool) {
        return status(credId) == Status.Valid;
    }
}
