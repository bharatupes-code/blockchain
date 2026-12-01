// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TrustRegistry} from "./TrustRegistry.sol";

/// @title AssetRegistry — immutable registry of digital assets
/// @notice Records who owns an asset, where its encrypted copy lives (content id),
///         the SHA-256 hash of the original content (integrity), its version and its
///         full ownership history. The file itself never touches the chain.
contract AssetRegistry {
    struct Asset {
        address owner;
        bytes32 contentHash;
        string cid;
        string name;
        uint64 createdAt;
        uint64 updatedAt;
        uint32 version;
        bool active;
    }

    struct Transfer {
        address from;
        address to;
        uint64 at;
    }

    TrustRegistry public immutable trust;

    mapping(bytes32 => Asset) private _assets;
    mapping(bytes32 => Transfer[]) private _transfers;
    bytes32[] private _ids;

    event AssetRegistered(bytes32 indexed assetId, address indexed owner, bytes32 contentHash, string cid, string name);
    event AssetUpdated(bytes32 indexed assetId, uint32 version, bytes32 contentHash, string cid);
    event AssetTransferred(bytes32 indexed assetId, address indexed from, address indexed to);
    event AssetDeactivated(bytes32 indexed assetId, address indexed by);

    error NotMember();
    error AlreadyExists();
    error NotOwner();
    error UnknownAsset();
    error Inactive();

    constructor(TrustRegistry trust_) {
        trust = trust_;
    }

    modifier onlyOwner(bytes32 assetId) {
        Asset storage a = _assets[assetId];
        if (a.createdAt == 0) revert UnknownAsset();
        if (a.owner != msg.sender) revert NotOwner();
        if (!a.active) revert Inactive();
        _;
    }

    function register(bytes32 assetId, bytes32 contentHash, string calldata cid, string calldata name) external {
        if (!trust.isActiveMember(msg.sender)) revert NotMember();
        if (_assets[assetId].createdAt != 0) revert AlreadyExists();
        _assets[assetId] = Asset({
            owner: msg.sender,
            contentHash: contentHash,
            cid: cid,
            name: name,
            createdAt: uint64(block.timestamp),
            updatedAt: uint64(block.timestamp),
            version: 1,
            active: true
        });
        _ids.push(assetId);
        _transfers[assetId].push(Transfer({from: address(0), to: msg.sender, at: uint64(block.timestamp)}));
        emit AssetRegistered(assetId, msg.sender, contentHash, cid, name);
    }

    function updateContent(bytes32 assetId, bytes32 contentHash, string calldata cid) external onlyOwner(assetId) {
        Asset storage a = _assets[assetId];
        a.contentHash = contentHash;
        a.cid = cid;
        a.version += 1;
        a.updatedAt = uint64(block.timestamp);
        emit AssetUpdated(assetId, a.version, contentHash, cid);
    }

    function transfer(bytes32 assetId, address to) external onlyOwner(assetId) {
        if (!trust.isActiveMember(to)) revert NotMember();
        Asset storage a = _assets[assetId];
        address from = a.owner;
        a.owner = to;
        a.updatedAt = uint64(block.timestamp);
        _transfers[assetId].push(Transfer({from: from, to: to, at: uint64(block.timestamp)}));
        emit AssetTransferred(assetId, from, to);
    }

    function deactivate(bytes32 assetId) external onlyOwner(assetId) {
        _assets[assetId].active = false;
        emit AssetDeactivated(assetId, msg.sender);
    }

    // ------------------------------------------------------------------ views

    function get(bytes32 assetId) external view returns (Asset memory) {
        return _assets[assetId];
    }

    function ownerOf(bytes32 assetId) external view returns (address owner, bool active) {
        Asset storage a = _assets[assetId];
        return (a.owner, a.active);
    }

    function verifyIntegrity(bytes32 assetId, bytes32 contentHash) external view returns (bool) {
        Asset storage a = _assets[assetId];
        return a.createdAt != 0 && a.contentHash == contentHash;
    }

    function history(bytes32 assetId) external view returns (Transfer[] memory) {
        return _transfers[assetId];
    }

    function allAssets() external view returns (bytes32[] memory) {
        return _ids;
    }
}
