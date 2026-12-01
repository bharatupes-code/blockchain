// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title DIDRegistry — decentralized identifiers anchored on-chain
/// @notice DID method `did:abg:<chainId>:<address>`. Every Ethereum address is a DID
///         by default (controller = itself), like did:ethr. The registry anchors the
///         hash of the off-chain DID Document, supports key rotation (change the
///         controller key if a device is lost or stolen) and deactivation.
///         All write paths have a signed "meta-transaction" variant so a user's
///         wallet never needs gas: a relayer submits the user's signature.
///         Signatures are replay-protected (per-identity nonce, chainId, contract address)
///         and reject malleable (high-s) ECDSA signatures.
contract DIDRegistry {
    struct DIDRecord {
        address controller;
        bytes32 docHash;
        string serviceEndpoint;
        uint64 updatedAt;
        bool deactivated;
    }

    // secp256k1n / 2 — signatures with s above this are malleable duplicates
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    mapping(address => DIDRecord) private _records;
    mapping(address => uint256) public nonces;

    event DIDAnchored(address indexed identity, bytes32 docHash, string serviceEndpoint, address indexed submittedBy);
    event DIDControllerChanged(address indexed identity, address indexed previousController, address indexed newController);
    event DIDDeactivated(address indexed identity, address indexed submittedBy);

    error NotController();
    error DIDIsDeactivated();
    error BadSignature();
    error ZeroAddress();

    // ------------------------------------------------------------------ views

    function controllerOf(address identity) public view returns (address) {
        address c = _records[identity].controller;
        return c == address(0) ? identity : c;
    }

    function isActive(address identity) public view returns (bool) {
        return !_records[identity].deactivated;
    }

    function resolve(address identity) external view returns (DIDRecord memory record, address controller, uint256 nonce) {
        return (_records[identity], controllerOf(identity), nonces[identity]);
    }

    /// @notice The exact digest a wallet signs for anchorWithSig (before the EIP-191 prefix).
    function anchorDigest(address identity, bytes32 docHash, string calldata endpoint) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("TRUSTID:ANCHOR", block.chainid, address(this), identity, docHash, keccak256(bytes(endpoint)), nonces[identity])
        );
    }

    function controllerDigest(address identity, address newController) public view returns (bytes32) {
        return keccak256(abi.encodePacked("TRUSTID:CONTROLLER", block.chainid, address(this), identity, newController, nonces[identity]));
    }

    function deactivateDigest(address identity) public view returns (bytes32) {
        return keccak256(abi.encodePacked("TRUSTID:DEACTIVATE", block.chainid, address(this), identity, nonces[identity]));
    }

    // ------------------------------------------------------------------ direct calls (controller pays gas)

    function anchor(address identity, bytes32 docHash, string calldata endpoint) external {
        if (msg.sender != controllerOf(identity)) revert NotController();
        _anchor(identity, docHash, endpoint);
    }

    function changeController(address identity, address newController) external {
        if (msg.sender != controllerOf(identity)) revert NotController();
        _changeController(identity, newController);
    }

    function deactivate(address identity) external {
        if (msg.sender != controllerOf(identity)) revert NotController();
        _deactivate(identity);
    }

    // ------------------------------------------------------------------ gasless (relayed) calls

    function anchorWithSig(address identity, bytes32 docHash, string calldata endpoint, bytes calldata sig) external {
        _consume(identity, anchorDigest(identity, docHash, endpoint), sig);
        _anchor(identity, docHash, endpoint);
    }

    function changeControllerWithSig(address identity, address newController, bytes calldata sig) external {
        _consume(identity, controllerDigest(identity, newController), sig);
        _changeController(identity, newController);
    }

    function deactivateWithSig(address identity, bytes calldata sig) external {
        _consume(identity, deactivateDigest(identity), sig);
        _deactivate(identity);
    }

    // ------------------------------------------------------------------ internal

    function _anchor(address identity, bytes32 docHash, string calldata endpoint) private {
        DIDRecord storage r = _records[identity];
        if (r.deactivated) revert DIDIsDeactivated();
        r.docHash = docHash;
        r.serviceEndpoint = endpoint;
        r.updatedAt = uint64(block.timestamp);
        emit DIDAnchored(identity, docHash, endpoint, msg.sender);
    }

    function _changeController(address identity, address newController) private {
        if (newController == address(0)) revert ZeroAddress();
        DIDRecord storage r = _records[identity];
        if (r.deactivated) revert DIDIsDeactivated();
        address prev = controllerOf(identity);
        r.controller = newController;
        r.updatedAt = uint64(block.timestamp);
        emit DIDControllerChanged(identity, prev, newController);
    }

    function _deactivate(address identity) private {
        DIDRecord storage r = _records[identity];
        if (r.deactivated) revert DIDIsDeactivated();
        r.deactivated = true;
        r.updatedAt = uint64(block.timestamp);
        emit DIDDeactivated(identity, msg.sender);
    }

    /// @dev Verifies the controller's signature and burns the nonce (replay protection).
    function _consume(address identity, bytes32 digest, bytes calldata sig) private {
        address signer = _recover(digest, sig);
        if (signer == address(0) || signer != controllerOf(identity)) revert BadSignature();
        unchecked {
            nonces[identity]++;
        }
    }

    function _recover(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (uint256(s) > HALF_N) return address(0);
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        bytes32 ethSigned = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        return ecrecover(ethSigned, v, r, s);
    }
}
