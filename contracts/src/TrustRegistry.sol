// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title TrustRegistry — consortium membership and on-chain RBAC
/// @notice Holds the list of participating organizations (universities, institutes,
///         banks, departments) and the roles each one is trusted for. Every other
///         contract asks this registry "is this address allowed to do X?".
///         Suspending an organization instantly removes all of its roles everywhere.
contract TrustRegistry {
    bytes32 public constant GOVERNOR = keccak256("GOVERNOR"); // manages the consortium
    bytes32 public constant ISSUER = keccak256("ISSUER"); // may issue verifiable credentials
    bytes32 public constant VERIFIER = keccak256("VERIFIER"); // verifies credentials, owns protected assets
    bytes32 public constant AUDITOR = keccak256("AUDITOR"); // read-only compliance role

    struct Organization {
        string name;
        string did;
        bool active;
        uint64 joinedAt;
    }

    mapping(bytes32 => mapping(address => bool)) private _roles;
    mapping(address => Organization) private _orgs;
    address[] private _members;
    uint256 public governorCount;

    event OrganizationRegistered(address indexed org, string name, string did);
    event OrganizationSuspended(address indexed org, address indexed by, string reason);
    event OrganizationReinstated(address indexed org, address indexed by);
    event RoleGranted(bytes32 indexed role, address indexed account, address indexed by);
    event RoleRevoked(bytes32 indexed role, address indexed account, address indexed by);

    error NotGovernor();
    error UnknownOrganization();
    error AlreadyRegistered();
    error LastGovernor();
    error ZeroAddress();

    modifier onlyGovernor() {
        if (!hasRole(GOVERNOR, msg.sender)) revert NotGovernor();
        _;
    }

    constructor(string memory name, string memory did) {
        _register(msg.sender, name, did);
        _grant(GOVERNOR, msg.sender);
    }

    // ------------------------------------------------------------------ governance

    function registerOrganization(address org, string calldata name, string calldata did) external onlyGovernor {
        _register(org, name, did);
    }

    function grantRole(bytes32 role, address account) external onlyGovernor {
        if (_orgs[account].joinedAt == 0) revert UnknownOrganization();
        _grant(role, account);
    }

    function revokeRole(bytes32 role, address account) external onlyGovernor {
        if (!_roles[role][account]) return;
        if (role == GOVERNOR) {
            if (governorCount == 1) revert LastGovernor();
            governorCount--;
        }
        _roles[role][account] = false;
        emit RoleRevoked(role, account, msg.sender);
    }

    /// @notice Emergency switch, e.g. when an organization's keys are compromised.
    function suspendOrganization(address org, string calldata reason) external onlyGovernor {
        if (_orgs[org].joinedAt == 0) revert UnknownOrganization();
        if (_roles[GOVERNOR][org] && governorCount == 1) revert LastGovernor();
        _orgs[org].active = false;
        emit OrganizationSuspended(org, msg.sender, reason);
    }

    function reinstateOrganization(address org) external onlyGovernor {
        if (_orgs[org].joinedAt == 0) revert UnknownOrganization();
        _orgs[org].active = true;
        emit OrganizationReinstated(org, msg.sender);
    }

    // ------------------------------------------------------------------ views

    /// @dev A role only counts while the organization is active.
    function hasRole(bytes32 role, address account) public view returns (bool) {
        return _roles[role][account] && _orgs[account].active;
    }

    function isActiveMember(address account) public view returns (bool) {
        return _orgs[account].active;
    }

    function organization(address org) external view returns (Organization memory) {
        return _orgs[org];
    }

    function members() external view returns (address[] memory) {
        return _members;
    }

    // ------------------------------------------------------------------ internal

    function _register(address org, string memory name, string memory did) private {
        if (org == address(0)) revert ZeroAddress();
        if (_orgs[org].joinedAt != 0) revert AlreadyRegistered();
        _orgs[org] = Organization({name: name, did: did, active: true, joinedAt: uint64(block.timestamp)});
        _members.push(org);
        emit OrganizationRegistered(org, name, did);
    }

    function _grant(bytes32 role, address account) private {
        if (_roles[role][account]) return;
        _roles[role][account] = true;
        if (role == GOVERNOR) governorCount++;
        emit RoleGranted(role, account, msg.sender);
    }
}
