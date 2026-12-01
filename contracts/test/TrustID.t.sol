// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TrustRegistry} from "../src/TrustRegistry.sol";
import {DIDRegistry} from "../src/DIDRegistry.sol";
import {CredentialRegistry} from "../src/CredentialRegistry.sol";
import {AssetRegistry} from "../src/AssetRegistry.sol";
import {AccessPolicy} from "../src/AccessPolicy.sol";

contract TrustIDTest is Test {
    TrustRegistry trust;
    DIDRegistry dids;
    CredentialRegistry creds;
    AssetRegistry assets;
    AccessPolicy policy;

    address governor = address(this);
    address uniA = makeAddr("UniversityA");
    address instB = makeAddr("ResearchInstituteB");
    address mallory;
    uint256 malloryKey;
    address jane;
    uint256 janeKey;

    bytes32 constant RESEARCHER = keccak256("ResearcherCredential");
    bytes32 constant ASSET = keccak256("genomics-dataset-v1");
    bytes32 constant CRED = keccak256("jane-researcher-credential");

    function setUp() public {
        (jane, janeKey) = makeAddrAndKey("JaneDoe");
        (mallory, malloryKey) = makeAddrAndKey("Mallory");

        trust = new TrustRegistry("National Trust Consortium", "did:abg:gov");
        dids = new DIDRegistry();
        creds = new CredentialRegistry(trust, dids);
        assets = new AssetRegistry(trust);
        policy = new AccessPolicy(assets, creds, dids);

        trust.registerOrganization(uniA, "University A", "did:abg:uniA");
        trust.grantRole(trust.ISSUER(), uniA);
        trust.registerOrganization(instB, "Research Institute B", "did:abg:instB");
        trust.grantRole(trust.VERIFIER(), instB);

        bytes32 contentHash = sha256("dataset"); // computed first: sha256 is a precompile call and would consume the prank
        vm.prank(instB);
        assets.register(ASSET, contentHash, "cid-abc", "Genomics dataset");
        vm.prank(instB);
        policy.setPolicy(ASSET, RESEARCHER, uniA, 30 days);
    }

    function _issueJane() internal {
        vm.prank(uniA);
        creds.issue(CRED, jane, RESEARCHER, uint64(block.timestamp + 365 days));
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, h);
        return abi.encodePacked(r, s, v);
    }

    // ---------------------------------------------------------------- happy path (demo scenario)

    function test_FullScenario_UniversityA_to_InstituteB() public {
        _issueJane();
        assertTrue(creds.isValid(CRED));

        vm.prank(instB);
        policy.grantAccess(ASSET, jane, CRED, 30 days);
        assertTrue(policy.hasAccess(ASSET, jane));

        vm.prank(instB);
        policy.recordAccess(ASSET, jane, keccak256("req-1"));

        vm.warp(block.timestamp + 31 days);
        assertEq(uint8(policy.accessStatus(ASSET, jane)), uint8(AccessPolicy.AccessStatus.Expired));
    }

    // ---------------------------------------------------------------- RBAC

    function test_UntrustedIssuerCannotIssue() public {
        vm.prank(mallory);
        vm.expectRevert(CredentialRegistry.NotTrustedIssuer.selector);
        creds.issue(CRED, jane, RESEARCHER, uint64(block.timestamp + 1 days));
    }

    function test_VerifierRoleCannotIssue() public {
        vm.prank(instB);
        vm.expectRevert(CredentialRegistry.NotTrustedIssuer.selector);
        creds.issue(CRED, jane, RESEARCHER, uint64(block.timestamp + 1 days));
    }

    function test_OnlyGovernorManagesRoles() public {
        vm.prank(mallory);
        vm.expectRevert(TrustRegistry.NotGovernor.selector);
        trust.registerOrganization(mallory, "Fake Uni", "did:abg:fake");
    }

    function test_CannotRemoveLastGovernor() public {
        bytes32 g = trust.GOVERNOR();
        vm.expectRevert(TrustRegistry.LastGovernor.selector);
        trust.revokeRole(g, governor);
    }

    function test_SuspendingIssuerInvalidatesItsCredentials() public {
        _issueJane();
        trust.suspendOrganization(uniA, "key compromise");
        assertEq(uint8(creds.status(CRED)), uint8(CredentialRegistry.Status.IssuerUntrusted));
    }

    // ---------------------------------------------------------------- credentials

    function test_DuplicateCredentialRejected() public {
        _issueJane();
        vm.prank(uniA);
        vm.expectRevert(CredentialRegistry.AlreadyExists.selector);
        creds.issue(CRED, jane, RESEARCHER, uint64(block.timestamp + 1 days));
    }

    function test_OnlyIssuerCanRevoke() public {
        _issueJane();
        vm.prank(instB);
        vm.expectRevert(CredentialRegistry.NotAuthorizedToRevoke.selector);
        creds.revoke(CRED, "nope");
    }

    function test_TamperedCredentialIsUnknown() public {
        _issueJane();
        // any change to the credential JSON changes its hash -> unknown to the registry
        assertEq(uint8(creds.status(keccak256("jane-researcher-credential-EDITED"))), uint8(CredentialRegistry.Status.Unknown));
    }

    // ---------------------------------------------------------------- ABAC enforcement on-chain

    function test_GrantRequiresValidCredential() public {
        vm.prank(instB);
        vm.expectRevert(AccessPolicy.CredentialNotValid.selector);
        policy.grantAccess(ASSET, mallory, keccak256("made-up"), 30 days);
    }

    function test_GrantRequiresMatchingSubject() public {
        _issueJane();
        vm.prank(instB);
        vm.expectRevert(AccessPolicy.SubjectMismatch.selector);
        policy.grantAccess(ASSET, mallory, CRED, 30 days); // Jane's credential, Mallory's address
    }

    function test_GrantRespectsMaxDuration() public {
        _issueJane();
        vm.prank(instB);
        vm.expectRevert(AccessPolicy.InvalidDuration.selector);
        policy.grantAccess(ASSET, jane, CRED, 90 days);
    }

    function test_GrantRequiresCorrectType() public {
        vm.prank(uniA);
        creds.issue(CRED, jane, keccak256("StudentCredential"), uint64(block.timestamp + 365 days));
        vm.prank(instB);
        vm.expectRevert(AccessPolicy.CredentialTypeMismatch.selector);
        policy.grantAccess(ASSET, jane, CRED, 30 days);
    }

    function test_OnlyAssetOwnerGrants() public {
        _issueJane();
        vm.prank(mallory);
        vm.expectRevert(AccessPolicy.NotAssetOwner.selector);
        policy.grantAccess(ASSET, jane, CRED, 30 days);
    }

    function test_CredentialRevocationCascadesToAccess() public {
        _issueJane();
        vm.prank(instB);
        policy.grantAccess(ASSET, jane, CRED, 30 days);
        vm.prank(uniA);
        creds.revoke(CRED, "left university");
        assertEq(uint8(policy.accessStatus(ASSET, jane)), uint8(AccessPolicy.AccessStatus.CredentialInvalid));
        vm.prank(instB);
        vm.expectRevert(AccessPolicy.NoActiveAccess.selector);
        policy.recordAccess(ASSET, jane, keccak256("req"));
    }

    function test_AccessNeverOutlivesCredential() public {
        vm.prank(uniA);
        creds.issue(CRED, jane, RESEARCHER, uint64(block.timestamp + 5 days));
        vm.prank(instB);
        policy.grantAccess(ASSET, jane, CRED, 30 days);
        assertEq(policy.grantOf(ASSET, jane).expiresAt, uint64(block.timestamp + 5 days));
    }

    function test_OwnerCanRevokeAccess() public {
        _issueJane();
        vm.startPrank(instB);
        policy.grantAccess(ASSET, jane, CRED, 30 days);
        policy.revokeAccess(ASSET, jane, "project ended");
        vm.stopPrank();
        assertEq(uint8(policy.accessStatus(ASSET, jane)), uint8(AccessPolicy.AccessStatus.Revoked));
    }

    // ---------------------------------------------------------------- DID + signatures

    function test_GaslessAnchorWithSignature() public {
        bytes32 doc = keccak256("did-doc");
        bytes memory sig = _sign(janeKey, dids.anchorDigest(jane, doc, "https://inbox"));
        vm.prank(instB); // relayer pays gas
        dids.anchorWithSig(jane, doc, "https://inbox", sig);
        (DIDRegistry.DIDRecord memory r,,) = dids.resolve(jane);
        assertEq(r.docHash, doc);
        assertEq(dids.nonces(jane), 1);
    }

    function test_SignatureReplayRejected() public {
        bytes32 doc = keccak256("did-doc");
        bytes memory sig = _sign(janeKey, dids.anchorDigest(jane, doc, "x"));
        dids.anchorWithSig(jane, doc, "x", sig);
        vm.expectRevert(DIDRegistry.BadSignature.selector);
        dids.anchorWithSig(jane, doc, "x", sig); // same signature again
    }

    function test_ForeignSignatureRejected() public {
        bytes32 doc = keccak256("evil-doc");
        bytes memory sig = _sign(malloryKey, dids.anchorDigest(jane, doc, "x"));
        vm.expectRevert(DIDRegistry.BadSignature.selector);
        dids.anchorWithSig(jane, doc, "x", sig);
    }

    function test_MalleableSignatureRejected() public {
        bytes32 doc = keccak256("did-doc");
        bytes32 digest = dids.anchorDigest(jane, doc, "x");
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(janeKey, h);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 sFlipped = bytes32(n - uint256(s));
        uint8 vFlipped = v == 27 ? 28 : 27;
        vm.expectRevert(DIDRegistry.BadSignature.selector);
        dids.anchorWithSig(jane, doc, "x", abi.encodePacked(r, sFlipped, vFlipped));
    }

    function test_KeyRotationLocksOutOldKey() public {
        (address newKey,) = makeAddrAndKey("JaneNewPhone");
        bytes memory sig = _sign(janeKey, dids.controllerDigest(jane, newKey));
        dids.changeControllerWithSig(jane, newKey, sig);
        assertEq(dids.controllerOf(jane), newKey);
        // old (stolen) key can no longer act for the identity
        bytes memory oldSig = _sign(janeKey, dids.anchorDigest(jane, keccak256("x"), "x"));
        vm.expectRevert(DIDRegistry.BadSignature.selector);
        dids.anchorWithSig(jane, keccak256("x"), "x", oldSig);
    }

    function test_DeactivatedDIDLosesAccess() public {
        _issueJane();
        vm.prank(instB);
        policy.grantAccess(ASSET, jane, CRED, 30 days);
        vm.prank(jane);
        dids.deactivate(jane);
        assertEq(uint8(policy.accessStatus(ASSET, jane)), uint8(AccessPolicy.AccessStatus.DIDDeactivated));
    }

    // ---------------------------------------------------------------- assets

    function test_AssetIntegrityAndHistory() public {
        assertTrue(assets.verifyIntegrity(ASSET, sha256("dataset")));
        assertFalse(assets.verifyIntegrity(ASSET, sha256("dataset-tampered")));
        vm.prank(instB);
        assets.transfer(ASSET, uniA);
        assertEq(assets.history(ASSET).length, 2);
    }

    function test_NonMemberCannotRegisterAsset() public {
        vm.prank(mallory);
        vm.expectRevert(AssetRegistry.NotMember.selector);
        assets.register(keccak256("x"), bytes32(0), "cid", "x");
    }

    function test_CannotTransferAssetToOutsider() public {
        vm.prank(instB);
        vm.expectRevert(AssetRegistry.NotMember.selector);
        assets.transfer(ASSET, mallory);
    }

    // ---------------------------------------------------------------- fuzz

    function testFuzz_RandomCredentialNeverGrantsAccess(bytes32 randomCred, address who) public {
        vm.assume(randomCred != CRED);
        vm.prank(instB);
        vm.expectRevert(AccessPolicy.CredentialNotValid.selector);
        policy.grantAccess(ASSET, who, randomCred, 1 days);
    }
}
