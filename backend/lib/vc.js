/*
 * W3C-style Verifiable Credentials + Verifiable Presentations.
 *
 * Issue:   issuer builds the credential JSON, credId = keccak256(canonical(credential)),
 *          signs credId with its key (EIP-191), anchors credId on-chain (no personal data).
 * Verify:  every check is reported separately so the UI (and an auditor) can see exactly
 *          which security control passed or stopped a request.
 */
const ethers = require("./ethers");
const P = require("../../shared/protocol");
const chain = require("./chain");
const challenges = require("./challenges");

const VC_CONTEXT = ["https://www.w3.org/ns/credentials/v2"];
const PROOF_TYPE = "EcdsaSecp256k1RecoverySignature2020";

async function issueCredential({ issuerOrgId, subjectAddress, type, claims, validDays }) {
  const d = chain.getDeployment();
  const nowTs = await chain.now();
  const issuerAddr = d.orgs[issuerOrgId].address;
  const validUntil = nowTs + Math.round(validDays * 86400);

  const credential = {
    "@context": VC_CONTEXT,
    type: ["VerifiableCredential", type],
    issuer: { id: P.didFor(d.chainId, issuerAddr), name: d.orgs[issuerOrgId].name },
    validFrom: new Date(nowTs * 1000).toISOString(),
    validUntil: new Date(validUntil * 1000).toISOString(),
    credentialSubject: { id: P.didFor(d.chainId, subjectAddress), ...claims },
    credentialStatus: {
      type: "TrustIDOnChainStatus",
      registry: "eip155:" + d.chainId + ":" + d.contracts.CredentialRegistry,
    },
    nonce: ethers.hexlify(ethers.randomBytes(16)), // makes every credential id unique
  };
  const credId = P.credentialId(credential);
  const signature = await chain.wallets[issuerOrgId].signer.signMessage(ethers.getBytes(credId));
  const vc = {
    ...credential,
    proof: {
      type: PROOF_TYPE,
      created: new Date(nowTs * 1000).toISOString(),
      verificationMethod: credential.issuer.id + "#controller",
      proofPurpose: "assertionMethod",
      proofValue: signature,
    },
  };
  const receipt = await chain.send(
    issuerOrgId,
    "CredentialRegistry",
    "issue",
    [credId, subjectAddress, P.credTypeHash(type), validUntil],
    "credential issuance"
  );
  return { credId, vc, receipt, validUntil };
}

function check(list, id, label, pass, detail) {
  list.push({ id, label, pass: !!pass, detail: detail || null });
  return !!pass;
}

/** Verifies a single credential (integrity, issuer signature, trust, on-chain status, dates). */
async function verifyCredential(vc, checks) {
  const d = chain.getDeployment();
  let credId = null;
  let issuerAddr = null;
  let subjectAddr = null;
  let type = null;

  try {
    if (!vc || typeof vc !== "object" || !vc.proof || !vc.credentialSubject) throw new Error("not a credential");
    issuerAddr = P.parseDid(vc.issuer && vc.issuer.id).address;
    subjectAddr = P.parseDid(vc.credentialSubject.id).address;
    type = Array.isArray(vc.type) ? vc.type.find((t) => t !== "VerifiableCredential") : null;
    credId = P.credentialId(vc);
    check(checks, "vc.format", "Credential is well-formed (W3C VC 2.0 structure, valid DIDs)", true, "credId " + credId);
  } catch (e) {
    check(checks, "vc.format", "Credential is well-formed (W3C VC 2.0 structure, valid DIDs)", false, e.message);
    return { ok: false };
  }

  let signer = null;
  try {
    signer = ethers.verifyMessage(ethers.getBytes(credId), vc.proof.proofValue);
  } catch (_) {}
  const sigOk = signer && signer.toLowerCase() === issuerAddr.toLowerCase();
  check(
    checks,
    "vc.signature",
    "Issuer's digital signature is valid and content is unmodified",
    sigOk,
    sigOk ? "signed by " + vc.issuer.id : signer ? "signature belongs to " + signer + ", not the claimed issuer (content altered or forged)" : "unreadable signature"
  );

  const trust = chain.c("TrustRegistry");
  const issuerTrusted = await trust.hasRole(await trust.ISSUER(), issuerAddr);
  const org = await trust.organization(issuerAddr);
  check(
    checks,
    "issuer.trusted",
    "Issuer is a trusted ISSUER in the consortium registry (on-chain RBAC)",
    issuerTrusted,
    issuerTrusted ? org.name : "address " + issuerAddr + " has no active ISSUER role"
  );

  const reg = chain.c("CredentialRegistry");
  const onchain = await reg.get(credId);
  const statusCode = Number(await reg.status(credId));
  const status = chain.CRED_STATUS[statusCode];
  check(
    checks,
    "vc.status",
    "Credential is anchored on-chain and not revoked / expired",
    statusCode === 0,
    statusCode === 0 ? "status: Valid" : "status: " + status
  );

  const consistent =
    statusCode !== 1 &&
    onchain.issuer.toLowerCase() === issuerAddr.toLowerCase() &&
    onchain.subject.toLowerCase() === subjectAddr.toLowerCase() &&
    onchain.credType === P.credTypeHash(type || "");
  check(
    checks,
    "vc.anchor",
    "On-chain record matches credential (issuer, subject, type)",
    consistent,
    statusCode === 1 ? "no on-chain record for this credential hash" : consistent ? null : "on-chain record disagrees with the presented credential"
  );

  const nowTs = await chain.now();
  const until = Date.parse(vc.validUntil) / 1000;
  const from = Date.parse(vc.validFrom) / 1000;
  const datesOk = Number.isFinite(until) && Number.isFinite(from) && from <= nowTs + 60 && nowTs < until;
  check(checks, "vc.dates", "Within validity period", datesOk, "valid until " + vc.validUntil);

  return {
    ok: checks.every((c) => c.pass),
    credId,
    issuerAddr,
    subjectAddr,
    type,
    claims: vc.credentialSubject,
    status,
  };
}

/**
 * Verifies a presentation made in answer to one of our challenges:
 * freshness (anti-replay) + holder binding (anti-theft) + the credential itself.
 */
async function verifyPresentation(vp, { purpose, resource }) {
  const checks = [];
  const d = chain.getDeployment();

  // 1. freshness: challenge must be ours, for this resource, unused, unexpired
  try {
    challenges.consume(vp && vp.proof && vp.proof.challenge, purpose, resource);
    check(checks, "vp.challenge", "Fresh one-time challenge (replay protection)", true);
  } catch (e) {
    check(checks, "vp.challenge", "Fresh one-time challenge (replay protection)", false, e.message);
    return { ok: false, checks };
  }
  const domainOk = vp.proof.domain === d.orgs.instituteB.did;
  check(checks, "vp.domain", "Presentation is addressed to this verifier (domain binding)", domainOk, vp.proof.domain);

  // 2. holder binding: presentation must be signed by the CURRENT controller key of the holder DID
  let holderAddr = null;
  try {
    holderAddr = P.parseDid(vp.holder).address;
  } catch (e) {
    check(checks, "vp.holder", "Holder signed the presentation with their DID key", false, e.message);
    return { ok: false, checks };
  }
  const didReg = chain.c("DIDRegistry");
  const controller = await didReg.controllerOf(holderAddr);
  const didActive = await didReg.isActive(holderAddr);
  let signer = null;
  try {
    signer = ethers.verifyMessage(ethers.getBytes(P.presentationDigest(vp)), vp.proof.proofValue);
  } catch (_) {}
  const holderSigOk = !!signer && signer.toLowerCase() === controller.toLowerCase();
  check(
    checks,
    "vp.holder",
    "Holder signed the presentation with their DID key",
    holderSigOk,
    holderSigOk ? "signed by controller of " + vp.holder : "signature from " + (signer || "unknown") + " — not the holder's key"
  );
  check(checks, "did.active", "Holder DID is active (not deactivated)", didActive);

  const vc = Array.isArray(vp.verifiableCredential) ? vp.verifiableCredential[0] : null;
  const subjectMatches = !!vc && vc.credentialSubject && vc.credentialSubject.id === vp.holder;
  check(
    checks,
    "vp.subject",
    "Credential was issued to the presenter (stolen-credential protection)",
    subjectMatches,
    subjectMatches ? null : "credential subject " + (vc && vc.credentialSubject && vc.credentialSubject.id) + " ≠ presenter " + vp.holder
  );

  const cred = await verifyCredential(vc, checks);
  return { ok: checks.every((c) => c.pass), checks, holderAddr, ...cred };
}

/** Challenge-response login for a DID (used for inbox and downloads). */
async function verifyDidLogin({ address, challenge, signature, purpose, resource }) {
  const d = chain.getDeployment();
  const addr = ethers.getAddress(address);
  const did = P.didFor(d.chainId, addr);
  challenges.consume(challenge, purpose, resource);
  const msg = P.loginMessage({ purpose, did, challenge, resource });
  let signer = null;
  try {
    signer = ethers.verifyMessage(msg, signature);
  } catch (_) {}
  const controller = await chain.c("DIDRegistry").controllerOf(addr);
  if (!signer || signer.toLowerCase() !== controller.toLowerCase()) {
    const { AppError } = require("./errors");
    throw new AppError(401, "BAD_SIGNATURE", "Signature does not come from the DID's controller key", { signer, controller });
  }
  return { address: addr, did };
}

module.exports = { issueCredential, verifyCredential, verifyPresentation, verifyDidLogin };
