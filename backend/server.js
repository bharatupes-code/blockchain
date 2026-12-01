/*
 * TrustID API gateway
 *   - Organization consoles (University A issuer, Research Institute B verifier/asset owner, auditor)
 *     authenticate with API keys.
 *   - Individuals (wallet holders) never have passwords: they authenticate by signing one-time
 *     challenges with their DID key.
 */
const http = require("http");
const ethers = require("./lib/ethers");
const config = require("./lib/config");
const chain = require("./lib/chain");
const db = require("./lib/db");
const storage = require("./lib/storage");
const cryptoLib = require("./lib/crypto");
const challenges = require("./lib/challenges");
const vcLib = require("./lib/vc");
const policyEngine = require("./lib/policy");
const P = require("../shared/protocol");
const { AppError, bad, notFound, forbidden } = require("./lib/errors");
const H = require("./lib/http");

const router = H.createRouter();
const DAY = 86400;

// ================================================================= helpers

const asAddress = (v, field = "address") => {
  try {
    if (typeof v === "string" && v.startsWith("did:")) return P.parseDid(v).address;
    return ethers.getAddress(v);
  } catch (_) {
    throw bad(`Invalid ${field}`);
  }
};
const asBytes32 = (v, field) => {
  if (typeof v !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(v)) throw bad(`Invalid ${field}`);
  return v.toLowerCase();
};
const str = (v, field, max = 200, required = true) => {
  if (v === undefined || v === null || v === "") {
    if (required) throw bad(`${field} is required`);
    return "";
  }
  if (typeof v !== "string" || v.length > max) throw bad(`${field} must be a string up to ${max} chars`);
  return v.trim();
};

function labelFor(address, book) {
  if (!address) return null;
  const a = String(address).toLowerCase();
  if (book[a]) return book[a].label;
  const doc = db.get("didDocs", a);
  if (doc && doc.document.alsoKnownAs) return doc.document.alsoKnownAs[0];
  return null;
}

async function assetView(assetId) {
  const a = await chain.c("AssetRegistry").get(assetId);
  if (Number(a.createdAt) === 0) return null;
  const p = await chain.c("AccessPolicy").policyOf(assetId);
  const meta = db.get("assets", assetId) || {};
  const book = chain.addressBook();
  return {
    assetId,
    name: a.name,
    owner: a.owner,
    ownerName: labelFor(a.owner, book),
    contentHash: a.contentHash,
    cid: a.cid,
    version: Number(a.version),
    active: a.active,
    createdAt: Number(a.createdAt),
    description: meta.description || "",
    filename: meta.filename,
    mimeType: meta.mimeType,
    size: meta.size,
    policy: {
      credentialType: meta.credentialType,
      requiredIssuer: p.requiredIssuer,
      requiredIssuerName: labelFor(p.requiredIssuer, book),
      maxDays: Number(p.maxDuration) / DAY,
      rules: meta.rules || [],
      ruleText: (meta.rules || []).map(policyEngine.describe),
    },
  };
}

// ================================================================= network / status

router.get("/api/health", async () => {
  const block = await chain.provider.getBlockNumber();
  return { ok: true, block };
});

router.get("/api/network", async () => {
  const d = chain.getDeployment();
  const trust = chain.c("TrustRegistry");
  const roleNames = ["GOVERNOR", "ISSUER", "VERIFIER", "AUDITOR"];
  const roleIds = Object.fromEntries(await Promise.all(roleNames.map(async (r) => [r, await trust[r]()])));
  const orgs = [];
  for (const addr of await trust.members()) {
    const o = await trust.organization(addr);
    const roles = [];
    for (const r of roleNames) if (await trust.hasRole(roleIds[r], addr)) roles.push(r);
    orgs.push({ address: addr, name: o.name, did: o.did, active: o.active, roles });
  }
  const reg = chain.c("CredentialRegistry");
  const block = await chain.provider.getBlock("latest");
  return {
    chainId: d.chainId,
    rpc: config.RPC_URL,
    blockNumber: block.number,
    chainTime: Number(block.timestamp),
    contracts: d.contracts,
    deploymentId: d.deploymentId,
    orgs,
    stats: {
      credentialsIssued: Number(await reg.totalIssued()),
      credentialsRevoked: Number(await reg.totalRevoked()),
      assets: (await chain.c("AssetRegistry").allAssets()).length,
    },
    demoMode: config.DEMO_MODE,
  };
});

// ================================================================= DIDs (gasless, relayed)

router.get("/api/did/:address", async ({ params }) => {
  const d = chain.getDeployment();
  const addr = asAddress(params.address);
  const [record, controller, nonce] = await chain.c("DIDRegistry").resolve(addr);
  const stored = db.get("didDocs", addr.toLowerCase());
  const docHashOnChain = record.docHash;
  const docIntegrity = stored ? P.keccakJson(stored.document) === docHashOnChain : null;
  return {
    did: P.didFor(d.chainId, addr),
    address: addr,
    controller,
    nonce: Number(nonce),
    anchored: docHashOnChain !== ethers.ZeroHash,
    deactivated: record.deactivated,
    docHash: docHashOnChain,
    serviceEndpoint: record.serviceEndpoint,
    updatedAt: Number(record.updatedAt),
    document: stored ? stored.document : null,
    documentMatchesChain: docIntegrity,
  };
});

router.post(
  "/api/did/anchor",
  async ({ body }) => {
    const d = chain.getDeployment();
    const addr = asAddress(body.address);
    const document = body.document;
    if (!document || document.id !== P.didFor(d.chainId, addr)) throw bad("DID document id must match the address");
    const docHash = P.keccakJson(document);
    const endpoint = (document.service && document.service[0] && document.service[0].serviceEndpoint) || "";
    // relayer (consortium) pays gas; the contract verifies the user's signature + nonce
    const receipt = await chain.send("governor", "DIDRegistry", "anchorWithSig", [addr, docHash, endpoint, body.signature], "DID anchoring");
    db.set("didDocs", addr.toLowerCase(), { document, docHash, anchoredAt: Date.now() });
    return { did: document.id, docHash, receipt };
  },
  { rate: 20 }
);

router.post(
  "/api/did/rotate",
  async ({ body }) => {
    const addr = asAddress(body.address);
    const newController = asAddress(body.newController, "newController");
    const receipt = await chain.send("governor", "DIDRegistry", "changeControllerWithSig", [addr, newController, body.signature], "key rotation");
    return { identity: addr, newController, receipt };
  },
  { rate: 10 }
);

// ================================================================= challenges (public)

router.post(
  "/api/challenges",
  async ({ body }) => {
    const purpose = str(body.purpose, "purpose", 40);
    const allowed = ["inbox", "present", "download"];
    if (!allowed.includes(purpose)) throw bad("purpose must be one of " + allowed.join(", "));
    const resource = body.resource ? str(body.resource, "resource", 100) : null;
    const d = chain.getDeployment();
    return { ...challenges.issue(purpose, resource), domain: d.orgs.instituteB.did, purpose, resource };
  },
  { rate: 60 }
);

// ================================================================= holder inbox (signature login)

router.post(
  "/api/inbox",
  async ({ body }) => {
    const { address } = await vcLib.verifyDidLogin({
      address: asAddress(body.address),
      challenge: body.challenge,
      signature: body.signature,
      purpose: "inbox",
      resource: null,
    });
    const creds = db
      .list("credentials")
      .filter((c) => c.subject.toLowerCase() === address.toLowerCase())
      .map((c) => ({ credId: c.credId, vc: c.vc, issuedAt: c.issuedAt }));
    return { credentials: creds };
  },
  { rate: 30 }
);

// ================================================================= issuer console (University A)

router.post("/api/issuer/credentials", async ({ req, body }) => {
  const orgId = H.requireOrg(req, ["universityA"]);
  const subject = asAddress(body.subject, "subject");
  const type = str(body.type || "ResearcherCredential", "type", 60);
  if (!/^[A-Za-z][A-Za-z0-9]{2,59}$/.test(type)) throw bad("type must be alphanumeric");
  const c = body.claims || {};
  const claims = {
    name: str(c.name, "claims.name", 100),
    role: str(c.role, "claims.role", 50),
    department: str(c.department, "claims.department", 80),
    clearanceLevel: Number.isInteger(c.clearanceLevel) ? c.clearanceLevel : Number(c.clearanceLevel || 1),
    memberId: str(c.memberId, "claims.memberId", 40, false) || undefined,
  };
  if (!Number.isInteger(claims.clearanceLevel) || claims.clearanceLevel < 0 || claims.clearanceLevel > 5) throw bad("clearanceLevel must be 0–5");
  const validDays = Number(body.validDays || 365);
  if (!(validDays > 0 && validDays <= 3650)) throw bad("validDays must be between 1 and 3650");

  const { credId, vc, receipt } = await vcLib.issueCredential({ issuerOrgId: orgId, subjectAddress: subject, type, claims, validDays });
  db.set("credentials", credId, { credId, vc, subject, issuer: orgId, type, issuedAt: Date.now() });
  return { credId, vc, receipt };
});

router.get("/api/issuer/credentials", async ({ req }) => {
  H.requireOrg(req, ["universityA", "auditor"]);
  const reg = chain.c("CredentialRegistry");
  const out = [];
  for (const c of db.list("credentials")) {
    const status = chain.CRED_STATUS[Number(await reg.status(c.credId))];
    out.push({
      credId: c.credId,
      type: c.type,
      subject: c.vc.credentialSubject.id,
      name: c.vc.credentialSubject.name,
      role: c.vc.credentialSubject.role,
      department: c.vc.credentialSubject.department,
      clearanceLevel: c.vc.credentialSubject.clearanceLevel,
      validUntil: c.vc.validUntil,
      status,
    });
  }
  return { credentials: out.reverse() };
});

router.post("/api/issuer/credentials/:credId/revoke", async ({ req, params, body }) => {
  const orgId = H.requireOrg(req, ["universityA"]);
  const credId = asBytes32(params.credId, "credId");
  const reason = str(body.reason || "revoked by issuer", "reason", 140);
  const receipt = await chain.send(orgId, "CredentialRegistry", "revoke", [credId, reason], "credential revocation");
  return { credId, revoked: true, receipt };
});

// public status lookup — on-chain data only, no personal information
router.get("/api/credentials/:credId/status", async ({ params }) => {
  const credId = asBytes32(params.credId, "credId");
  const reg = chain.c("CredentialRegistry");
  const c = await reg.get(credId);
  return {
    credId,
    status: chain.CRED_STATUS[Number(await reg.status(credId))],
    issuer: c.issuer,
    expiresAt: Number(c.expiresAt),
    revoked: c.revoked,
  };
});

// ================================================================= assets (Research Institute B)

router.get("/api/assets", async () => {
  const ids = await chain.c("AssetRegistry").allAssets();
  const assets = [];
  for (const id of ids) assets.push(await assetView(id));
  return { assets: assets.reverse() };
});

router.post(
  "/api/assets",
  async ({ req, body }) => {
    const orgId = H.requireOrg(req, ["instituteB"]);
    const owner = chain.orgAddress(orgId);
    const name = str(body.name, "name", 100);
    const description = str(body.description, "description", 400, false);
    const filename = str(body.filename || "dataset.bin", "filename", 120).replace(/[^\w.\- ]/g, "_");
    const mimeType = str(body.mimeType || "application/octet-stream", "mimeType", 100);
    if (typeof body.contentBase64 !== "string") throw bad("contentBase64 is required");
    const plaintext = Buffer.from(body.contentBase64, "base64");
    if (!plaintext.length) throw bad("file is empty");
    if (plaintext.length > config.MAX_UPLOAD_BYTES) throw bad("file too large for the prototype (10 MB max)");

    const pol = body.policy || {};
    const credentialType = str(pol.credentialType || "ResearcherCredential", "policy.credentialType", 60);
    const maxDays = Number(pol.maxDays || 30);
    if (!(maxDays > 0 && maxDays <= 365)) throw bad("policy.maxDays must be 1–365");
    const requiredIssuer = pol.requiredIssuer ? asAddress(pol.requiredIssuer, "policy.requiredIssuer") : ethers.ZeroAddress;
    let rules;
    try {
      rules = policyEngine.validateRules(pol.rules || []);
    } catch (e) {
      throw bad(e.message);
    }

    const assetId = ethers.keccak256(ethers.concat([owner, ethers.randomBytes(32)]));
    const contentHash = cryptoLib.sha256Hex(plaintext);
    const { ciphertext, envelope } = cryptoLib.encryptDocument(plaintext, assetId);
    const cid = storage.put(ciphertext);

    const r1 = await chain.send(orgId, "AssetRegistry", "register", [assetId, contentHash, cid, name], "asset registration");
    const r2 = await chain.send(orgId, "AccessPolicy", "setPolicy", [assetId, P.credTypeHash(credentialType), requiredIssuer, Math.round(maxDays * DAY)], "policy setup");
    db.set("assets", assetId, { assetId, description, filename, mimeType, size: plaintext.length, envelope, credentialType, rules, createdAt: Date.now() });
    return { asset: await assetView(assetId), receipts: [r1, r2], encryption: { alg: envelope.alg, cid, contentHash } };
  },
  { bodyLimit: 15 * 1024 * 1024 }
);

router.get("/api/assets/:id/grants", async ({ req, params }) => {
  H.requireOrg(req, ["instituteB", "auditor"]);
  const assetId = asBytes32(params.id, "asset id");
  const events = (await chain.auditEvents()).filter((e) => e.event === "AccessGranted" && e.args.assetId.toLowerCase() === assetId);
  const seen = new Set();
  const policy = chain.c("AccessPolicy");
  const out = [];
  for (const e of events.reverse()) {
    const g = e.args.grantee;
    if (seen.has(g)) continue;
    seen.add(g);
    const grant = await policy.grantOf(assetId, g);
    const status = chain.ACCESS_STATUS[Number(await policy.accessStatus(assetId, g))];
    out.push({ grantee: g, label: labelFor(g, chain.addressBook()), credId: grant.credId, expiresAt: Number(grant.expiresAt), status });
  }
  return { grants: out };
});

router.post("/api/assets/:id/revoke-access", async ({ req, params, body }) => {
  const orgId = H.requireOrg(req, ["instituteB"]);
  const assetId = asBytes32(params.id, "asset id");
  const grantee = asAddress(body.grantee, "grantee");
  const reason = str(body.reason || "revoked by asset owner", "reason", 140);
  const receipt = await chain.send(orgId, "AccessPolicy", "revokeAccess", [assetId, grantee, reason], "access revocation");
  return { revoked: true, receipt };
});

// ================================================================= verifier: present credential -> policy -> on-chain grant

router.post(
  "/api/verifier/presentations",
  async ({ body }) => {
    const assetId = asBytes32(body.assetId, "assetId");
    const asset = await assetView(assetId);
    if (!asset) throw notFound("Unknown asset");
    const v = await vcLib.verifyPresentation(body.presentation, { purpose: "present", resource: assetId });
    const checks = v.checks;
    if (!v.credId) {
      return { status: 403, body: { verified: false, checks, error: { code: "ACCESS_DENIED", message: "Presentation rejected" } } };
    }

    // ABAC part 1 (credential type + issuer) — mirrors what the contract will enforce
    const typeOk = v.type === asset.policy.credentialType;
    checks.push({ id: "policy.type", label: `Credential type is ${asset.policy.credentialType}`, pass: typeOk, detail: v.type });
    if (asset.policy.requiredIssuer !== ethers.ZeroAddress) {
      const issuerOk = !!v.issuerAddr && v.issuerAddr.toLowerCase() === asset.policy.requiredIssuer.toLowerCase();
      checks.push({ id: "policy.issuer", label: `Issued by ${asset.policy.requiredIssuerName || asset.policy.requiredIssuer}`, pass: issuerOk });
    }
    // ABAC part 2 — attribute rules on signed claims (kept off-chain for privacy)
    const abac = policyEngine.evaluate(asset.policy.rules, v.claims || {});
    for (const r of abac.results) checks.push({ id: "abac", label: "ABAC rule: " + r.rule, pass: r.pass, detail: "credential says: " + JSON.stringify(r.actual) });

    const allowed = checks.every((c) => c.pass);
    if (!allowed) {
      const failed = checks.filter((c) => !c.pass).map((c) => c.id);
      if (v.holderAddr) {
        await chain.send("instituteB", "AccessPolicy", "recordDenied", [assetId, v.holderAddr, "presentation in this DID's name rejected: " + failed.join(", ")], "audit log").catch(() => {});
      }
      return { status: 403, body: { verified: false, checks, error: { code: "ACCESS_DENIED", message: "Presentation rejected" } } };
    }

    // the contract re-checks the credential on-chain before granting (defense in depth)
    const duration = Math.round(asset.policy.maxDays * DAY);
    const receipt = await chain.send("instituteB", "AccessPolicy", "grantAccess", [assetId, v.holderAddr, v.credId, duration], "access grant");
    const grant = await chain.c("AccessPolicy").grantOf(assetId, v.holderAddr);
    return { verified: true, checks, grant: { assetId, grantee: v.holderAddr, expiresAt: Number(grant.expiresAt), receipt } };
  },
  { rate: 30, bodyLimit: 200 * 1024 }
);

// ================================================================= download (signature login + live on-chain check)

router.post(
  "/api/assets/:id/download",
  async ({ params, body }) => {
    const assetId = asBytes32(params.id, "asset id");
    const meta = db.get("assets", assetId);
    if (!meta) throw notFound("Unknown asset");
    const { address } = await vcLib.verifyDidLogin({
      address: asAddress(body.address),
      challenge: body.challenge,
      signature: body.signature,
      purpose: "download",
      resource: assetId,
    });
    const policy = chain.c("AccessPolicy");
    const statusCode = Number(await policy.accessStatus(assetId, address));
    const status = chain.ACCESS_STATUS[statusCode];
    if (statusCode !== 0) {
      await chain.send("instituteB", "AccessPolicy", "recordDenied", [assetId, address, "download blocked: " + status], "audit log").catch(() => {});
      throw forbidden("Access denied by on-chain policy: " + status, { accessStatus: status });
    }
    const a = await chain.c("AssetRegistry").get(assetId);
    let plaintext;
    const integrity = [];
    try {
      const ct = storage.get(a.cid);
      integrity.push({ label: "Ciphertext matches its content address (storage integrity)", pass: true });
      plaintext = cryptoLib.decryptDocument(ct, meta.envelope, assetId);
      integrity.push({ label: "AES-256-GCM authentication tag valid", pass: true });
    } catch (e) {
      const reason = e.code === "STORAGE_TAMPERED" ? "storage tampering detected" : "decryption/authentication failed";
      await chain.send("instituteB", "AccessPolicy", "recordDenied", [assetId, address, reason], "audit log").catch(() => {});
      throw new AppError(409, "INTEGRITY_FAILURE", "Integrity check failed: " + reason + ". File was NOT served.");
    }
    const hash = cryptoLib.sha256Hex(plaintext);
    const hashOk = hash === a.contentHash;
    integrity.push({ label: "SHA-256 of decrypted file equals on-chain hash", pass: hashOk, detail: hash });
    if (!hashOk) throw new AppError(409, "INTEGRITY_FAILURE", "Decrypted content does not match the on-chain hash");

    const requestHash = ethers.keccak256(ethers.toUtf8Bytes(assetId + address + body.challenge));
    const receipt = await chain.send("instituteB", "AccessPolicy", "recordAccess", [assetId, address, requestHash], "access log");
    return {
      filename: meta.filename,
      mimeType: meta.mimeType,
      contentBase64: plaintext.toString("base64"),
      integrity,
      auditReceipt: receipt,
    };
  },
  { rate: 30 }
);

// ================================================================= audit

router.get("/api/audit", async () => {
  const book = chain.addressBook();
  const events = await chain.auditEvents();
  const credNames = Object.fromEntries(db.list("credentials").map((c) => [c.credId.toLowerCase(), c.vc.credentialSubject.name]));
  const assetNames = {};
  for (const e of events) if (e.event === "AssetRegistered") assetNames[e.args.assetId.toLowerCase()] = e.args.name;
  for (const e of events) {
    e.labels = {};
    for (const [k, v] of Object.entries(e.args)) {
      if (typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v)) e.labels[k] = labelFor(v, book);
      if (typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v)) {
        if (credNames[v.toLowerCase()]) e.labels[k] = "credential of " + credNames[v.toLowerCase()];
        if (assetNames[v.toLowerCase()]) e.labels[k] = assetNames[v.toLowerCase()];
      }
    }
  }
  return { events: events.reverse() };
});

router.get("/api/audit/assets/:id/integrity", async ({ req, params }) => {
  H.requireOrg(req, ["auditor", "instituteB", "governor"]);
  const assetId = asBytes32(params.id, "asset id");
  const meta = db.get("assets", assetId);
  if (!meta) throw notFound("Unknown asset");
  const a = await chain.c("AssetRegistry").get(assetId);
  const report = { assetId, onChainHash: a.contentHash, cid: a.cid, checks: [] };
  try {
    const ct = storage.get(a.cid);
    report.checks.push({ label: "Storage integrity (content address)", pass: true });
    const pt = cryptoLib.decryptDocument(ct, meta.envelope, assetId);
    report.checks.push({ label: "Encryption authentication tag", pass: true });
    const h = cryptoLib.sha256Hex(pt);
    report.checks.push({ label: "Content hash equals on-chain record", pass: h === a.contentHash, detail: h });
  } catch (e) {
    report.checks.push({ label: "Storage / decryption", pass: false, detail: e.message });
  }
  report.ok = report.checks.every((c) => c.pass);
  return report;
});

// ================================================================= demo controls + attack lab (DEMO_MODE only)

function demoOnly() {
  if (!config.DEMO_MODE) throw forbidden("Demo endpoints are disabled (DEMO_MODE=false)");
}

router.get("/api/demo/session", async () => {
  demoOnly();
  // In a real deployment each organization logs in to its own console; the demo dashboard
  // plays all organizations at once, so it receives every org's API key.
  const keys = H.loadOrgKeys();
  const d = chain.getDeployment();
  return {
    orgs: Object.fromEntries(Object.entries(d.orgs).map(([id, o]) => [id, { ...o, apiKey: keys[id] }])),
    chainId: d.chainId,
    contracts: d.contracts,
    deploymentId: d.deploymentId,
  };
});

router.post("/api/demo/time-travel", async ({ body }) => {
  demoOnly();
  const days = Number(body.days);
  if (!(days > 0 && days <= 400)) throw bad("days must be 1–400");
  const t = await chain.advanceTime(Math.round(days * DAY));
  return { chainTime: t };
});

router.post("/api/attack/tamper-storage", async ({ body }) => {
  demoOnly();
  const assetId = asBytes32(body.assetId, "assetId");
  const a = await chain.c("AssetRegistry").get(assetId);
  if (Number(a.createdAt) === 0) throw notFound("Unknown asset");
  if (body.restore) storage.restore(a.cid);
  else storage.tamper(a.cid);
  return { tampered: !body.restore, cid: a.cid };
});

router.post("/api/attack/rogue-grant", async ({ body }) => {
  demoOnly();
  // Simulates a compromised Institute B backend trying to grant access without a valid credential.
  const assetId = asBytes32(body.assetId, "assetId");
  const grantee = asAddress(body.grantee, "grantee");
  const fakeCred = body.credId ? asBytes32(body.credId, "credId") : ethers.keccak256(ethers.toUtf8Bytes("forged-" + Date.now()));
  const sim = await chain.simulateFrom(chain.orgAddress("instituteB"), "AccessPolicy", "grantAccess", [assetId, grantee, fakeCred, 30 * DAY]);
  return { attempted: "AccessPolicy.grantAccess with a forged credential id", ...sim };
});

router.post("/api/attack/unauthorized-issue", async ({ body }) => {
  demoOnly();
  // An outsider (or a verifier) calls CredentialRegistry.issue directly.
  const from = body.from ? asAddress(body.from, "from") : ethers.Wallet.createRandom().address;
  const subject = asAddress(body.subject || from, "subject");
  const now = await chain.now();
  const sim = await chain.simulateFrom(from, "CredentialRegistry", "issue", [ethers.keccak256(ethers.randomBytes(32)), subject, P.credTypeHash("ResearcherCredential"), now + 365 * DAY]);
  return { attempted: "CredentialRegistry.issue from " + from, ...sim };
});

// ================================================================= server

const server = http.createServer(async (req, res) => {
  H.securityHeaders(res);
  const url = new URL(req.url, "http://localhost");
  const pathname = url.pathname;
  try {
    if (pathname.startsWith("/api/")) {
      const m = router.match(req.method, pathname);
      if (!m) throw notFound("No such endpoint");
      H.rateLimit(req, "global", 600);
      if (m.route.opts.rate) H.rateLimit(req, pathname.replace(/0x[0-9a-fA-F]+/g, ":id"), m.route.opts.rate);
      const body = await H.readJson(req, m.route.opts.bodyLimit || 64 * 1024);
      const out = await m.route.handler({ req, params: m.params, body: body || {}, query: url.searchParams });
      if (out && out.status && out.body) return H.sendJson(res, out.status, out.body);
      return H.sendJson(res, 200, out);
    }
    if (req.method !== "GET") throw notFound("Not found");
    if (pathname === "/vendor/ethers.umd.min.js") {
      if (H.serveStatic(res, __dirname + "/vendor", "ethers.umd.min.js")) return;
    }
    if (pathname.startsWith("/shared/")) {
      if (H.serveStatic(res, config.SHARED_DIR, pathname.slice("/shared/".length))) return;
    }
    if (H.serveStatic(res, config.FRONTEND_DIR, pathname === "/" ? "index.html" : pathname.slice(1))) return;
    throw notFound("Not found");
  } catch (e) {
    if (e instanceof AppError) {
      return H.sendJson(res, e.status, { error: { code: e.code, message: e.message, details: e.details || null } });
    }
    const unreachable = /ECONNREFUSED|fetch failed|could not detect network/i.test(String(e && e.message));
    if (!unreachable) console.error("[unhandled]", e);
    return H.sendJson(res, unreachable ? 503 : 500, {
      error: unreachable
        ? { code: "CHAIN_UNAVAILABLE", message: "Blockchain node is not reachable" }
        : { code: "INTERNAL", message: "Internal error" }, // no stack traces to clients
    });
  }
});

function start() {
  chain.loadDeployment();
  cryptoLib.loadKek();
  H.loadOrgKeys();
  return new Promise((resolve) =>
    server.listen(config.PORT, config.HOST, () => {
      console.log(`TrustID gateway  →  http://${config.HOST === "0.0.0.0" ? "localhost" : config.HOST}:${config.PORT}`);
      resolve(server);
    })
  );
}

if (require.main === module) start();
module.exports = { start, server };
