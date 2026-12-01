#!/usr/bin/env node
/*
 * End-to-end test + CLI demo. Runs against a live gateway (node scripts/start.js).
 * Plays the full "University A -> Research Institute B" scenario, then every attack in the
 * Attack Lab, and asserts that each attack is blocked by the expected control.
 *
 *   node scripts/e2e-test.js            (gateway at http://127.0.0.1:4000)
 *   BASE=http://host:port node scripts/e2e-test.js
 */
const ethers = require("../backend/lib/ethers");
const P = require("../shared/protocol");

const BASE = process.env.BASE || "http://127.0.0.1:4000";
let passed = 0;
let failed = 0;

const c = { g: (s) => `\x1b[32m${s}\x1b[0m`, r: (s) => `\x1b[31m${s}\x1b[0m`, d: (s) => `\x1b[2m${s}\x1b[0m`, b: (s) => `\x1b[1m${s}\x1b[0m` };

async function api(method, path, body, key) {
  const res = await fetch(BASE + path, {
    method,
    headers: { "Content-Type": "application/json", ...(key ? { Authorization: "Bearer " + key } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, ...json };
}

function expect(name, cond, info) {
  if (cond) {
    passed++;
    console.log("  " + c.g("✔") + " " + name + (info ? c.d("  — " + info) : ""));
  } else {
    failed++;
    console.log("  " + c.r("✘ " + name) + (info ? "  — " + info : ""));
  }
}

const failedIds = (r) => (r.checks || []).filter((x) => !x.pass).map((x) => x.id);

// ---------------------------------------------------------------- wallet helpers (same as browser wallet)
async function anchorDid(wallet, name, chainId, registry) {
  const doc = P.buildDidDocument(chainId, wallet.address, { displayName: name, serviceEndpoint: BASE + "/api/inbox" });
  const res = await api("GET", "/api/did/" + wallet.address);
  const digest = P.anchorDigest({
    chainId,
    registry,
    identity: wallet.address,
    docHash: P.keccakJson(doc),
    endpoint: doc.service[0].serviceEndpoint,
    nonce: res.nonce,
  });
  const signature = await wallet.signMessage(ethers.getBytes(digest));
  return api("POST", "/api/did/anchor", { address: wallet.address, document: doc, signature });
}

async function present(wallet, vc, assetId, chainId, opts = {}) {
  const ch = await api("POST", "/api/challenges", { purpose: "present", resource: assetId });
  const vp = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiablePresentation"],
    holder: opts.holderDid || P.didFor(chainId, wallet.address),
    verifiableCredential: [vc],
    proof: {
      type: "EcdsaSecp256k1RecoverySignature2020",
      created: new Date().toISOString(),
      challenge: ch.challenge,
      domain: ch.domain,
      proofPurpose: "authentication",
      verificationMethod: (opts.holderDid || P.didFor(chainId, wallet.address)) + "#controller",
    },
  };
  vp.proof.proofValue = await wallet.signMessage(ethers.getBytes(P.presentationDigest(vp)));
  const r = await api("POST", "/api/verifier/presentations", { assetId, presentation: vp });
  return { r, vp };
}

async function download(wallet, assetId, chainId) {
  const ch = await api("POST", "/api/challenges", { purpose: "download", resource: assetId });
  const msg = P.loginMessage({ purpose: "download", did: P.didFor(chainId, wallet.address), challenge: ch.challenge, resource: assetId });
  const signature = await wallet.signMessage(msg);
  return api("POST", `/api/assets/${assetId}/download`, { address: wallet.address, challenge: ch.challenge, signature });
}

(async () => {
  const s = await api("GET", "/api/demo/session");
  const K = Object.fromEntries(Object.entries(s.orgs).map(([id, o]) => [id, o.apiKey]));
  const chainId = s.chainId;
  const uniA = s.orgs.universityA.address;

  const jane = ethers.Wallet.createRandom();
  const mallory = ethers.Wallet.createRandom();

  console.log(c.b("\n▶ Demo scenario: University A → Research Institute B\n"));

  let r = await anchorDid(jane, "Jane Doe", chainId, s.contracts.DIDRegistry);
  expect("Jane anchors her DID on-chain without paying gas (signed meta-tx)", r.receipt && r.receipt.txHash, r.did);

  const csv = "sample_id,gene,expression\nS1,BRCA1,2.31\nS2,TP53,0.87\nS3,EGFR,1.45\n";
  r = await api(
    "POST",
    "/api/assets",
    {
      name: "Genomics Research Dataset 2026",
      description: "Protected dataset",
      filename: "genomics_2026.csv",
      mimeType: "text/csv",
      contentBase64: Buffer.from(csv).toString("base64"),
      policy: {
        credentialType: "ResearcherCredential",
        requiredIssuer: uniA,
        maxDays: 30,
        rules: [
          { attr: "role", op: "in", value: ["Researcher", "Faculty"] },
          { attr: "clearanceLevel", op: "gte", value: 2 },
        ],
      },
    },
    K.instituteB
  );
  const assetId = r.asset && r.asset.assetId;
  expect("Institute B uploads dataset: AES-256-GCM encrypted off-chain, SHA-256 hash on-chain", !!assetId, r.encryption && r.encryption.cid);

  r = await api(
    "POST",
    "/api/issuer/credentials",
    {
      subject: jane.address,
      type: "ResearcherCredential",
      claims: { name: "Jane Doe", role: "Researcher", department: "Biotechnology", clearanceLevel: 3, memberId: "UA-2026-0412" },
      validDays: 365,
    },
    K.universityA
  );
  const janeVc = r.vc;
  const janeCredId = r.credId;
  expect("1. University A issues Jane a signed Researcher credential (hash anchored on-chain)", !!janeVc, janeCredId);

  const ich = await api("POST", "/api/challenges", { purpose: "inbox" });
  const isig = await jane.signMessage(P.loginMessage({ purpose: "inbox", did: P.didFor(chainId, jane.address), challenge: ich.challenge }));
  r = await api("POST", "/api/inbox", { address: jane.address, challenge: ich.challenge, signature: isig });
  expect("2. Jane's wallet collects the credential (password-less signature login)", r.credentials && r.credentials.length === 1);

  const pres = await present(jane, janeVc, assetId, chainId);
  r = pres.r;
  expect("3. Institute B verifies issuer, signature, status, holder binding + ABAC rules", r.verified === true, `${r.checks && r.checks.length} checks passed`);
  expect("4. Policy engine grants 30-day access on-chain", r.grant && r.grant.receipt.txHash, r.grant && new Date(r.grant.expiresAt * 1000).toISOString());

  r = await download(jane, assetId, chainId);
  const got = r.contentBase64 && Buffer.from(r.contentBase64, "base64").toString();
  expect("Jane downloads: decrypted, integrity verified against on-chain hash", got === csv, r.integrity && r.integrity.map((x) => x.pass).join(","));

  r = await api("GET", "/api/audit");
  const evs = (r.events || []).map((e) => e.event);
  expect("5. Blockchain audit trail records grant + use", evs.includes("AccessGranted") && evs.includes("AccessUsed"), evs.length + " events");

  console.log(c.b("\n▶ Attack Lab — every attack must be blocked\n"));

  // A1 forged credential: Mallory signs a credential claiming to be from University A
  {
    const forged = JSON.parse(JSON.stringify(janeVc));
    forged.credentialSubject = { ...forged.credentialSubject, id: P.didFor(chainId, mallory.address), name: "Mallory" };
    forged.proof.proofValue = await mallory.signMessage(ethers.getBytes(P.credentialId(forged)));
    const { r } = await present(mallory, forged, assetId, chainId);
    const f = failedIds(r);
    expect("Forged credential (Mallory signs as 'University A') → blocked", r.verified === false && f.includes("vc.signature") && f.includes("vc.status"), f.join(", "));
  }
  // A2 tampered claims
  {
    const t = JSON.parse(JSON.stringify(janeVc));
    t.credentialSubject.clearanceLevel = 5;
    const { r } = await present(jane, t, assetId, chainId);
    expect("Tampered credential (clearance 3→5) → blocked by signature + hash", r.verified === false && failedIds(r).includes("vc.signature"), failedIds(r).join(", "));
  }
  // A3 stolen credential, presented by Mallory claiming to be Jane
  {
    const { r } = await present(mallory, janeVc, assetId, chainId, { holderDid: P.didFor(chainId, jane.address) });
    expect("Stolen credential (Mallory presents Jane's VC) → blocked by holder binding", r.verified === false && failedIds(r).includes("vp.holder"), failedIds(r).join(", "));
  }
  // A3b stolen credential, Mallory presents as herself
  {
    const { r } = await present(mallory, janeVc, assetId, chainId);
    expect("Stolen credential (presented under Mallory's own DID) → subject mismatch", r.verified === false && failedIds(r).includes("vp.subject"), failedIds(r).join(", "));
  }
  // A4 replay
  {
    const rr = await api("POST", "/api/verifier/presentations", { assetId, presentation: pres.vp });
    expect("Replay of Jane's earlier valid presentation → blocked (one-time challenge)", rr.verified === false && failedIds(rr).includes("vp.challenge"));
  }
  // A5 download without a grant
  {
    const rr = await download(mallory, assetId, chainId);
    expect("Download without access grant → denied by on-chain policy", rr.status === 403, rr.error && rr.error.message);
  }
  // A6 storage tampering
  {
    await api("POST", "/api/attack/tamper-storage", { assetId });
    const rr = await download(jane, assetId, chainId);
    expect("Tampered ciphertext in storage → integrity failure, file not served", rr.status === 409, rr.error && rr.error.message);
    await api("POST", "/api/attack/tamper-storage", { assetId, restore: true });
    const ok = await download(jane, assetId, chainId);
    expect("  (storage restored → download works again)", ok.status === 200);
  }
  // A7 compromised backend tries rogue grant
  {
    const rr = await api("POST", "/api/attack/rogue-grant", { assetId, grantee: mallory.address });
    expect("Compromised Institute B backend grants Mallory with fake credential → contract reverts", rr.reverted === true, rr.revert && rr.revert.name);
  }
  // A8 outsider issues credential directly on-chain
  {
    const rr = await api("POST", "/api/attack/unauthorized-issue", { from: mallory.address });
    expect("Outsider calls CredentialRegistry.issue → reverts (RBAC)", rr.reverted === true && rr.revert.name === "NotTrustedIssuer", rr.revert && rr.revert.name);
  }
  // A9 API without key / wrong org
  {
    const r1 = await api("POST", "/api/issuer/credentials", { subject: mallory.address, claims: {} });
    const r2 = await api("POST", "/api/issuer/credentials", { subject: mallory.address, claims: {} }, K.instituteB);
    expect("Issuer API without key → 401, with Institute B's key → 403", r1.status === 401 && r2.status === 403);
  }
  // A10 revocation cascade
  {
    const rv = await api("POST", `/api/issuer/credentials/${janeCredId}/revoke`, { reason: "left the university" }, K.universityA);
    const rr = await download(jane, assetId, chainId);
    expect("University A revokes Jane's credential → her access ends immediately", rv.revoked && rr.status === 403, rr.error && rr.error.message);
  }
  // A11 expiry via time travel
  {
    const r2 = await api(
      "POST",
      "/api/issuer/credentials",
      { subject: jane.address, type: "ResearcherCredential", claims: { name: "Jane Doe", role: "Researcher", department: "Biotechnology", clearanceLevel: 3 }, validDays: 365 },
      K.universityA
    );
    const { r } = await present(jane, r2.vc, assetId, chainId);
    const ok = await download(jane, assetId, chainId);
    await api("POST", "/api/demo/time-travel", { days: 31 });
    const rr = await download(jane, assetId, chainId);
    expect("New credential → access again; after 31 days → expired automatically", r.verified && ok.status === 200 && rr.status === 403, rr.error && rr.error.message);
  }
  // A12 key rotation (lost phone)
  {
    const newPhone = ethers.Wallet.createRandom();
    const d = await api("GET", "/api/did/" + jane.address);
    const digest = P.controllerDigest({ chainId, registry: s.contracts.DIDRegistry, identity: jane.address, newController: newPhone.address, nonce: d.nonce });
    const sig = await jane.signMessage(ethers.getBytes(digest));
    const rot = await api("POST", "/api/did/rotate", { address: jane.address, newController: newPhone.address, signature: sig });
    const ich2 = await api("POST", "/api/challenges", { purpose: "inbox" });
    const old = await jane.signMessage(P.loginMessage({ purpose: "inbox", did: P.didFor(chainId, jane.address), challenge: ich2.challenge }));
    const rr = await api("POST", "/api/inbox", { address: jane.address, challenge: ich2.challenge, signature: old });
    expect("Key rotation: after rotating to a new device, the old (stolen) key is rejected", rot.receipt && rr.status === 401, rr.error && rr.error.code);
  }

  r = await api("GET", "/api/audit");
  const denied = (r.events || []).filter((e) => e.event === "AccessDenied").length;
  expect("Denied attempts are also on the tamper-evident audit trail", denied >= 5, denied + " AccessDenied events");

  console.log(`\n${failed ? c.r(failed + " failed") : c.g("All checks passed")} — ${passed} passed, ${failed} failed\n`);
  process.exit(failed ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
