#!/usr/bin/env node
// Deploys the 5 contracts, registers the demo organizations with their roles, anchors their
// DIDs and writes data/deployment.json. Wipes previous off-chain demo state (fresh chain).
const fs = require("fs");
const path = require("path");
const ethers = require("../backend/lib/ethers");
const config = require("../backend/lib/config");
const P = require("../shared/protocol");

function artifact(n) {
  return JSON.parse(fs.readFileSync(path.join(config.ARTIFACTS_DIR, n + ".json"), "utf8"));
}

async function deploy({ log = console.log } = {}) {
  const provider = new ethers.JsonRpcProvider(config.RPC_URL, undefined, { staticNetwork: true });
  provider.pollingInterval = 200;
  const chainId = Number((await provider.getNetwork()).chainId);
  const signers = Object.fromEntries(
    Object.entries(config.ORGS).map(([id, o]) => [id, new ethers.NonceManager(new ethers.Wallet(o.key, provider))])
  );
  const addr = Object.fromEntries(await Promise.all(Object.entries(signers).map(async ([id, s]) => [id, await s.getAddress()])));
  const gov = signers.governor;
  const startBlock = await provider.getBlockNumber();

  async function dep(name, ...args) {
    const a = artifact(name);
    const f = new ethers.ContractFactory(a.abi, a.bytecode, gov);
    const c = await f.deploy(...args);
    await c.waitForDeployment();
    log(`  ${name.padEnd(19)} ${await c.getAddress()}`);
    return c;
  }

  log("Deploying contracts to chain " + chainId + " …");
  const trust = await dep("TrustRegistry", config.ORGS.governor.name, P.didFor(chainId, addr.governor));
  const dids = await dep("DIDRegistry");
  const creds = await dep("CredentialRegistry", await trust.getAddress(), await dids.getAddress());
  const assets = await dep("AssetRegistry", await trust.getAddress());
  const policy = await dep("AccessPolicy", await assets.getAddress(), await creds.getAddress(), await dids.getAddress());

  log("Registering organizations + roles (on-chain RBAC) …");
  for (const [id, o] of Object.entries(config.ORGS)) {
    if (id !== "governor") await (await trust.registerOrganization(addr[id], o.name, P.didFor(chainId, addr[id]))).wait();
    for (const role of o.roles) {
      if (id === "governor" && role === "GOVERNOR") continue;
      await (await trust.grantRole(await trust[role](), addr[id])).wait();
    }
    log(`  ${o.name.padEnd(27)} ${o.roles.join(", ")}`);
  }

  // fresh chain -> fresh off-chain state (keep master.key and org API keys)
  for (const f of ["db.json"]) fs.rmSync(path.join(config.DATA_DIR, f), { force: true });
  fs.rmSync(path.join(config.DATA_DIR, "cas"), { recursive: true, force: true });
  fs.mkdirSync(config.DATA_DIR, { recursive: true });

  log("Anchoring organization DIDs …");
  const db = require("../backend/lib/db");
  for (const [id, o] of Object.entries(config.ORGS)) {
    const doc = P.buildDidDocument(chainId, addr[id], { displayName: o.name, serviceEndpoint: "http://localhost:" + config.PORT + "/api" });
    const docHash = P.keccakJson(doc);
    const reg = dids.connect(signers[id]);
    await (await reg.anchor(addr[id], docHash, doc.service[0].serviceEndpoint)).wait();
    db.set("didDocs", addr[id].toLowerCase(), { document: doc, docHash, anchoredAt: Date.now() });
  }

  const deployment = {
    deploymentId: ethers.hexlify(ethers.randomBytes(8)),
    chainId,
    rpc: config.RPC_URL,
    deployedAt: new Date().toISOString(),
    startBlock,
    contracts: {
      TrustRegistry: await trust.getAddress(),
      DIDRegistry: await dids.getAddress(),
      CredentialRegistry: await creds.getAddress(),
      AssetRegistry: await assets.getAddress(),
      AccessPolicy: await policy.getAddress(),
    },
    orgs: Object.fromEntries(
      Object.entries(config.ORGS).map(([id, o]) => [id, { id, name: o.name, shortName: o.shortName, address: addr[id], did: P.didFor(chainId, addr[id]), roles: o.roles }])
    ),
  };
  fs.writeFileSync(path.join(config.DATA_DIR, "deployment.json"), JSON.stringify(deployment, null, 1));
  log("Deployment written to data/deployment.json");
  provider.destroy();
  return deployment;
}

if (require.main === module) {
  deploy().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
module.exports = { deploy };
