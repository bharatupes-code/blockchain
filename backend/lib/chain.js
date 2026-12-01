const fs = require("fs");
const path = require("path");
const ethers = require("./ethers");
const config = require("./config");
const { AppError } = require("./errors");

const CONTRACT_NAMES = ["TrustRegistry", "DIDRegistry", "CredentialRegistry", "AssetRegistry", "AccessPolicy"];
const DEPLOYMENT_FILE = path.join(config.DATA_DIR, "deployment.json");

const CRED_STATUS = ["Valid", "Unknown", "Revoked", "Expired", "IssuerUntrusted", "SubjectDeactivated"];
const ACCESS_STATUS = ["Granted", "NoGrant", "Revoked", "Expired", "CredentialInvalid", "AssetInactive", "DIDDeactivated"];

function loadArtifact(name) {
  const file = path.join(config.ARTIFACTS_DIR, name + ".json");
  if (!fs.existsSync(file)) throw new Error(`Missing contract artifact ${file}. Run: node scripts/export-artifacts.js`);
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

const ABIS = Object.fromEntries(CONTRACT_NAMES.map((n) => [n, loadArtifact(n).abi]));
const IFACES = Object.fromEntries(CONTRACT_NAMES.map((n) => [n, new ethers.Interface(ABIS[n])]));

function makeProvider() {
  const p = new ethers.JsonRpcProvider(config.RPC_URL, undefined, { staticNetwork: true, cacheTimeout: -1 });
  p.pollingInterval = 200;
  return p;
}

const provider = makeProvider();

// ----------------------------------------------------------------- wallets + serialized sending
const wallets = {};
const queues = {};
for (const [id, org] of Object.entries(config.ORGS)) {
  wallets[id] = new ethers.NonceManager(new ethers.Wallet(org.key, provider));
  queues[id] = Promise.resolve();
}

/** Runs tx-producing work for one org strictly one at a time (no nonce races). */
function enqueue(orgId, fn) {
  const run = queues[orgId].then(fn, fn);
  queues[orgId] = run.catch(() => {});
  return run;
}

let deployment = null;
let contracts = null;

function loadDeployment() {
  if (!fs.existsSync(DEPLOYMENT_FILE)) throw new Error("No deployment found. Start with: node scripts/start.js");
  deployment = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, "utf8"));
  contracts = {};
  for (const n of CONTRACT_NAMES) contracts[n] = new ethers.Contract(deployment.contracts[n], ABIS[n], provider);
  return deployment;
}

function getDeployment() {
  return deployment || loadDeployment();
}

function c(name, orgId) {
  if (!contracts) loadDeployment();
  return orgId ? contracts[name].connect(wallets[orgId]) : contracts[name];
}

// ----------------------------------------------------------------- errors

function revertData(e) {
  const candidates = [e && e.data, e && e.info && e.info.error && e.info.error.data, e && e.error && e.error.data];
  for (const d of candidates) {
    if (typeof d === "string" && d.startsWith("0x")) return d;
    if (d && typeof d.data === "string") return d.data;
  }
  return null;
}

/** Turns any contract revert into { name, args } using all known ABIs. */
function decodeRevert(e) {
  if (e && e.revert && e.revert.name) return { name: e.revert.name, args: e.revert.args ? e.revert.args.map(String) : [] };
  const data = revertData(e);
  if (data) {
    for (const iface of Object.values(IFACES)) {
      try {
        const parsed = iface.parseError(data);
        if (parsed) return { name: parsed.name, args: parsed.args.map(String) };
      } catch (_) {}
    }
  }
  return { name: e && e.shortMessage ? e.shortMessage : "UnknownRevert", args: [] };
}

class ChainRevert extends AppError {
  constructor(revert, action) {
    super(422, "CONTRACT_REVERTED", `Smart contract rejected ${action}: ${revert.name}`, { revert });
    this.revert = revert;
  }
}

/** Sends a transaction from an org wallet, waits for it, returns a compact receipt. */
async function send(orgId, contractName, method, args, action) {
  return enqueue(orgId, async () => {
    const contract = c(contractName, orgId);
    try {
      await contract[method].staticCall(...args); // fail fast with a decoded reason, no gas wasted
      const tx = await contract[method](...args);
      const r = await tx.wait();
      return { txHash: r.hash, blockNumber: r.blockNumber, gasUsed: r.gasUsed.toString() };
    } catch (e) {
      if (e instanceof AppError) throw e;
      wallets[orgId].reset();
      const rev = decodeRevert(e);
      if (rev.name === "UnknownRevert" && /ECONNREFUSED|fetch failed/i.test(String(e.message))) {
        throw new AppError(503, "CHAIN_UNAVAILABLE", "Blockchain node is not reachable");
      }
      throw new ChainRevert(rev, action || method);
    }
  });
}

/** Simulates a call from an arbitrary address — used to prove the contract rejects it. */
async function simulateFrom(from, contractName, method, args) {
  const contract = c(contractName);
  try {
    await contract[method].staticCall(...args, { from });
    return { reverted: false };
  } catch (e) {
    return { reverted: true, revert: decodeRevert(e) };
  }
}

// ----------------------------------------------------------------- time

async function now() {
  const b = await provider.getBlock("latest");
  return Number(b.timestamp);
}

async function advanceTime(seconds) {
  await provider.send("evm_increaseTime", [Number(seconds)]);
  await provider.send("evm_mine", []);
  return now();
}

// ----------------------------------------------------------------- labels + audit feed

function addressBook() {
  const d = getDeployment();
  const book = {};
  for (const [id, o] of Object.entries(d.orgs)) book[o.address.toLowerCase()] = { label: o.name, kind: "organization", id };
  return book;
}

const blockTimeCache = new Map();
async function blockTime(n) {
  if (!blockTimeCache.has(n)) blockTimeCache.set(n, Number((await provider.getBlock(n)).timestamp));
  return blockTimeCache.get(n);
}

async function auditEvents() {
  const d = getDeployment();
  const byAddr = {};
  for (const n of CONTRACT_NAMES) byAddr[d.contracts[n].toLowerCase()] = n;
  const logs = await provider.getLogs({ address: Object.values(d.contracts), fromBlock: d.startBlock || 0, toBlock: "latest" });
  const out = [];
  for (const log of logs) {
    const contract = byAddr[log.address.toLowerCase()];
    let parsed;
    try {
      parsed = IFACES[contract].parseLog(log);
    } catch (_) {
      continue;
    }
    if (!parsed) continue;
    const args = {};
    parsed.fragment.inputs.forEach((inp, i) => {
      const v = parsed.args[i];
      args[inp.name] = typeof v === "bigint" ? v.toString() : v;
    });
    out.push({
      contract,
      event: parsed.name,
      args,
      blockNumber: log.blockNumber,
      txHash: log.transactionHash,
      logIndex: log.index,
      timestamp: await blockTime(log.blockNumber),
    });
  }
  return out;
}

module.exports = {
  ethers,
  provider,
  wallets,
  ABIS,
  IFACES,
  CONTRACT_NAMES,
  CRED_STATUS,
  ACCESS_STATUS,
  DEPLOYMENT_FILE,
  loadDeployment,
  getDeployment,
  c,
  send,
  simulateFrom,
  decodeRevert,
  ChainRevert,
  now,
  advanceTime,
  addressBook,
  auditEvents,
  orgAddress: (id) => getDeployment().orgs[id].address,
};
