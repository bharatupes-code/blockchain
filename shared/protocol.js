/*
 * TrustID shared protocol helpers — used by BOTH the Node backend and the browser wallet,
 * so that what the wallet signs is byte-for-byte what the server verifies.
 *
 *  - canonicalize(): deterministic JSON (sorted keys, no whitespace), JCS-style
 *  - did helpers:    did:abg:<chainId>:<address>
 *  - digests:        credential id, presentation digest, login message, DID anchor digest
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory(require("../backend/lib/ethers"));
  } else {
    root.TrustProtocol = factory(root.ethers);
  }
})(typeof self !== "undefined" ? self : this, function (ethers) {
  "use strict";

  function canonicalize(value) {
    if (value === null) return "null";
    if (typeof value === "number") {
      if (!Number.isFinite(value)) throw new Error("non-finite number in canonical JSON");
      return JSON.stringify(value);
    }
    if (typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
    if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
    if (typeof value === "object") {
      const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(value[k])).join(",") + "}";
    }
    throw new Error("unsupported type in canonical JSON: " + typeof value);
  }

  const keccakJson = (obj) => ethers.keccak256(ethers.toUtf8Bytes(canonicalize(obj)));

  // ---------------------------------------------------------------- DIDs
  const DID_PREFIX = "did:abg:";

  function didFor(chainId, address) {
    return DID_PREFIX + String(chainId) + ":" + ethers.getAddress(address).toLowerCase();
  }

  function parseDid(did) {
    if (typeof did !== "string") throw new Error("DID must be a string");
    const m = /^did:abg:(\d+):(0x[0-9a-fA-F]{40})$/.exec(did);
    if (!m) throw new Error("Malformed DID: " + did);
    return { chainId: Number(m[1]), address: ethers.getAddress(m[2]) };
  }

  function buildDidDocument(chainId, address, opts = {}) {
    const did = didFor(chainId, address);
    const doc = {
      "@context": ["https://www.w3.org/ns/did/v1"],
      id: did,
      verificationMethod: [
        {
          id: did + "#controller",
          type: "EcdsaSecp256k1RecoveryMethod2020",
          controller: did,
          blockchainAccountId: "eip155:" + chainId + ":" + ethers.getAddress(address),
        },
      ],
      authentication: [did + "#controller"],
      assertionMethod: [did + "#controller"],
    };
    if (opts.displayName) doc.alsoKnownAs = [String(opts.displayName)];
    if (opts.serviceEndpoint) {
      doc.service = [{ id: did + "#inbox", type: "CredentialInbox", serviceEndpoint: String(opts.serviceEndpoint) }];
    }
    return doc;
  }

  function anchorDigest({ chainId, registry, identity, docHash, endpoint, nonce }) {
    return ethers.solidityPackedKeccak256(
      ["string", "uint256", "address", "address", "bytes32", "bytes32", "uint256"],
      ["TRUSTID:ANCHOR", chainId, registry, identity, docHash, ethers.keccak256(ethers.toUtf8Bytes(endpoint)), nonce]
    );
  }

  function controllerDigest({ chainId, registry, identity, newController, nonce }) {
    return ethers.solidityPackedKeccak256(
      ["string", "uint256", "address", "address", "address", "uint256"],
      ["TRUSTID:CONTROLLER", chainId, registry, identity, newController, nonce]
    );
  }

  // ---------------------------------------------------------------- credentials

  /** Credential id = keccak256(canonical JSON of the credential WITHOUT its proof). */
  function credentialId(vc) {
    const { proof, ...unsigned } = vc;
    return keccakJson(unsigned);
  }

  /** Digest the holder signs: the whole presentation including proof metadata, minus proofValue. */
  function presentationDigest(vp) {
    const { proof, ...rest } = vp;
    const { proofValue, ...proofMeta } = proof || {};
    return keccakJson({ ...rest, proof: proofMeta });
  }

  function credTypeHash(type) {
    return ethers.keccak256(ethers.toUtf8Bytes(type));
  }

  /** Human-readable message for challenge-response login (inbox, downloads). */
  function loginMessage({ purpose, did, challenge, resource }) {
    return [
      "TrustID signature request",
      "Purpose: " + purpose,
      "DID: " + did,
      resource ? "Resource: " + resource : null,
      "Challenge: " + challenge,
      "Only sign this if you started this action.",
    ]
      .filter(Boolean)
      .join("\n");
  }

  return {
    canonicalize,
    keccakJson,
    didFor,
    parseDid,
    buildDidDocument,
    anchorDigest,
    controllerDigest,
    credentialId,
    presentationDigest,
    credTypeHash,
    loginMessage,
  };
});
