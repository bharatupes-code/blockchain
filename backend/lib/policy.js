/*
 * ABAC policy engine (off-chain half).
 *
 * The on-chain AccessPolicy contract enforces the coarse rules that need no personal data:
 * credential type, issuer, validity, maximum duration. The fine-grained attribute rules
 * (role, department, clearance level...) are evaluated here against the signed claims of
 * the credential, so personal attributes never have to be written to the blockchain.
 *
 * Rule format (per attribute of credentialSubject):
 *   { "attr": "role",           "op": "in",  "value": ["Researcher", "Faculty"] }
 *   { "attr": "clearanceLevel", "op": "gte", "value": 2 }
 *   { "attr": "department",     "op": "eq",  "value": "Biotechnology" }
 */
const OPS = {
  eq: (a, b) => a === b,
  neq: (a, b) => a !== b,
  in: (a, b) => Array.isArray(b) && b.includes(a),
  gte: (a, b) => typeof a === "number" && a >= b,
  lte: (a, b) => typeof a === "number" && a <= b,
  exists: (a) => a !== undefined && a !== null && a !== "",
};

function validateRules(rules) {
  if (!Array.isArray(rules)) throw new Error("rules must be an array");
  for (const r of rules) {
    if (!r || typeof r.attr !== "string" || !/^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(r.attr)) throw new Error("bad rule attr");
    if (!OPS[r.op]) throw new Error("unknown rule op: " + r.op);
  }
  return rules.map((r) => ({ attr: r.attr, op: r.op, value: r.value }));
}

function describe(r) {
  const v = Array.isArray(r.value) ? r.value.join(" / ") : r.value;
  return {
    eq: `${r.attr} = ${v}`,
    neq: `${r.attr} ≠ ${v}`,
    in: `${r.attr} ∈ {${v}}`,
    gte: `${r.attr} ≥ ${v}`,
    lte: `${r.attr} ≤ ${v}`,
    exists: `${r.attr} present`,
  }[r.op];
}

function evaluate(rules, subject) {
  const results = rules.map((r) => {
    const actual = subject ? subject[r.attr] : undefined;
    const pass = OPS[r.op](actual, r.value);
    return { rule: describe(r), actual: actual === undefined ? null : actual, pass };
  });
  return { allow: results.every((r) => r.pass), results };
}

module.exports = { evaluate, validateRules, describe };
