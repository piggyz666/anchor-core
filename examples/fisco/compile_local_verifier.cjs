"use strict";

// Compile the caller's locally generated verifier, without committing its parameters.
const fs = require("node:fs");
const path = require("node:path");
const solc = require("solc");

const [source, dest] = process.argv.slice(2);
if (!source || !dest || !solc.version().startsWith("0.8.19+")) {
  throw new Error("Usage: node examples/fisco/compile_local_verifier.cjs <local.sol> <output-dir>");
}
const input = {
  language: "Solidity",
  sources: {"LocalVerifier.sol": {content: fs.readFileSync(source, "utf8")}},
  settings: {
    evmVersion: "istanbul", optimizer: {enabled: true, runs: 200},
    outputSelection: {"*": {"*": ["abi", "evm.bytecode.object"]}},
  },
};
const output = JSON.parse(solc.compile(JSON.stringify(input)));
if ((output.errors || []).some((entry) => entry.severity === "error")) {
  throw new Error("Local verifier compilation failed; check the Solidity version and source.");
}
const expected = ["uint256[2]", "uint256[2][2]", "uint256[2]", "uint256[33]"];
const candidates = Object.values(output.contracts?.["LocalVerifier.sol"] ?? {}).filter(
  (artifact) => artifact.evm?.bytecode?.object && artifact.abi.some(
    (entry) => entry.type === "function" && entry.name === "verifyProof" &&
      entry.inputs.map((x) => x.type).join() === expected.join() &&
      entry.outputs.map((x) => x.type).join() === "bool"));
if (candidates.length !== 1) throw new Error("Expected one deployable verifier with the M1 ABI and 33 public signals.");
fs.mkdirSync(dest, {recursive: true});
fs.writeFileSync(path.join(dest, "LocalVerifier.abi.json"), JSON.stringify(candidates[0].abi, null, 2) + "\n", {flag: "wx"});
fs.writeFileSync(path.join(dest, "LocalVerifier.bin"), candidates[0].evm.bytecode.object + "\n", {flag: "wx"});
console.log("LOCAL_VERIFIER_COMPILE_OK=33 public signals; no transactions");
