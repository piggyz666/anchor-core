"use strict";

// Compile with the protocol's offline options. No chain client is used.
const fs = require("node:fs");
const path = require("node:path");
const solc = require("solc");

const outDir = process.argv[2];
const extra = process.argv.slice(3);
if (!outDir || !solc.version().startsWith("0.8.19+") ||
    extra.length > 1 || (extra.length === 1 && extra[0] !== "--bytecode")) {
  throw new Error("Use solc 0.8.19: node examples/compile_contracts.cjs <output-dir> [--bytecode]");
}
const bytecode = extra.length === 1;
const contracts = [
  ["AgentRegistry", "AgentRegistry202608V1"],
  ["CapabilityAdmission", "CapabilityAdmission202608V1"],
  ["RoundRecordAnchor", "RoundRecordAnchor202608V1"],
];
const results = [];
for (const [stem, name] of contracts) {
  // Preserve the Solidity source unit name in compiler metadata.
  const sourceName = name + ".sol";
  const local = path.join(__dirname, "..", "contracts", stem + ".sol");
  const settings = {
    optimizer: {enabled: true, runs: 200},
    evmVersion: "istanbul",
    outputSelection: {"*": {"*": ["abi", "evm.bytecode.object"]}},
  };
  if (name === "CapabilityAdmission202608V1") {
    settings.viaIR = true;
    settings.metadata = {bytecodeHash: "none", useLiteralContent: true};
  }
  const input = {language: "Solidity", sources: {[sourceName]: {content: fs.readFileSync(local, "utf8")}}, settings};
  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors || []).filter(item => item.severity === "error");
  if (errors.length) throw new Error(errors.map(item => item.formattedMessage).join("\n"));
  const artifact = output.contracts?.[sourceName]?.[name];
  if (!artifact?.evm?.bytecode?.object || !Array.isArray(artifact.abi)) {
    throw new Error("Missing compiler artifact: " + name);
  }
  results.push([stem, artifact.abi, artifact.evm.bytecode.object]);
}
fs.mkdirSync(outDir, {recursive: true});
for (const [name, abi, bin] of results) {
  fs.writeFileSync(path.join(outDir, name + ".abi.json"), JSON.stringify(abi, null, 2) + "\n", {flag: "wx"});
  if (bytecode) {
    fs.writeFileSync(path.join(outDir, name + ".bin"), bin + "\n", {flag: "wx"});
  }
}
console.log("SOLIDITY_COMPILE_OK=3 source contracts; no transactions");
