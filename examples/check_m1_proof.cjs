"use strict";

// Use a compatible local test setup. Everything generated stays in fixtures.
const {spawnSync} = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [fixtures, localZkey] = process.argv.slice(2);
if (!fixtures || !localZkey) {
  throw new Error("Usage: node examples/check_m1_proof.cjs <fixture-dir> <local-compatible-zkey>");
}
const cli = path.join(__dirname, "..", "node_modules", "snarkjs", "build", "cli.cjs");
const file = (name) => path.join(fixtures, name);
for (const name of ["local_test_vk.json", "proof.json", "public.json", "public_changed.json"]) {
  if (fs.existsSync(file(name))) throw new Error("Use a new fixture directory");
}
function snark(...args) {
  return spawnSync(process.execPath, [cli, ...args], {encoding: "utf8"});
}
function succeeded(result, stage) {
  if (result.status !== 0) throw new Error(stage + " failed; check local tool and setup compatibility");
}
succeeded(snark("zkey", "export", "verificationkey", localZkey, file("local_test_vk.json")), "VK derivation");
succeeded(snark("groth16", "prove", localZkey, file("valid.wtns"), file("proof.json"), file("public.json")), "Proving");
const signals = JSON.parse(fs.readFileSync(file("public.json"), "utf8"));
if (!Array.isArray(signals) || signals.length !== 33) throw new Error("Wrong statement width");
const original = snark("groth16", "verify", file("local_test_vk.json"), file("public.json"), file("proof.json"));
succeeded(original, "Verification");
if (!/OK!/.test(original.stdout + original.stderr)) throw new Error("Verification did not confirm acceptance");
signals[32] = String(BigInt(signals[32]) + 1n);
fs.writeFileSync(file("public_changed.json"), JSON.stringify(signals) + "\n", {flag: "wx"});
const changed = snark("groth16", "verify", file("local_test_vk.json"), file("public_changed.json"), file("proof.json"));
if (!/invalid proof/i.test(changed.stdout + changed.stderr) || /OK!/.test(changed.stdout + changed.stderr)) {
  throw new Error("Modified public statement was not explicitly rejected");
}
console.log("M1_GROTH16_OK=proof verified; changed public threshold rejected");
