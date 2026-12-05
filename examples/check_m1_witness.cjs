"use strict";

// Exercise the original circuit with an accepted synthetic witness and a
// rejected score change. No proving parameters or model execution are needed.
const {spawnSync} = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const [compiled, fixtures] = process.argv.slice(2);
if (!compiled || !fixtures) {
  throw new Error("Usage: node examples/check_m1_witness.cjs <compiled-circom-dir> <fixture-dir>");
}
const circuit = "capability";
const js = path.join(compiled, circuit + "_js", "generate_witness.js");
const wasm = path.join(compiled, circuit + "_js", circuit + ".wasm");
const good = path.join(fixtures, "valid.wtns");
const bad = path.join(fixtures, "bad_score.wtns");
if (fs.existsSync(good) || fs.existsSync(bad)) {
  throw new Error("Use a new fixture directory");
}
const generated = spawnSync(process.execPath, [js, wasm, path.join(fixtures, "valid.json"), good], {encoding: "utf8"});
if (generated.status !== 0 || !fs.existsSync(good)) {
  throw new Error("Valid witness failed: " + (generated.stderr || generated.error || ""));
}
const rejected = spawnSync(process.execPath, [js, wasm, path.join(fixtures, "bad_score.json"), bad], {encoding: "utf8"});
if (!rejected.status || fs.existsSync(bad) || !/assert|constraint/i.test(rejected.stderr + rejected.stdout)) {
  throw new Error("Invalid fixture did not fail a circuit constraint");
}
console.log("M1_WITNESS_OK=valid witness generated; modified score rejected");
