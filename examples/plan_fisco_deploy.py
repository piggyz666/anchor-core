"""Validate compiled artifacts and emit an offline FISCO BCOS devnet plan."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

CONTRACTS = {
    "AgentRegistry": (),
    "RoundRecordAnchor": (),
    "CapabilityAdmission": ("address", "address", "string", "bytes32", "bytes32", "bytes32"),
}


def inspect_artifacts(folder, name, expected):
    ap, bp = (folder / (name + ".abi.json"), folder / (name + ".bin"))
    abi_bytes, bin_bytes = ap.read_bytes(), bp.read_bytes()
    abi = json.loads(abi_bytes)
    ctors = [row for row in abi if row["type"] == "constructor"]
    types = tuple(a["type"] for a in ctors[0]["inputs"]) if ctors else ()
    code = bin_bytes.strip()
    if len(ctors) > 1 or types != expected or len(code) % 2 or not re.fullmatch(rb"[0-9a-fA-F]+", code):
        raise ValueError(f"Unexpected constructor ABI or bytecode: {name}")
    return {
        "contract": name, "abi_file": ap.name, "bytecode_file": bp.name,
        "abi_file_sha256": sha256(abi_bytes).hexdigest(),
        "bytecode_file_sha256": sha256(bin_bytes).hexdigest(),
        "constructor_types": list(types),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("build_dir", type=Path)
    p.add_argument("output", type=Path, help="new plan file")
    args = p.parse_args()
    items = [inspect_artifacts(args.build_dir, n, t) for n, t in CONTRACTS.items()]
    items[0]["constructor_args"] = []
    items[1]["constructor_args"] = []
    items[2]["constructor_args"] = [
        "<local-verifier-address>", "<local-registry-address>", "<devnet-protocol-domain>",
        "<reviewed-circuit-identity>", "<reviewed-verifier-identity>", "<reviewed-setup-identity>",
    ]
    plan = {
        "target": "FISCO BCOS non-production development group",
        "mode": "offline plan; no transactions",
        "contracts": items,
        "admission_prerequisite": "Provide a local Groth16 verifier that accepts 33 public signals for the matching circuit.",
        "readback": "Check successful creation receipts and verify deployed code and constructor-bound identities.",
    }
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)
        f.write("\n")
    print("FISCO_DEPLOY_PLAN_OK=3 ABI and bytecode pairs; no transactions")


if __name__ == "__main__":
    main()
