"""Build two synthetic inputs for the packaged M1 circuit."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "protocol"))

from bmacp import m1


def commitment(label):
    return "0x" + sha256(("anchor-synthetic-m1/" + label).encode()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output_dir", type=Path, help="new directory")
    out = p.parse_args().output_dir
    manifest = commitment("manifest")
    size = m1.MAX_BENCHMARK_RECORDS
    active = [1, 1, 1, 1] + [0] * (size - 4)
    labels = [1, 0, 1, 0] + [0] * (size - 4)
    statement = {
        "schemaVersion": m1.STATEMENT_SCHEMA_VERSION,
        "protocolVersion": m1.PROTOCOL_VERSION,
        "scoreEncoding": m1.SCORE_ENCODING,
        "protocolDomain": "anchor-synthetic-offline",
        "chainID": 0,
        "DID": "did:anchor:synthetic",
        "admissionEpoch": 1,
        "threshold": 800000,
        "messageKeyHash": commitment("placeholder-not-a-key"),
        "modelCommitment": commitment("placeholder-not-a-model"),
        "benchmarkRoot": m1.benchmark_root(
            benchmark_manifest_digest=manifest, active_record_bits=active, ground_truth_bits=labels),
        "evaluatorVersion": commitment("evaluator"),
        "policyID": commitment("policy"),
    }
    witness = m1.build_witness(
        statement, benchmark_manifest_digest=manifest, active_record_bits=active,
        ground_truth_bits=labels, prediction_bits=labels, blinding=secrets.token_bytes(16))
    good = m1.circuit_input_from_witness(witness)
    bad = deepcopy(good)
    bad["score_micro"] -= 1
    if len(m1.public_signals_from_circuit_input(good)) != 33:
        raise SystemExit("Unexpected public statement width")
    out.mkdir(parents=True, exist_ok=False)
    for name, data in (("valid.json", good), ("bad_score.json", bad)):
        with (out / name).open("x", encoding="utf-8") as f:
            json.dump(data, f)
            f.write("\n")
    print("M1_FIXTURE_OK=4 synthetic records; 33 public signals")


if __name__ == "__main__":
    main()
