"""Check independently obtained formal inputs against the archived catalog."""

import argparse
import csv
import hashlib
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scope", choices=("rq2", "rq4-s"), required=True)
    p.add_argument("--input-dir", type=Path, required=True)
    opts = p.parse_args()
    status = {"rq2": "sent_in_final_rq2", "rq4-s": "used_in_formal_rq4s"}[opts.scope]
    with Path(__file__).with_name("contract-catalog.csv").open(encoding="utf-8", newline="") as f:
        expected = [r for r in csv.DictReader(f) if r["use_status"] == status]
    needed = 5 if opts.scope == "rq2" else 10
    if len(expected) != needed:
        raise SystemExit("Unexpected formal-input manifest size")
    base = opts.input_dir.resolve(strict=True)
    if not base.is_dir():
        raise SystemExit("Input path must be a directory")
    matches, missing, mismatches = 0, [], []
    for r in expected:
        cid = r["input_id"]
        file = base / (cid + ".sol")
        if file.parent != base or file.is_symlink() or not file.is_file():
            missing.append(cid)
        elif hashlib.sha256(file.read_bytes()).hexdigest() != r["archived_input_sha256"]:
            mismatches.append(cid)
        else:
            matches += 1
    print(f"BENCHMARK_INPUTS={opts.scope}; matched={matches}/{needed}")
    if missing or mismatches:
        print("MISSING_IDS=" + ",".join(missing))
        print("MISMATCHED_IDS=" + ",".join(mismatches))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
