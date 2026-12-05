"""Run the ANCHOR core with invented values and no signing keys."""

import json
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "protocol"))

from bmacp.formal import compute_score_micro
from bmacp.m2 import build_membership_snapshot, validate_membership_snapshot
from bmacp.m3 import EvidenceSet202608V1
from bmacp.otc_empirical import select


def need(ok, detail):
    if not ok:
        raise SystemExit(detail)


def main():
    cases = json.loads((ROOT / "examples/quorum.synthetic.json").read_bytes())["cases"]
    for case in cases:
        accepted = sum(x["valid"] and 0 <= x["atTick"] <= case["deadlineTick"] for x in case["events"])
        outcome = "COMPLETE" if accepted >= case["quorum"] else "VOID"
        need(accepted == case["expectedEvidenceCount"] and outcome == case["expectedOutcome"], case["id"])
    print(f"SYNTHETIC_QUORUM_OK={len(cases)} cases")

    need(compute_score_micro(2, 1, 1) == 666666, "M1 integer scoring")
    need(compute_score_micro(0, 0, 0) == 0, "M1 empty-score rule")
    roster = build_membership_snapshot({"chainID": "synthetic-chain", "protocolInstanceID": "synthetic-instance",
                                        "roundID": "toy-round", "policyID": "toy-policy",
                                        "snapshotVersion": 1, "createdBlock": 0, "createdAtNs": 0}, [])
    need(validate_membership_snapshot(roster) == roster, "M2 empty roster round trip")
    evidence = EvidenceSet202608V1.freeze([])
    need(evidence.entries == () and len(evidence.root()) == 66, "M3 empty evidence commitment")
    need(select(np.array([[2., 3.], [4., 5.]]), 10., 7.) == (5., False), "OTC synthetic deadline")
    print("ANCHOR_CORE_OK=M1 score; M2 roster; M3 empty evidence; OTC synthetic deadline")


if __name__ == "__main__":
    main()
