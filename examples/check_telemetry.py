"""Check the schema, measurements and cross-file counts of the timing projection."""

import csv
from collections import Counter, defaultdict
from math import isfinite
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1] / "data" / "agent-telemetry"
PROVIDERS = {"deepseek", "gemini", "glm", "grok", "kimi"}
SLOTS = set(range(1, 9))
BOOL = {"true", "false"}
RQ2_TIMES = ("wire_ttlt_ms", "wire_ttft_ms", "wire_stream_complete_latency_ms")
AGENT_FLAGS = ("acceptedIntoReceiverST", "formalEligibleByAcceptanceCompletion",
               "evidenceIncluded")
AGENT_TIMES = (
    "taskReleaseToHttpSendMs", "httpSendToFirstContentMs", "httpSendToLastContentMs",
    "httpSendToStreamEndMs", "m2PipelineStartFromReleaseMs",
    "m2AcceptanceCompleteFromReleaseMs", "lastContentToM2AcceptanceCompleteMs",
)
ROUND_TIMES = (
    "selectedFullWindowSeconds", "effectiveFullWindowSeconds", "m1LiveReadbackMs",
    "m2SignatureVerificationSumMs", "m2AcceptancePipelineSumMs", "aggregationMs",
    "merkleConstructionMs", "chainSubmitToFinalityMs", "chainAnchorCallTotalMs",
    "taskReleaseToChainReturnSeconds", "fullWallIncludingM1ReadbackSeconds",
)


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def read(name, expected, count):
    with (ROOT / name).open(encoding="utf-8", newline="") as f:
        table = csv.DictReader(f)
        require(set(table.fieldnames or ()) == set(expected)
                and len(table.fieldnames or ()) == len(expected), f"{name}: unexpected columns")
        rows = list(table)
    require(len(rows) == count and all(set(row) == set(expected) for row in rows),
            f"{name}: unexpected row count or shape")
    return rows


def ordinal(text, allowed):
    require(text.isascii() and text.isdecimal(), "Expected experiment-local ordinal")
    n = int(text)
    require(n in allowed, "Ordinal out of range")
    return n


def numeric(text, blank=False, signed=False):
    if blank and text == "":
        return
    require(re.fullmatch(r"-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", text)
            and isfinite(float(text)) and (signed or float(text) >= 0),
            "Timing value is not an allowed finite number")


def check_rq2():
    first = ("provider", "time_window_index", "formal_round_id", "agent_index", "valid_response")
    rows = read("rq2_request_timings.csv", first + RQ2_TIMES, 1000)
    groups = defaultdict(list)
    for row in rows:
        p = row["provider"]
        w = ordinal(row["time_window_index"], range(1, 6))
        r = row["formal_round_id"]
        require(p in PROVIDERS and re.fullmatch(r"round_[0-9]{2}", r)
                and row["valid_response"] in BOOL, "Unexpected RQ2 identifier or outcome")
        groups[p, w, r].append(ordinal(row["agent_index"], SLOTS))
        for k in RQ2_TIMES:
            numeric(row[k], blank=True)
    key_counts = Counter(row[0] for row in groups)
    valid = sum(r["valid_response"] == "true" for r in rows)
    require(len(groups) == 125 and all(len(v) == 8 and set(v) == SLOTS for v in groups.values())
            and key_counts == Counter({p: 25 for p in PROVIDERS})
            and len({k[1:] for k in groups}) == 25 and valid == 889,
            "RQ2 coverage or validity count differs")
    print("RQ2_TELEMETRY_OK=1000 slots; 889 valid; 25 synchronized rounds")


def check_rq4():
    rounds = read("rq4_round_metrics.csv",
                  ("roundIndex", "status", "evidenceSetSize", "providerCalls",
                   "provenanceComplete", "m2IsNestedInsideFullWindow") + ROUND_TIMES, 20)
    agents = read("rq4_agent_timings.csv", ("roundIndex", "agentIndex") + AGENT_FLAGS + AGENT_TIMES, 160)
    groups = defaultdict(list)
    for row in agents:
        groups[ordinal(row["roundIndex"], range(1, 21))].append(row)
        ordinal(row["agentIndex"], SLOTS)
        require(all(row[k] in BOOL for k in AGENT_FLAGS), "Unexpected RQ4 Agent flag")
        for k in AGENT_TIMES:
            numeric(row[k], blank=True, signed=(k == "lastContentToM2AcceptanceCompleteMs"))
    ids = set()
    for row in rounds:
        r = ordinal(row["roundIndex"], range(1, 21))
        require(r not in ids, "Duplicate RQ4 summary")
        ids.add(r)
        evidence = ordinal(row["evidenceSetSize"], range(9))
        rows = groups[r]
        require(len(rows) == 8 and {int(a["agentIndex"]) for a in rows} == SLOTS,
                "Round does not have eight distinct Agent slots")
        require(row["status"] == "COMPLETED" and ordinal(row["providerCalls"], SLOTS) == 8
                and row["provenanceComplete"] in BOOL and row["m2IsNestedInsideFullWindow"] in BOOL
                and evidence == sum(a["evidenceIncluded"] == "true" for a in rows),
                "RQ4 summary and Agent rows disagree")
        for k in ROUND_TIMES:
            numeric(row[k])
    require(ids == set(groups) == set(range(1, 21)), "RQ4 round coverage differs")
    print("RQ4S_TELEMETRY_OK=160 Agent slots; 20 completed rounds; evidence counts matched")


if __name__ == "__main__":
    check_rq2()
    check_rq4()
