"""Recompute Tables 11 and 17 from the released timing projections."""

import argparse
from collections import defaultdict
import csv
from decimal import Decimal, InvalidOperation
import hashlib
import io
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data" / "agent-telemetry"
PROVIDERS = ("deepseek", "glm", "kimi", "grok", "gemini")
SLOTS = set(range(1, 9))
TABLE11_HEADER = (
    "provider", "request_slots", "valid_responses", "valid_pct",
    "single_p50_s", "single_p95_s", "single_p99_s",
    "mask_scenarios", "achieved_masks", "achieved_pct",
    "quorum_p50_s", "quorum_p95_s", "quorum_p99_s",
)
TABLE17_COLUMNS = (
    ("agent_response_latency", "httpSendToLastContentMs", "agent", 1000, "s"),
    ("warm_m1_readback", "m1LiveReadbackMs", "round", 1, "ms"),
    ("m2_acceptance_pipeline_sum", "m2AcceptancePipelineSumMs", "round", 1, "ms"),
    ("auditing_aggregation", "aggregationMs", "round", 1, "ms"),
    ("m3_merkle_construction", "merkleConstructionMs", "round", 1, "ms"),
    ("fisco_submit_to_finality", "chainSubmitToFinalityMs", "round", 1, "ms"),
    ("task_release_to_chain_return", "taskReleaseToChainReturnSeconds", "round", 1, "s"),
    ("integrated_warm_path_including_m1", "fullWallIncludingM1ReadbackSeconds", "round", 1, "s"),
)
# Canonical UTF-8 CSV hashes of the values checked against the manuscript
# at its printed precision, with LF line endings. Never used as inputs.
EXPECTED = {
    "table11.csv": "52a3bd99892d1a1c34dbed0092b43be9b4bae8a9c0d4a903db0607679bcf555d",
    "table17.csv": "b83f3cf6176dbbc0db5f18844cbf03a2e260fdf37224e9b9640db8c33b49fccc",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_rows(name):
    with (DATA / name).open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def timing(row, field, divisor=1):
    value = Decimal(row[field]) / divisor
    require(value.is_finite() and value >= 0, f"Invalid measurement in {field}")
    return value


def quantiles(values, percentiles, digits):
    """Linear interpolation at zero-based rank (n-1) * p / 100."""
    ordered = sorted(values)
    require(bool(ordered), "No measurements for a requested quantile")
    for p in percentiles:
        i, rem = divmod((len(ordered) - 1) * p, 100)
        value = ordered[i]
        if rem:
            value += (ordered[i + 1] - value) * rem / 100
        yield f"{value:.{digits}f}"


def pct(n, total):
    return f"{100 * Decimal(n) / total:.1f}"


def table11():
    records = read_rows("rq2_request_timings.csv")
    require(len(records) == 1000, "RQ2: expected 1,000 request slots")
    providers = defaultdict(lambda: defaultdict(dict))
    for row in records:
        provider = row["provider"]
        round_key = (row["time_window_index"], row["formal_round_id"])
        slot = int(row["agent_index"])
        slots = providers[provider][round_key]
        require(slot not in slots and row["valid_response"] in ("true", "false"),
                "RQ2: duplicate request slot or invalid response flag")
        slots[slot] = (
            timing(row, "wire_ttlt_ms", 1000) if row["valid_response"] == "true" else None
        )
    require(set(providers) == set(PROVIDERS), "RQ2: unexpected provider coverage")
    shared = set(providers[PROVIDERS[0]])
    require(len(shared) == 25 and all(set(x) == shared for x in providers.values()),
            "RQ2: expected 25 shared synchronized rounds")

    yield TABLE11_HEADER
    for provider in PROVIDERS:
        single, quorum, total = [], [], 0
        for slots in providers[provider].values():
            require(set(slots) == SLOTS, "RQ2: expected eight distinct slots per round")
            single.extend(v for v in slots.values() if v is not None)
            for withheld in slots:
                total += 1
                kept = sorted(v for k, v in slots.items() if k != withheld and v is not None)
                if len(kept) >= 3:
                    quorum.append(kept[2])
        # Non-achievement counts in the denominator, never in a quantile.
        yield (provider, total, len(single), pct(len(single), total),
               *quantiles(single, (50, 95, 99), 2),
               total, len(quorum), pct(len(quorum), total),
               *quantiles(quorum, (50, 95, 99), 2))


def table17():
    agents = read_rows("rq4_agent_timings.csv")
    rounds = read_rows("rq4_round_metrics.csv")
    ids = set(range(1, 21))
    require(len(rounds) == 20 and {int(r["roundIndex"]) for r in rounds} == ids
            and all(r["status"] == "COMPLETED" for r in rounds),
            "RQ4-S: expected the 20 completed live rounds")
    require(len(agents) == 160
            and {(int(r["roundIndex"]), int(r["agentIndex"])) for r in agents}
            == {(i, j) for i in ids for j in SLOTS},
            "RQ4-S: expected 160 distinct Agent slots in those rounds")

    yield ("metric", "n", "unit", "p50", "p95")
    for metric, field, scope, divisor, unit in TABLE17_COLUMNS:
        samples = agents if scope == "agent" else rounds
        values = [timing(row, field, divisor) for row in samples]
        yield (metric, len(values), unit, *quantiles(values, (50, 95), 3))


def csv_bytes(rows):
    buffer = io.StringIO(newline="")
    csv.writer(buffer, lineterminator="\n").writerows(rows)
    return buffer.getvalue().encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check", action="store_true",
                        help="fail if outputs differ from the verified manuscript values")
    args = parser.parse_args()
    try:
        outputs = {"table11.csv": csv_bytes(table11()), "table17.csv": csv_bytes(table17())}
        if args.check:
            for name, payload in outputs.items():
                if hashlib.sha256(payload).hexdigest() != EXPECTED[name]:
                    parser.exit(1, f"{name}: output does not match the verified reference\n")
        if any((args.output_dir / name).exists() for name in outputs):
            parser.exit(1, "Choose a new output directory; existing tables are not overwritten.\n")
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for name, payload in outputs.items():
            with (args.output_dir / name).open("xb") as f:
                f.write(payload)
    except (ValueError, InvalidOperation, OSError, KeyError) as exc:
        parser.exit(1, f"Timing-table replay failed: {exc}\n")
    print("TABLE11_REPLAY_OK=5 providers; valid-response and quorum percentiles")
    print("TABLE17_REPLAY_OK=8 metrics; 160 Agent records; 20 round records")
    if args.check:
        print("TIMING_TABLES_REFERENCE_OK=Table 11 and Table 17 match at printed precision")


if __name__ == "__main__":
    main()
