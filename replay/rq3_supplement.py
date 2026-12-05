"""Recompute the same-range, window-sensitivity and VOID-cap revision checks."""
import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
P = ("deepseek", "gemini", "glm", "grok", "kimi")
RATIOS = (30, 50, 100, 150, 300, 500)
CAPS = (5, 10, 20, 30, 40, 50)
TMIN = .001
NAMES = "Adaptive", "Fixed_train_provider"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def mask_inputs():
    groups = defaultdict(dict)
    with (HERE.parent / "data/agent-telemetry/rq2_request_timings.csv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    slots = [(w, f"round_{i:02}") for w in range(1, 6) for i in range(1, 6)]
    need(len(rows) == 1000 and sum(r["valid_response"] == "true" for r in rows) == 889, "Request count")
    for r in rows:
        key = r["provider"], int(r["time_window_index"]), r["formal_round_id"]
        i = int(r["agent_index"])
        need(i not in groups[key] and r["valid_response"] in ("true", "false"), "Invalid slot")
        v = float(r["wire_ttlt_ms"])/1000 if r["valid_response"] == "true" else np.inf
        need(r["valid_response"] == "false" or (math.isfinite(v) and v >= 0), "Invalid latency")
        groups[key][i] = v
    need(set(groups) == {(p,w,i) for p in P for w,i in slots}, "Shared round alignment")
    blocks = {}
    for p in P:
        keyed = [groups[p,w,i] for w,i in slots]
        need(all(set(g) == set(range(1,9)) for g in keyed), "Incomplete Agent record")
        base = np.asarray([[g[i] for i in range(1,9)] for g in keyed])
        blocks[p] = np.array([np.partition(np.delete(base,a,axis=1),2,axis=1)[:,2] for a in range(8)]).T
    return blocks


def select(y, r, upper, cap=None):
    samples = np.sort(y.ravel())
    ts = np.unique(np.r_[TMIN, samples[np.isfinite(samples) & (samples >= TMIN) & (samples <= upper)], upper])
    nv = len(samples) - np.searchsorted(samples, ts, side="right")
    if cap is None:
        costs = ts + r * (1 - np.searchsorted(samples, ts, side="right") / len(samples))
        feasible = np.full(len(ts), True)
    else:
        costs = ts + r * nv / len(samples)
        feasible = 100 * nv <= cap * len(samples)
    allowed = feasible if feasible.any() else (nv == nv.min())
    i = np.flatnonzero(allowed & (costs <= costs[allowed].min() + 1e-12))[0]
    return float(ts[i]), not bool(feasible.any())


def run():
    blocks = mask_inputs()
    bounds = {p:float(max(300,math.ceil(float(y[:10][np.isfinite(y[:10])].max())))) for p,y in blocks.items()}
    rng = np.random.default_rng(20260810)
    idx = (rng.integers(0,3,size=(10000,3,1))*5 + rng.integers(0,5,size=(10000,3,5))).reshape(10000,15)

    def ci(delta):
        return np.quantile(delta[idx].mean(axis=1),[.025,.975],method="linear").tolist()

    def window_summary(delta):
        mean = float(delta.mean())
        chunks = list(np.split(delta,3))
        partial = [float(w.mean()) for w in chunks]
        omit = [float(np.concatenate([w for i,w in enumerate(chunks) if i!=j]).mean()) for j in range(3)]
        return dict(adaptive_minus_baseline_s=mean, paired_95_percentile_ci_s=ci(delta),
                    single_window_delta_s=dict(zip(("3","4","5"),partial)),
                    omit_window_delta_s=dict(zip(("3","4","5"),omit)),
                    omit_any_window_reverses_pooled_sign=any(x*mean < 0 for x in omit),
                    directions_differ_between_single_windows=min(partial) < 0 < max(partial))

    def evaluation(r, cap=None):
        result = {n:[] for n in (*NAMES,"Oracle")}
        for p,b in blocks.items():
            fixed = select(b[:10],r,bounds[p],cap)
            adaptive = [select(b[i:i+10],r,bounds[p],cap) for i in range(15)]
            need(adaptive[0] == fixed, "Initial histories differ")
            paths = [adaptive,[fixed]*15]
            if cap is None:
                paths.append([select(b[10:],r,bounds[p])]*15)
            for n,path in zip(result,paths):
                ts = np.asarray([x[0] for x in path])
                v = b[10:] > ts[:,None]
                result[n].append((ts, v, ts[:,None] + r*v, sum(x[1] for x in path)))
        return {n: (np.array(d),np.array(v),np.array(c),sum(k)) for n, values in result.items()
                if values for d,v,c,k in [zip(*values)]}

    def stats(vals):
        d,v,c,_ = vals
        return dict(mean_deadline_s=float(d.mean()), void_rate=float(v.mean()), mean_cost_s=float(c.mean()))

    def passes(count, total, cap):
        return 100*count <= total*cap

    floor = {p:int((y[10:] > bounds[p]).sum()) for p,y in blocks.items()}
    pooled = sum(floor.values())
    diagnostic = dict(pooled_void_masks_at_Tmax_of_600=pooled, pooled_void_floor_rate=pooled/600,
                      per_provider_void_masks_at_Tmax_of_120=floor,
                      caps_impossible_even_at_Tmax_pooled=[k for k in CAPS if not passes(pooled,600,k)],
                      caps_impossible_even_at_Tmax_for_at_least_one_provider=[k for k in CAPS if not all(passes(x,120,k) for x in floor.values())])
    fixed_rows, window_rows, cap_rows = [], [], []
    for r in RATIOS:
        vals = evaluation(r)
        base = {n:stats(vals[n]) for n in NAMES}
        a,f,o = (vals[n][2] for n in (*NAMES,"Oracle"))
        d = (a-f).mean(axis=(0,2))
        lo,hi = ci(d)
        fixed_row = dict(base, ratio_s=r, delta_adaptive_minus_fixed_s=float(d.mean()),
                         paired_percentile_95_low_s=lo, paired_percentile_95_high_s=hi, contains_zero=lo <= 0 <= hi)
        fixed_rows.append(fixed_row)
        window_rows.append(dict(ratio_s=r, adaptive_minus_fixed_train_provider=window_summary(d),
                                adaptive_minus_oracle_provider_non_deployable=window_summary((a-o).mean(axis=(0,2)))))
        for cap in CAPS:
            capped = evaluation(r,cap)
            summary = {}
            for n,(ts,v,c,k) in capped.items():
                by = {p:int(x.sum()) for p,x in zip(P,v)}
                need(all(by[p]>=floor[p] for p in P),"VOID below range floor")
                flags = {p:passes(x,120,cap) for p,x in by.items()}
                nv = sum(by.values())
                summary[n] = dict(holdout_void_masks=nv, holdout_masks=600, holdout_void_rate=nv/600,
                                  pooled_holdout_meets_cap=passes(nv,600,cap),
                                  per_provider_void_mask_counts_of_120=by, per_provider_meets_cap=flags,
                                  provider_count_meeting_cap=sum(flags.values()), all_providers_meet_cap=all(flags.values()),
                                  history_infeasible_provider_rounds_of_75=k, mean_cost_s=float(c.mean()),
                                  mean_deadline_s=float(ts.mean()), cost_change_vs_unconstrained_s=float(c.mean())-base[n]["mean_cost_s"],
                                  void_rate_change_vs_unconstrained=nv/600-base[n]["void_rate"])
            delta = (capped[NAMES[0]][2]-capped[NAMES[1]][2]).mean(axis=(0,2))
            cap_rows.append(dict(summary, ratio_s=r, cap_pct=cap,
                                 adaptive_minus_fixed_cost_s=float(delta.mean()),
                                 paired_cost_difference_95_percentile_ci_s=ci(delta)))
    return dict(bounds_s=bounds, fixed=fixed_rows, window_sensitivity=window_rows,
                void_cap=cap_rows, optimistic_void_floor=diagnostic,
                bootstrap_draws=10000, bootstrap_seed=20260810)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", required=True, type=Path, help="new JSON file")
    args = p.parse_args()
    result = run()
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, allow_nan=False)
        f.write("\n")
    print("RQ3_SUPPLEMENT_OK=6 same-range rows; 6 window rows; 36 VOID-cap rows; 10000 paired cluster draws")


if __name__ == "__main__":
    main()
