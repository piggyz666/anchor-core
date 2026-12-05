"""Standalone Table 13 point estimates from the approved RQ2 timing projection."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
import hashlib
import math
from pathlib import Path
from statistics import fmean

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data/agent-telemetry/rq2_request_timings.csv"
INPUT_SHA256 = "e042ac69988baf1a3c60b6972508b5a07fc1128cdd8648a407cccea4588f57c4"
GRID100 = tuple(range(3, 301, 3))
ORIGINAL = (30, 60, 120, 300)

RATIOS = (30, 50, 100, 150, 300, 500)
POLICIES = ("Oracle OTC (empirical)", "Adaptive OTC (empirical, W=10)",
            "Rolling P95 (W=10, bounded)", "Static P95 (train-10, bounded)",
            "Fixed 30 s", "Fixed 60 s", "Fixed 120 s", "Fixed 300 s")
TMIN = 0.001

def need(ok, label):
    if not ok:
        raise ValueError(label)

def table(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

def inputs():
    need(hashlib.sha256(INPUT.read_bytes()).hexdigest() == INPUT_SHA256, "RQ2 replay input digest")
    raw = table(INPUT)
    groups = defaultdict(dict)
    valid = 0
    for r in raw:
        key = (r["provider"], int(r["time_window_index"]), r["formal_round_id"])
        i = int(r["agent_index"])
        need(i not in groups[key] and r["valid_response"] in ("true","false"), "Duplicate/invalid slot")
        good = r["valid_response"] == "true"
        latency = float(r["wire_ttlt_ms"]) / 1000 if good else math.inf
        need(not good or (math.isfinite(latency) and latency >= 0), "Missing valid TTLT")
        groups[key][i] = latency
        valid += good
    need((len(raw),valid,len(groups)) == (1000,889,125), "RQ2 request counts")
    by_provider = defaultdict(list)
    synchronized = Counter()
    for (provider,w,round_id),g in sorted(groups.items()):
        need(set(g) == set(range(1,9)), "Incomplete round")
        by_provider[provider].append(g)
        synchronized[w,round_id] += 1
    need(len(by_provider) == 5 and all(len(b) == 25 for b in by_provider.values())
         and len(synchronized) == 25 and all(c == 5 for c in synchronized.values()), "RQ2 shared-round alignment")
    return by_provider

def flatten(rows):
    return [v for r in rows for v in r]

def percentile(vals):
    a = sorted(vals)
    x = .95 * (len(a)-1)
    lo, hi = math.floor(x), math.ceil(x)
    if lo == hi:
        return a[lo]
    if math.isinf(a[hi]):
        return math.inf
    return a[lo] + (a[hi] - a[lo]) * (x-lo)

def optimum(vals,r,bound):
    a = sorted(vals)
    candidates = sorted({TMIN, bound} | {x for x in a if math.isfinite(x) and TMIN <= x <= bound})
    costs = [t+r*(1-bisect_right(a,t)/len(a)) for t in candidates]
    best = min(costs)
    return next(t for t,c in zip(candidates,costs) if c <= best + 1.e-12)

def bounded_p95(vals,bound):
    p = percentile(vals)
    return min(max(TMIN,p),bound), p < TMIN or p > bound

def measures(items):
    deadlines = [t for t, _, _, _ in items]
    costs = flatten(c for _,c,_,_ in items)
    voids = flatten(v for _,_,v,_ in items)
    return {"mean_deadline_s": fmean(deadlines), "mean_cost_s": fmean(costs),
            "p95_cost_s": percentile(costs), "void_rate":fmean(voids),
            "p95_clamped_rounds":sum(cl for _,_,_,cl in items),
            "mask_scenarios":len(costs)}

def prototype():
    return defaultdict(list)

def points(providers):
    pooled, actual = defaultdict(prototype), {}
    for provider, gs in providers.items():
        blocks = [[sorted(value for slot,value in g.items() if slot != omit)[2]
                   for omit in range(1,9)] for g in gs]
        train = flatten(blocks[:10])
        bound = max(300,math.ceil(max(x for x in train if math.isfinite(x))))
        static, sc = bounded_p95(train,bound)
        for ratio in RATIOS:
            oracle = optimum(flatten(blocks[10:]),ratio,bound)
            pack = defaultdict(list)
            for i, held in enumerate(blocks[10:]):
                past = flatten(blocks[i:i+10])
                rolling, rc = bounded_p95(past,bound)
                ts = (oracle,optimum(past,ratio,bound),rolling,static,30,60,120,300)
                for p,t,cl in zip(POLICIES,ts,(False,False,rc,sc,False,False,False,False)):
                    is_void = [x > t for x in held]
                    data = (t,[t+ratio*v for v in is_void],is_void,cl)
                    pack[p].append(data)
                    pooled[ratio][p].append(data)
            for p,items in pack.items():
                ans = measures(items)
                ans["oracle_mean_cost_s"] = measures(pack[POLICIES[0]])["mean_cost_s"]
                ans["normalized_vs_oracle"] = ans["mean_cost_s"] / ans["oracle_mean_cost_s"]
                ans["regret_pct"] = (ans["normalized_vs_oracle"]-1)*100
                ans["eval_real_rounds"] = len(items)
                ans["tmax_s"] = bound
                actual[provider,ratio,p] = ans
    totals = {}
    for ratio, pack in pooled.items():
        for p,items in pack.items():
            ans = measures(items)
            ans["oracle_mean_cost_s"] = measures(pack[POLICIES[0]])["mean_cost_s"]
            ans["normalized_vs_oracle"] = ans["mean_cost_s"] / ans["oracle_mean_cost_s"]
            ans["regret_pct"] = (ans["normalized_vs_oracle"]-1)*100
            ans["eval_provider_rounds"] = len(items)
            totals[ratio,p] = ans
    return actual, totals

def fixed_grid(providers, grid, pooled):
    ys = [sorted(v for i, v in g.items() if i != omit)[2]
          for gs in providers.values() for g in gs[10:] for omit in range(1, 9)]
    need(len(ys) == 600, "Holdout mask count")
    n = len(ys)
    counts = {t: sum(y > t for y in ys) for t in grid}
    output, candidate_rows = [], []
    for r in RATIOS:
        best = min(grid, key=lambda t: (n * t + r * counts[t], t))
        o, a = pooled[r, POLICIES[0]], pooled[r, POLICIES[1]]
        fixed = best + r * counts[best] / n
        output.append(dict(
            ratio_s=r, adaptive_t_s=a["mean_deadline_s"], adaptive_void_rate=a["void_rate"],
            adaptive_cost_s_eq=a["mean_cost_s"], oracle_cost_s_eq=o["mean_cost_s"],
            adaptive_regret_pct=a["regret_pct"], rolling_p95_regret_pct=pooled[r, POLICIES[2]]["regret_pct"],
            static_p95_regret_pct=pooled[r, POLICIES[3]]["regret_pct"],
            fixed_t_s=best, fixed_void_masks=counts[best], fixed_void_rate=counts[best]/n,
            fixed_cost_s_eq=fixed, fixed_regret_pct=100*(fixed/o["mean_cost_s"]-1),
            fixed_minus_adaptive_s_eq=fixed-a["mean_cost_s"], holdout_provider_rounds=75, masks=n,
        ))
        candidate_rows.extend(dict(ratio_s=r,t_s=t,void_masks=counts[t],masks=n,
                                   fixed_cost_s_eq=t+r*counts[t]/n,selected=(t==best)) for t in grid)
    return output, candidate_rows

def save(path, records):
    with path.open("x", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=tuple(records[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(records)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir", required=True, type=Path, help="new directory")
    args = p.parse_args()
    source = inputs()
    provider_rows, pooled = points(source)
    need((len(provider_rows), len(pooled)) == (240, 48), "Point-estimate output coverage")
    a, _ = fixed_grid(source, ORIGINAL, pooled)
    b, landscape = fixed_grid(source, GRID100, pooled)
    args.output_dir.mkdir(parents=True, exist_ok=False)
    save(args.output_dir / "table13_original_four_point.csv", a)
    save(args.output_dir / "table13_revision_grid100.csv", b)
    save(args.output_dir / "table13_grid100_candidates.csv", landscape)
    print("TABLE13_REPLAY_OK=6 original rows; 6 revised rows; 600 grid candidate rows")
    print("GRID100_FIXED_DEADLINES_S=" + ",".join(str(row["fixed_t_s"]) for row in b))

if __name__ == "__main__":
    main()
