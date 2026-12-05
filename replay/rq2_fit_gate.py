"""Latency fit and explicitly labelled post-submission parametric gate."""
import argparse
import json
from math import comb
from pathlib import Path
import sys
import warnings

import numpy as np
from scipy import stats

sys.path.insert(0, str(Path(__file__).resolve().parent))
from table13 import inputs

N_AGENTS = 8
QUORUM_K = 3
KEPT = 7
ROUNDS_PER_PROVIDER = 25
REPLICATES = 2000
SEED = 20260803
ALPHA = 0.05
STATISTICS = ("ks", "void_rate")
FAMILIES = {
    "Lognormal": stats.lognorm,
    "Gamma": stats.gamma,
    "Weibull": stats.weibull_min,
    "Log-logistic": stats.fisk,
    "Generalized Gamma": stats.gengamma,
}


def waiting_matrix(provider, rounds):
    return np.asarray([[row[i] for i in range(1, 9)] for row in rounds[provider]])


def _windows(provider, rounds):
    return np.repeat(np.arange(1, 6), 5)


def fit_families(provider: str, rounds: dict) -> dict:
    """Full-sample MLE and leave-one-time-window-out CV for the five families."""
    W = waiting_matrix(provider, rounds)
    win = _windows(provider, rounds)
    valid = W.ravel()[np.isfinite(W.ravel())]
    n = valid.size
    out = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for name, dist in FAMILIES.items():
            par = dist.fit(valid, floc=0)
            k = len(par) - 1                      # loc is fixed, not estimated
            ll = float(np.sum(dist.logpdf(valid, *par)))
            total_nll, held = 0.0, 0
            folds = []
            for w in np.unique(win):
                train = W[win != w].ravel()
                test = W[win == w].ravel()
                tr = train[np.isfinite(train)]
                te = test[np.isfinite(test)]
                fp = dist.fit(tr, floc=0)
                total_nll += -float(np.sum(dist.logpdf(te, *fp)))
                held += te.size
                folds.append({"held_out_window": int(w),
                              "train_validity_rate": float(np.isfinite(train).mean()),
                              "params": [float(x) for x in fp]})
            out[name] = {
                "family": name, "n_valid": int(n),
                "params": [float(x) for x in par], "loglik": ll,
                "aicc": float(2 * k - 2 * ll + 2 * k * (k + 1) / (n - k - 1)),
                "bic": float(k * np.log(n) - 2 * ll),
                "ks": float(stats.kstest(valid, dist.cdf, args=par).statistic),
                "cv_nll_per_obs": total_nll / held,
                "folds": folds,
            }
    best = min(out, key=lambda f: out[f]["cv_nll_per_obs"])
    return {"candidates": out, "best_oof_family": best,
            "selection": "minimum leave-one-time-window-out NLL per held-out observation",
            "validity_rate": float(np.isfinite(W.ravel()).mean())}


def quorum_cdf(p):
    p = np.asarray(p, float)
    return sum(comb(KEPT, j) * p ** j * (1 - p) ** (KEPT - j)
               for j in range(QUORUM_K, KEPT + 1))


def _y3(W: np.ndarray) -> np.ndarray:
    return np.array([[np.sort(np.delete(w, j))[QUORUM_K - 1]
                      for j in range(N_AGENTS)] for w in W]).ravel()


def _ks(y3: np.ndarray, cdf_at_points: np.ndarray, n: int) -> float:
    finite = np.sort(y3[np.isfinite(y3)])
    if finite.size == 0:
        return float("nan")
    upper = np.arange(1, finite.size + 1) / n
    lower = np.arange(0, finite.size) / n
    return float(max(np.max(np.abs(upper - cdf_at_points)),
                     np.max(np.abs(lower - cdf_at_points))))


def _statistics(W: np.ndarray, dist, params, r: float) -> dict:
    y3 = _y3(W)
    finite = np.sort(y3[np.isfinite(y3)])
    return {"ks": _ks(y3, quorum_cdf(r * dist.cdf(finite, *params)), y3.size),
            "void_rate": float((~np.isfinite(y3)).mean())}


def test_provider(provider: str, rounds: dict, family: str | None = None,
                  replicates: int = REPLICATES, seed: int = SEED,
                  alpha: float = ALPHA) -> dict:
    W = waiting_matrix(provider, rounds)
    fits = fit_families(provider, rounds)
    fam = family or fits["best_oof_family"]
    dist = FAMILIES[fam]
    valid = np.isfinite(W)
    r_hat = float(valid.mean())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        theta_hat = dist.fit(W[valid], floc=0)
        observed = _statistics(W, dist, theta_hat, r_hat)

        rng = np.random.default_rng(seed)
        draws = {s: np.full(replicates, np.nan) for s in STATISTICS}
        degenerate = 0
        for b in range(replicates):
            is_valid = rng.random((ROUNDS_PER_PROVIDER, N_AGENTS)) < r_hat
            latency = dist.rvs(*theta_hat, size=(ROUNDS_PER_PROVIDER, N_AGENTS),
                               random_state=rng)
            if is_valid.sum() < 10:          # cannot re-estimate; recorded
                degenerate += 1
                continue
            Wb = np.where(is_valid, latency, np.inf)
            # re-estimate inside the replicate: this is what makes the test
            # valid for an estimated-parameter null
            theta_b = dist.fit(latency[is_valid], floc=0)
            for s, v in _statistics(Wb, dist, theta_b, float(is_valid.mean())).items():
                draws[s][b] = v

    out = {"provider": provider, "family": fam,
           "validity_rate": r_hat, "params": [float(x) for x in theta_hat],
           "replicates": replicates, "degenerate_replicates": degenerate,
           "seed": seed, "alpha": alpha,
           "null": "8 Agents independent within a round; valid ~ Bernoulli(r); "
                   "waiting time ~ F(theta); parameters re-estimated in every replicate",
           "test": "one-sided parametric bootstrap, p = (1 + #{sim >= obs}) / (B + 1)"}
    reject = []
    for s in STATISTICS:
        sim = draws[s][np.isfinite(draws[s])]
        p = float((1 + int((sim >= observed[s]).sum())) / (sim.size + 1))
        out[f"{s}_observed"] = observed[s]
        out[f"{s}_null_mean"] = float(sim.mean())
        out[f"{s}_null_p95"] = float(np.percentile(sim, 95))
        out[f"{s}_p_value"] = p
        out[f"{s}_rejects"] = bool(p < alpha)
        reject.append(p < alpha)
    out["parametric_branch_accepted"] = not any(reject)
    out["final_decision"] = ("Parametric candidate passes this diagnostic"
                             if out["parametric_branch_accepted"] else
                             "Parametric candidate is rejected by this diagnostic")
    out["min_p_value"] = min(out[f"{s}_p_value"] for s in STATISTICS)
    out["p_value_floor"] = 1.0 / (replicates + 1)
    return out


def run(rounds: dict, providers, replicates: int = REPLICATES,
        seed: int = SEED, alpha: float = ALPHA) -> dict:
    rows = [test_provider(p, rounds, replicates=replicates, seed=seed, alpha=alpha)
            for p in providers]
    n_tests = len(rows) * len(STATISTICS)
    bonf = alpha / n_tests
    for r in rows:
        r["bonferroni_alpha"] = bonf
        r["rejects_under_bonferroni"] = bool(r["min_p_value"] < bonf)
    return {"rows": rows, "alpha": alpha, "tests": n_tests,
            "bonferroni_alpha": bonf,
            "providers_rejecting_at_alpha":
                sum(not r["parametric_branch_accepted"] for r in rows),
            "providers_rejecting_under_bonferroni":
                sum(r["rejects_under_bonferroni"] for r in rows)}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--replicates", type=int, default=REPLICATES)
    args = p.parse_args()
    if not 10 <= args.replicates <= 10000:
        p.error("--replicates must be in 10..10000")
    source = inputs()
    providers = sorted(source)
    fits = {provider: fit_families(provider, source) for provider in providers}
    result = {
        "scope": "full-sample parametric bootstrap diagnostic; not the historical gate",
        "fit_selection": "leave-one-time-window-out NLL",
        "fits": fits,
        "gate": run(source, providers, replicates=args.replicates),
    }
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, allow_nan=False)
        f.write("\n")
    print(f"RQ2_FIT_DIAGNOSTIC_OK=5 providers; 5 families; {args.replicates} bootstrap draws per provider")


if __name__ == "__main__":
    main()
