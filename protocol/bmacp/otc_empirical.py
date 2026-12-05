"""Empirical OTC deadline selection extracted from the replay engine.

This module takes caller-supplied quorum times; it carries no replay inputs.
"""

import numpy as np

TMIN = 0.001


def select(y, r, upper, cap=None):
    """Return the shortest minimum-cost deadline and cap-infeasibility flag."""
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
