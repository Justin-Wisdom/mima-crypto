#!/usr/bin/env python3
"""Report unfiltered per-key timing statistics; CSV schema: key,iter,nanos."""
import csv
import itertools
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy import stats


def report(path):
    groups = defaultdict(list)
    with path.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            groups[int(row["key"])].append(int(row["nanos"]))
    arrays = [np.asarray(groups[key]) for key in sorted(groups)]
    if len(arrays) < 2 or any(len(a) < 2 for a in arrays):
        raise ValueError("Need at least two groups with two samples each")
    comparisons = [stats.ks_2samp(a, b) for a, b in itertools.combinations(arrays, 2)]
    means = np.array([a.mean() for a in arrays])
    print(path.name, "RAW: no sample removal")
    print("n=", [len(a) for a in arrays])
    print("median_us=", [round(float(np.median(a)) / 1000, 6) for a in arrays])
    print("spread_pct=", float(np.ptp(means) / means.mean() * 100))
    print("KS significant=", sum(t.pvalue < 0.05 / len(comparisons) for t in comparisons), "/", len(comparisons))
    print("KS max_D=", max(t.statistic for t in comparisons), "min_p=", min(t.pvalue for t in comparisons))
    if np.unique(np.concatenate(arrays)).size > 1:
        print("KW p=", stats.kruskal(*arrays).pvalue)
    else:
        print("KW undefined: all samples quantized to the same value")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: timing_stats_raw.py CSV [CSV ...]")
    for argument in sys.argv[1:]:
        report(Path(argument))
