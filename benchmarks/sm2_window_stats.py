import csv
import itertools
from collections import defaultdict
from pathlib import Path
import numpy as np
from scipy import stats

root = Path(__file__).resolve().parent / 'timing-data'
for name in ('sm2-window.csv', 'sm2-window-control.csv', 'sm2-precompute.csv', 'sm2-precompute-control.csv'):
    if not (root / name).exists():
        continue
    groups = defaultdict(list)
    with (root / name).open() as f:
        for row in csv.DictReader(f):
            groups[int(row['key'])].append(int(row['nanos']))
    arrays = [np.array(groups[k]) for k in sorted(groups)]
    tests = [stats.ks_2samp(a, b) for a, b in itertools.combinations(arrays, 2)]
    kw = stats.kruskal(*arrays)
    means = np.array([a.mean() for a in arrays])
    print(name, 'RAW, no sample removal')
    print('n=', [len(a) for a in arrays])
    print('median_us=', [round(float(np.median(a))/1000, 3) for a in arrays])
    print('spread_pct=', np.ptp(means)/means.mean()*100)
    print('KS significant=', sum(t.pvalue < 0.05/len(tests) for t in tests), '/', len(tests))
    print('KS min_p=', min(t.pvalue for t in tests), 'KW p=', kw.pvalue)
