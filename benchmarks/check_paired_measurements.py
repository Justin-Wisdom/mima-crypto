"""Check logged ratios against raw ns samples; never discard noisy samples.
Accepts two-batch logs and four-batch ABBA/BAAB logs. Descriptive statistics
only, not a significance test. Usage: python ... <log> [<log> ...]
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import statistics

parser = argparse.ArgumentParser()
parser.add_argument("logs", nargs="+", type=Path)
args = parser.parse_args()
for path in args.logs:
    groups = defaultdict(list)
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        displayed = re.search(r"\bratio=(\d+\.\d+)", line)
        if not displayed or not re.search(r"\bpair=\d+", line):
            continue
        operation = re.search(r"operation=(\w+)", line)
        name = operation[1] if operation else "microbenchmark"
        if "samples_ns=" in line:
            order = json.loads(re.search(r"order=(\[[^]]+\])", line)[1])
            samples = json.loads(re.search(r"samples_ns=(\[[^]]+\])", line)[1])
            assert len(order) == len(samples) == 4, (path, number)
            assert order in ([True, False, False, True], [False, True, True, False]), (path, number)
            totals = [sum(sample for variant, sample in zip(order, samples) if variant == value)
                      for value in (False, True)]
            actual = totals[1] / totals[0]
        else:
            values = re.findall(r"\b(\w+)_ns=(\d+)", line)
            assert len(values) == 2 and values[1][0] == "reference", (path, number)
            actual = int(values[0][1]) / int(values[1][1])
        assert abs(actual - float(displayed[1])) <= 0.00000051, (path, number, actual, displayed[1])
        groups[name].append(actual)
    assert groups, f"No raw measurements in {path}"
    print(path.name)
    for name, ratios in groups.items():
        print(f"  {name}: n={len(ratios)} median={statistics.median(ratios):.9f} "
              f"min={min(ratios):.6f} max={max(ratios):.6f} "
              f"faster={sum(value < 1 for value in ratios)}/{len(ratios)}")
