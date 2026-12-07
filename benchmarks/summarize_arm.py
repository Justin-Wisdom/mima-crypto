#!/usr/bin/env python3
"""Build ARM (Raspberry Pi 4B) rows from raw Criterion estimates and merge them
into benchmarks/criterion-summary.csv, adding a `platform` column.

Raw inputs: benchmarks/arm-raw/**/new/estimates.json  (pulled from the Pi)
The x86_64 rows already in criterion-summary.csv are re-labelled platform=x86_64;
their numeric values are preserved unchanged (they are the real recorded run).
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "benchmarks"
ARMRaw = BENCH / "arm-raw"
CSV = BENCH / "criterion-summary.csv"

BYTES_PER_UNIT = {"SM4": 16, "SM3": 1}


def arm_rows():
    rows = []
    for est in sorted(ARMRaw.rglob("estimates.json")):
        rel = est.relative_to(ARMRaw)
        parts = rel.parts  # e.g. sm4_throughput/reference_batch/8/new/estimates.json
        median_ns = json.loads(est.read_text())["median"]["point_estimate"]
        if parts[0] == "sm4_throughput":
            crate, backend, unit = "SM4", parts[1], int(parts[2])
        elif parts[0] == "sm4_reference_single_block":
            crate, backend, unit = "SM4", "reference_single_block", 1
        elif parts[0] == "sm3_throughput":
            crate, backend, unit = "SM3", parts[1], int(parts[2])
        else:
            continue
        tp = unit * BYTES_PER_UNIT[crate] / (median_ns / 1e9) / (1024 * 1024)
        rows.append({
            "platform": "arm64",
            "crate": crate,
            "backend": backend,
            "unit": unit,
            "median_ns": f"{median_ns:.1f}",
            "MiB_per_second": f"{tp:.3f}",
            "source": str(est.relative_to(ROOT)).replace("\\", "/"),
        })
    return rows


def main():
    old = []
    if CSV.exists():
        with CSV.open(newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                # keep only the genuine x86_64 rows (their source is under target/criterion);
                # drop any previously-appended arm rows so this script is idempotent.
                if not r.get("source", "").startswith("target/criterion/"):
                    continue
                r.pop("platform", None)
                r["platform"] = "x86_64"
                old.append(r)

    rows = old + arm_rows()
    fields = ["platform", "crate", "backend", "unit", "median_ns", "MiB_per_second", "source"]
    with CSV.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in fields})
    print(f"wrote {CSV}: {len(old)} x86_64 rows + {len(rows)-len(old)} arm64 rows = {len(rows)}")


if __name__ == "__main__":
    main()
