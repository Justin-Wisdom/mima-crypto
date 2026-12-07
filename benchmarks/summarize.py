#!/usr/bin/env python3
"""Generate benchmark CSV/Markdown exclusively from Criterion raw estimates."""
from __future__ import annotations

import csv
import json
import platform
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRITERION = ROOT / "target" / "criterion"
OUT = ROOT / "benchmarks"


def estimate_rows(crate: str, group: str, accepted: set[str], bytes_per_unit: int):
    rows = []
    for path in sorted((CRITERION / group).glob("*/[0-9]*/new/estimates.json")):
        operation = path.parts[-4]
        if operation not in accepted:
            continue
        unit = int(path.parts[-3])
        estimate = json.loads(path.read_text())["median"]
        median_ns = estimate["point_estimate"]
        throughput = unit * bytes_per_unit / (median_ns / 1e9) / (1024 * 1024)
        rows.append({
            "crate": crate,
            "backend": operation,
            "unit": unit,
            "median_ns": f"{median_ns:.1f}",
            "MiB_per_second": f"{throughput:.3f}",
            "source": str(path.relative_to(ROOT)).replace("\\", "/"),
        })
    return rows


def main():
    rows = estimate_rows("SM4", "sm4_throughput", {"reference_batch", "optimized_batch", "gmssl_batch"}, 16)
    rows += estimate_rows("SM3", "sm3_throughput", {"rust", "gmssl"}, 1)
    fields = ["crate", "backend", "unit", "median_ns", "MiB_per_second", "source"]
    with (OUT / "criterion-summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    cpu = subprocess.run(
        ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)"],
        capture_output=True, text=True,
    ).stdout.strip() or "unknown"
    lines = [
        "# Criterion benchmark results",
        "",
        "All values below are generated from Criterion `estimates.json` raw output. No performance values are hand-entered.",
        "",
        f"- Host: `{platform.platform()}`",
        f"- CPU: `{cpu}`",
        f"- Rust: `{subprocess.run(['rustc', '-V'], capture_output=True, text=True).stdout.strip()}`",
        "- Rust target: `x86_64-pc-windows-msvc`; AVX2 enabled for SM4 run.",
        "- GmSSL: `3.3.0-dev.1183`, commit `24ae482`, Release build with AVX2 enabled.",
        "- Criterion: SM4 comparison ran in one Criterion process; GmSSL DLL loaded through FFI.",
        "- Metric: Criterion median estimate and derived MiB/s. SM4 unit is blocks; SM3 unit is bytes.",
        "",
        "| Crate | Implementation | Unit | Median (ns) | Throughput (MiB/s) | Raw Criterion source |",
        "|---|---|---:|---:|---:|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['crate']} | {row['backend']} | {row['unit']} | {float(row['median_ns']):.1f} | "
            f"{float(row['MiB_per_second']):.3f} | `{row['source']}` |"
        )

    lines += ["", "## SM4 AVX2 vs portable Rust baseline", "", "| Blocks | Portable MiB/s | AVX2 MiB/s | Speedup |", "|---:|---:|---:|---:|"]
    for count in [8, 64, 1024, 4096]:
        base = next((float(r["MiB_per_second"]) for r in rows if r["crate"] == "SM4" and r["backend"] == "reference_batch" and r["unit"] == count), None)
        opt = next((float(r["MiB_per_second"]) for r in rows if r["crate"] == "SM4" and r["backend"] == "optimized_batch" and r["unit"] == count), None)
        if base and opt:
            lines.append(f"| {count} | {base:.3f} | {opt:.3f} | {opt / base:.2f}x |")

    lines += [
        "",
        "## Scope and limitations",
        "",
        "The Rust optimized path improves throughput over the same Rust portable batch implementation. The current AVX2/NEON code vectorizes round linear transforms but still performs S-box substitutions per lane, so it is not a constant-time bitslice implementation. GmSSL is faster on this host. ARM64 code has been cross-compiled, but no Raspberry Pi/ARM hardware is available here, so the required ARM benchmark row is intentionally absent. SM3 GmSSL FFI Criterion entries require rebuilding/running the SM3 bench with `gmssl-bench`; do not substitute the standalone C timing harness for Criterion results.",
        "",
        "## Reproduction",
        "",
        "`GMSSL_DLL=<path-to-libgmssl.dll> RUSTFLAGS=\"-C target-feature=+avx2\" cargo bench -p sm4 --features gmssl-bench --bench sm4_bench`",
        "",
        "`python benchmarks/summarize.py`",
    ]
    (OUT / "criterion-summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
