#!/usr/bin/env python3
"""SM4 时延侧信道分析：多密钥加密耗时的分布检验与盒须图。

配套工具是 `crates/sm4/examples/timing.rs`，它按**轮转方式**为多把密钥采样：

    cargo run --release -p sm4 --example timing -- \
        --impl table --keys 8 --iters 1500 --repeat 8 --csv table.csv
    cargo run --release -p sm4 --example timing -- \
        --impl ct    --keys 8 --iters 800  --repeat 3 --csv ct.csv

本脚本读入该 CSV，回答验收要求的那个问题——
「不同密钥下加密时延分布 KS 检验是否无显著差异」，并输出盒须图。

用法：
    python benchmarks/sm4_timing_ks.py table.csv --label table -o benchmarks
    python benchmarks/sm4_timing_ks.py ct.csv    --label bitslice -o benchmarks

输出：
    <out>/sm4-timing-<label>.png    盒须图
    <out>/sm4-timing-<label>.md     统计结论（可直接贴进报告）

统计口径说明：
  * 两两 KS 检验（scipy.stats.ks_2samp，双侧）覆盖全部 C(k,2) 对密钥，
    用 Bonferroni 校正把族错误率压回 0.05；
  * 另做一次 Kruskal–Wallis 全局检验，作为"所有密钥分布是否同源"的单一判据——
    它比 C(k,2) 次两两检验更不容易被多重比较放大假阳性；
  * 轮转采样已经让调频/缓存等时间漂移均匀摊到各密钥上，
    否则 KS 检验的独立同分布假设不成立，结论无效。
"""

from __future__ import annotations

import argparse
import csv
import itertools
import math
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy import stats

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


def load_samples(path: Path) -> dict[int, list[int]]:
    groups: dict[int, list[int]] = defaultdict(list)
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            groups[int(row["key"])].append(int(row["nanos"]))
    if len(groups) < 2:
        sys.exit(f"{path}: 至少需要 2 把密钥的样本")
    return dict(sorted(groups.items()))


def filter_outliers(s: np.ndarray) -> tuple[np.ndarray, int]:
    """剔除 Tukey 定义的「远离群点」（> Q3 + 3·IQR）。

    偶发的进程挂起会给出几十倍于中位数的样本（`Instant` 是单调时钟，
    会把系统挂起时间也算进去）。这类样本与密钥无关，纯属环境噪声；
    但 KS 检验比较的是完整经验分布函数，尾部一个极端值就足以让结论翻转。
    阈值对所有密钥一视同仁，剔除数量如实报告，不做静默处理。

    注意：`Instant` 在树莓派上有约 8 ns 的量化台阶，整数计数会让 IQR 退化为 0，
    此时 `Q3 + 3·IQR = Q3` 会把所有大于中位数的样本全部误删。IQR 为 0 时
    直接跳过过滤（量化误差本身远小于被测运算耗时）。
    """
    q1, q3 = np.percentile(s, [25, 75])
    iqr = q3 - q1
    if iqr <= 0.0:
        return s, 0
    threshold = q3 + 3.0 * iqr
    keep = s <= threshold
    return s[keep], int((~keep).sum())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", type=Path, help="timing.rs 输出的 CSV")
    ap.add_argument("--label", default="run", help="本次运行的标签（用于文件名与标题）")
    ap.add_argument("-o", "--out", type=Path, default=Path("benchmarks"), help="输出目录")
    ap.add_argument("--alpha", type=float, default=0.05, help="显著性水平")
    ap.add_argument("--keep-outliers", action="store_true", help="不做离群点过滤（用于对照）")
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    raw = load_samples(args.csv)
    keys = list(raw)
    excluded = {}
    if args.keep_outliers:
        samples = [np.asarray(raw[k], dtype=np.float64) for k in keys]
        for k in keys:
            excluded[k] = 0
    else:
        samples = []
        for k in keys:
            kept, n_out = filter_outliers(np.asarray(raw[k], dtype=np.float64))
            samples.append(kept)
            excluded[k] = n_out
    total_excluded = sum(excluded.values())
    total_raw = sum(len(v) for v in raw.values())

    # ---------------- 描述统计 ----------------
    rows = []
    for k, s in zip(keys, samples):
        rows.append(
            {
                "key": k,
                "n": len(s),
                "mean_us": s.mean() / 1e3,
                "median_us": np.median(s) / 1e3,
                "std_us": s.std(ddof=1) / 1e3,
                "cv_pct": 100.0 * s.std(ddof=1) / s.mean(),
                "p95_us": np.percentile(s, 95) / 1e3,
            }
        )
    means = np.array([r["mean_us"] for r in rows])
    spread = (means.max() - means.min()) / means.mean()

    # ---------------- 两两 KS 检验 ----------------
    pairs = list(itertools.combinations(range(len(keys)), 2))
    ks_p = []
    for i, j in pairs:
        _, p = stats.ks_2samp(samples[i], samples[j], alternative="two-sided")
        if math.isnan(p):  # 两组都是常量序列时 scipy 返回 nan
            p = 1.0
        ks_p.append(p)
    ks_p = np.asarray(ks_p)
    bonferroni = args.alpha / len(pairs)
    n_sig = int((ks_p < bonferroni).sum())

    # ---------------- 全局 Kruskal–Wallis ----------------
    all_values = np.concatenate(samples)
    if np.unique(all_values).size < 2:  # 全部样本完全相同（量化到此）
        h_stat, kw_p = 0.0, 1.0
    else:
        h_stat, kw_p = stats.kruskal(*samples)

    # ---------------- 盒须图 ----------------
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.boxplot([s / 1e3 for s in samples], labels=[str(k) for k in keys], showfliers=False)
    ax.set_xlabel("key index")
    ax.set_ylabel("SM4 encrypt latency (microseconds)")
    ax.set_title(
        f"SM4 encrypt latency per key  [{args.label}]  "
        f"(Kruskal-Wallis p = {kw_p:.3f})"
    )
    ax.grid(axis="y", alpha=0.3)
    png = args.out / f"sm4-timing-{args.label}.png"
    fig.tight_layout()
    fig.savefig(png, dpi=160)
    plt.close(fig)

    # ---------------- Markdown 结论 ----------------
    md = []
    md.append(f"# SM4 加密时延分布检验（{args.label}）\n")
    md.append(f"- 数据：`{args.csv.name}`，{len(keys)} 把密钥 × {len(samples[0])} 个样本")
    md.append("- 采样方式：轮转 + 每轮洗牌；每个样本取 R 次重复的最小值")
    if args.keep_outliers:
        md.append("- 离群点：**未过滤**（对照）")
    else:
        md.append(
            f"- 离群点：Tukey 远离群点（> Q3+3·IQR）已剔除，"
            f"共 {total_excluded}/{total_raw} 个（{100.0 * total_excluded / total_raw:.2f}%）"
        )
    md.append("## 各密钥描述统计（微秒）\n")
    md.append("| key | n | mean | median | std | CV% | p95 |")
    md.append("|---|---|---|---|---|---|---|")
    for r in rows:
        md.append(
            f"| {r['key']} | {r['n']} | {r['mean_us']:.3f} | {r['median_us']:.3f} | "
            f"{r['std_us']:.3f} | {r['cv_pct']:.2f} | {r['p95_us']:.3f} |"
        )
    md.append(f"\n各密钥均值极差 / 总均值 = **{spread * 100:.2f}%**\n")
    md.append("## 假设检验\n")
    md.append(f"- 两两 KS 检验：{len(pairs)} 对，Bonferroni 阈值 α' = {bonferroni:.5f}")
    md.append(f"  - 最小 p 值 = {ks_p.min():.4f}")
    md.append(f"  - 显著对数 = **{n_sig} / {len(pairs)}**")
    md.append(f"- Kruskal–Wallis 全局检验：H = {h_stat:.3f}，p = **{kw_p:.4f}**\n")
    verdict = "无显著差异（通过）" if (n_sig == 0 and kw_p > args.alpha) else "存在显著差异（不通过）"
    md.append(f"**结论：不同密钥下的加密时延分布 {verdict}。**\n")
    mdp = args.out / f"sm4-timing-{args.label}.md"
    mdp.write_text("\n".join(md), encoding="utf-8")

    # ---------------- 终端摘要 ----------------
    print("\n".join(md))
    print(f"\n[ks] 盒须图 -> {png}")
    print(f"[ks] 结论   -> {mdp}")
    return 0 if (n_sig == 0 and kw_p > args.alpha) else 1


if __name__ == "__main__":
    raise SystemExit(main())
