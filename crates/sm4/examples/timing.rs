//! SM4 时延自测：为多把不同密钥采集**加密**耗时样本，输出 CSV 与统计摘要。
//!
//! 用途：为「查表实现 vs 位切片常量时间实现」的时延分布 KS 检验提供数据，
//! 回答验收问题——「加密耗时是否与**密钥**相关」。配套脚本
//! `benchmarks/sm4_timing_ks.py`。
//!
//! 用法：
//!   cargo run --release -p sm4 --example timing -- \
//!       --impl table --keys 8 --iters 1500 --repeat 8 --csv table.csv
//!   cargo run --release -p sm4 --example timing -- \
//!       --impl ct    --keys 8 --iters 800  --repeat 3 --csv ct.csv
//!   cargo run --release -p sm4 --example timing -- \
//!       --impl ct-prepared --keys 8 --iters 800 --repeat 3 --csv prepared.csv
//!   ct-prepared 在计时外扩展密钥；ct 则包含密钥扩展与析构清零。
//!
//! # 采样方法学（与 sm2/examples/timing.rs 同源）
//!
//! * **每轮洗牌**：外层样本序号、内层密钥序号，每轮重新洗牌，避免「轮内位置」
//!   与密钥序号相关而被 KS 误判为密钥差异。
//! * **最小值估计（`--repeat R`）**：每样本取 R 次重复的最小值，滤掉抢占/缺页
//!   造成的**正向**加性噪声（这是侧信道测量的常规做法）。
//! * **单一槽位**：所有测量复用同一个 `Sm4Key` 内存位置，每次调用前把目标密钥
//!   字节拷入（拷贝在计时区间之外），消除「槽位地址」带来的系统性差异。
//! * **预热**：正式采样前先跑若干轮，把缓存与分支预测器跑热。
//! * **固定明文**：原地加密的块在每次重复前恢复，恢复在计时区间之外。
//!   否则不同密钥的样本会继承前一密钥的输出，造成密钥与输入状态混杂。
//! * **`--same-key` 对照**：所有槽位复用同一把密钥。此时 KS **必须不显著**；
//!   若显著，说明差异来自测量系统而非密钥，任何「通过」结论都不可信。

use std::time::Instant;

use sm4::{encrypt_block, encrypt_blocks_constant_time, Sm4CtKey, Sm4Key, BLOCK_LEN};

/// 位切片实现一次处理的块数（= bitslice::LANES）。
const CT_BLOCKS: usize = 64;

fn det_rng(mut seed: u64) -> impl FnMut(&mut [u8]) {
    move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (seed >> 33) as u8;
        }
    }
}

fn arg_usize(args: &[String], name: &str, default: usize) -> usize {
    args.windows(2)
        .find(|w| w[0] == name)
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(default)
}

fn arg_string(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let key_count = arg_usize(&args, "--keys", 8);
    let iters = arg_usize(&args, "--iters", 1500);
    let csv_path = arg_string(&args, "--csv");
    let label = arg_string(&args, "--label").unwrap_or_else(|| "current".to_string());
    let same_key = args.iter().any(|a| a == "--same-key");
    let repeat = arg_usize(&args, "--repeat", 8).max(1);
    let imp = arg_string(&args, "--impl").unwrap_or_else(|| "table".to_string());
    let block_count = arg_usize(&args, "--blocks", if imp == "table" { 1 } else { CT_BLOCKS });

    assert!(key_count >= 2, "至少需要 2 把密钥才能做分布比较");
    assert!(iters >= 2, "至少需要两个样本以计算方差");
    assert!((1..=CT_BLOCKS).contains(&block_count), "--blocks 必须在 1..=64");
    assert!(imp != "table" || block_count == 1, "table 模式仅测单块");
    assert!(
        imp == "table" || imp == "ct" || imp == "ct-prepared",
        "`--impl` 只支持 table | ct | ct-prepared（收到 {imp}）"
    );

    // 固定明文：只让密钥变化，其它输入完全一致。
    let mut input = [0u8; BLOCK_LEN];
    for (i, b) in input.iter_mut().enumerate() {
        *b = (0x10 + i) as u8;
    }
    let mut blocks = [[0u8; BLOCK_LEN]; CT_BLOCKS];
    for blk in blocks.iter_mut() {
        *blk = input;
    }

    let mut rng = det_rng(0xA1_36);
    let key_bytes: Vec<[u8; 16]> = if same_key {
        let mut k = [0u8; 16];
        rng(&mut k);
        (0..key_count).map(|_| k).collect()
    } else {
        (0..key_count)
            .map(|_| {
                let mut k = [0u8; 16];
                rng(&mut k);
                k
            })
            .collect()
    };

    // 所有测量共用这一个密钥缓冲，消除槽位地址差异。
    let mut key = Sm4Key([0u8; 16]);

    let run = |key: &mut Sm4Key, blocks: &mut [[u8; BLOCK_LEN]; CT_BLOCKS], prepared: Option<&Sm4CtKey>| match imp.as_str() {
        "table" => {
            std::hint::black_box(encrypt_block(key, &input));
        }
        "ct-prepared" => {
            prepared.expect("prepared mode requires a context").encrypt_blocks(&mut blocks[..block_count]);
        }
        _ => {
            encrypt_blocks_constant_time(key, &mut blocks[..block_count]);
        }
    };

    // 预热
    for _ in 0..16 {
        for bytes in &key_bytes {
            key.0.copy_from_slice(bytes);
            let prepared = if imp == "ct-prepared" { Some(Sm4CtKey::new(&key)) } else { None };
            blocks.fill(input);
            run(&mut key, &mut blocks, prepared.as_ref());
        }
    }

    let mut samples: Vec<Vec<u64>> = vec![Vec::with_capacity(iters); key_count];
    let mut order: Vec<usize> = (0..key_count).collect();
    let mut shuffle_state = 0x1234_5678_9ABC_DEF0u64;

    for _ in 0..iters {
        for i in (1..key_count).rev() {
            shuffle_state = shuffle_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((shuffle_state >> 33) as usize) % (i + 1);
            order.swap(i, j);
        }

        for &k in &order {
            key.0.copy_from_slice(&key_bytes[k]); // 拷贝不计入耗时区间
            // Reuse a single stack position across keys; construction is not
            // timed in prepared mode, unlike the one-shot CT mode.
            let prepared = if imp == "ct-prepared" { Some(Sm4CtKey::new(&key)) } else { None };
            let mut best = u64::MAX;
            for _ in 0..repeat {
                // Always encrypt the same plaintext. CT encrypts in place;
                // otherwise previous samples/keys alter the next sample input.
                // This reset is outside the timing interval.
                blocks.fill(input);
                let t0 = Instant::now();
                run(&mut key, &mut blocks, prepared.as_ref());
                let dt = t0.elapsed().as_nanos() as u64;
                std::hint::black_box(&blocks);
                if dt < best {
                    best = dt;
                }
            }
            samples[k].push(best);
        }
    }

    // ---- CSV ----
    let mut csv = String::from("key,iter,nanos\n");
    for (k, row) in samples.iter().enumerate() {
        for (i, ns) in row.iter().enumerate() {
            csv.push_str(&format!("{k},{i},{ns}\n"));
        }
    }
    if let Some(path) = &csv_path {
        std::fs::write(path, &csv).expect("写出 CSV 失败");
        eprintln!("[timing] CSV 已写入 {path}");
    } else {
        print!("{csv}");
    }

    // ---- 摘要（打到 stderr，避免污染 CSV stdout）----
    eprintln!("\n===== SM4 时延摘要：{label}（impl={imp}, blocks={block_count}）=====");
    eprintln!(
        "{:<6} {:>12} {:>12} {:>12} {:>12}",
        "key", "mean(ns)", "median(ns)", "std(ns)", "n"
    );
    let mut all_means = Vec::new();
    for (k, row) in samples.iter().enumerate() {
        let mut sorted = row.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        let mean = row.iter().sum::<u64>() as f64 / n as f64;
        let median = sorted[n / 2] as f64;
        let var = row.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / (n as f64 - 1.0);
        all_means.push(mean);
        eprintln!(
            "{:<6} {:>12.1} {:>12.1} {:>12.1} {:>12}",
            k,
            mean,
            median,
            var.sqrt(),
            n
        );
    }
    let grand = all_means.iter().sum::<f64>() / all_means.len() as f64;
    let spread = (all_means.iter().cloned().fold(f64::MIN, f64::max)
        - all_means.iter().cloned().fold(f64::MAX, f64::min))
        / grand;
    eprintln!(
        "各密钥均值极差 / 总均值 = {:.4}（越小说明密钥对耗时影响越弱）",
        spread
    );
    if same_key {
        eprintln!("注意：本次为 --same-key 方法学对照，KS 检验应当不显著。");
    }
}
