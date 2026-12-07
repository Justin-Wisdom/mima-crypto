//! B5 时延自测：为多把不同密钥采集签名耗时样本，输出 CSV 与统计摘要。
//!
//! 用途：
//!   1. 供 KS 检验判断"不同密钥下的时延分布是否有显著差异"；
//!   2. 作为"常数时间改造前后"的性能对照（同一份工具在改造前的提交上也能跑，
//!      因为它只用 `keygen` / `sign` 这两个自始就存在的公开接口）。
//!
//! 用法：
//!   cargo run --release -p sm2 --example timing -- --keys 8 --iters 1500 --csv out.csv
//!   cargo run --release -p sm2 --example timing -- --keys 8 --iters 1500 --same-key
//!
//! # 采样方法学（这部分错了，整份结论都不成立）
//!
//! * **每轮洗牌**：外层是样本序号、内层是密钥序号，但每轮的内层顺序都重新
//!   洗牌。若内层固定按 0,1,2… 采，那么"轮内第几个"就与密钥序号完全相关，
//!   任何轮内系统性效应（缓存状态、分支预测器状态、DVFS 爬坡）都会被 KS 检验
//!   误判成"密钥导致的差异"。
//! * **最小值估计（`--repeat R`）**：每个样本取 R 次重复里的最小值。
//!   操作系统抢占、缺页、DVFS 降频都会给单次测量叠加**正向**噪声，
//!   最小值对这种加性噪声是稳健的，也是侧信道测量里的常规做法。
//!   不做这一步的后果是实测过的：某次采样里出现了一个 3079 秒的样本
//!   （进程被挂起，`Instant` 用的是单调时钟，把挂起时间也算了进去），
//!   直接把那把密钥的均值从 11 ms 拉到 2 秒。
//! * **单一槽位**：所有测量复用同一个私钥内存位置，每次调用前把目标密钥的
//!   字节拷进去（拷贝在计时区间之外）。若给每把密钥分配独立槽位，
//!   "槽位地址"本身就会带来约 0.2% 的系统性耗时差异——实测现象是：
//!   即便 8 个槽放的是**同一把**密钥，KS 检验依然报告显著差异。
//!   n=800 时 KS 的检出力足以测出这种量级，所以必须从源头消掉。
//! * **预热**：正式采样前先跑若干轮，把缓存与分支预测器跑热，
//!   避免开头样本系统性偏慢。
//! * **`--same-key` 对照**：所有密钥槽复用同一把私钥。此时 KS 检验
//!   **必须不显著**；若显著，说明差异来自测量系统而不是密钥，
//!   那么任何"通过 KS 检验"的结论都不可信。这是判断方法学是否成立的关键对照。

use std::time::Instant;

use sm2::{keygen, sign, PrivateKey};

/// 确定性伪随机源，保证多台机器 / 多次运行拿到同一组密钥与同一套洗牌顺序。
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
    let repeat = arg_usize(&args, "--repeat", 1).max(1);

    assert!(key_count >= 2, "至少需要 2 把密钥才能做分布比较");

    // 固定消息：只让密钥变化，其它输入完全一致
    let msg = b"telemetry heartbeat";
    let mut rng = det_rng(0xA1_36);
    let key_bytes: Vec<[u8; 32]> = if same_key {
        let kp = keygen(&mut rng).0;
        (0..key_count).map(|_| kp.0).collect()
    } else {
        (0..key_count).map(|_| keygen(&mut rng).0 .0).collect()
    };

    // 所有测量共用这一个私钥缓冲，消除槽位地址差异（见模块文档）
    let mut sk = PrivateKey([0u8; 32]);

    // 预热
    for _ in 0..64 {
        for bytes in &key_bytes {
            sk.0.copy_from_slice(bytes);
            std::hint::black_box(sign(&sk, msg));
        }
    }

    let mut samples: Vec<Vec<u64>> = vec![Vec::with_capacity(iters); key_count];
    let mut order: Vec<usize> = (0..key_count).collect();
    let mut shuffle_state = 0x1234_5678_9ABC_DEF0u64;

    for _ in 0..iters {
        // Fisher-Yates 洗牌（确定性 PRNG，保证可复现）
        for i in (1..key_count).rev() {
            shuffle_state = shuffle_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((shuffle_state >> 33) as usize) % (i + 1);
            order.swap(i, j);
        }

        for &k in &order {
            sk.0.copy_from_slice(&key_bytes[k]); // 拷贝不计入耗时区间
                                                 // 取 repeat 次重复的最小值：正加性噪声（抢占、缺页、降频）
                                                 // 只会让某次测量偏大，最小值能把这些干扰滤掉。
            let mut best = u64::MAX;
            for _ in 0..repeat {
                let t0 = Instant::now();
                let sig = sign(&sk, msg);
                let dt = t0.elapsed().as_nanos() as u64;
                std::hint::black_box(sig);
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
    eprintln!("\n===== 时延摘要：{label} =====");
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
