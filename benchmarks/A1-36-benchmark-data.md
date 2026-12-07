# A1-36 基准测试数据

低空飞行器物联终端密码算法软件实现 —— 基准（benchmark）数据汇总。

算法吞吐和协议微基准由 Criterion 0.5 测量；K-S 使用独立计时采样，占比为推算。
Criterion 输出的中间 time 值是估计值，并非直接等同于样本中位数；旧表中的 median 标签据此理解。
下方原表保留优化前历史数据，**最新 SM2 数据见本节及 `SM2-optimization.md`**。原始来源：

- `bench/bench_fix.log` —— SM2 与 protocol（link1）平台数据（Pi 4B）
- `bench/bench_sm4ct.log` —— SM4 三实现（含常量时间位切片）平台数据（Pi 4B）
- `benchmarks/criterion-summary.csv` —— 跨平台（x86_64 / arm64）与 GmSSL 对照

---

## 最新：窗口求逆与完备倍点（Pi 4B，SSH 恢复后补测）

完整协商公平工作量补测：独立静态/临时密钥、相同ID、32字节KDF，四方计算结果一致。
Rust **1.6361 ms**、GmSSL **382.39 us**，约 **4.28x**；日志 `sm-round22-full.log`。
GmSSL输入带已准备本方公钥，Rust计时内推导，准备/缓存状态差异见SM2报告。
不再用完整协商/裸ECDH的约8倍比值作等价差距。

进一步校准消息级参考（`sm-round21-fair.log`，同密钥、同ID、32字节消息，双方每次计算ZA/摘要）：
系统随机源 keygen **179.96 vs 28.990 us**（6.21x）；
已提供公钥的签名 **225.14 vs 125.08 us**（1.80x）；
验签 **756.98 vs 265.33 us**（2.85x），GmSSL包装含曲线检查。
Rust仍解析字节公钥、GmSSL使用内部点，两边表示开销不同；不能当同指令路径。
这是基准口径修正而非新增提速。完整协商与裸ECDH仍不作等价性能比。

详见 `SM2-optimization.md` 阶段四。重新保存同平台旧部署基线，窗口求逆/选点优化后：
keygen 190.75→179.12 us，sign 442.47→405.08 us，sign_with_pk 251.49→226.78 us，
verify 817.92→804.56 us，完整协商 1.8018→1.7408 ms。
再以窗口版为独立基线接入齐次完备倍点，verify 806.49→**754.27 us**（-6.46%），
完整协商 1.7367→**1.6430 ms**（-5.40%）；keygen 稳态179.27 us，无显著变化。
首次 pubkey_of 约2.50–2.60 ms，96 KiB 公开基点表的初始化成本不可忽略。
签名多密钥与同密钥对照均 KS0/28、KW p>.05，未检出差异，不作形式化证明。
SM2 32项、protocol10项在Pi及Windows通过；同阶段Pi SM3 5项、SM4 18项通过。

SM3 四字分组调度候选在 Pi 稳定慢约3%，未接入；生产仍112.09/119.28 MiB/s。
GmSSL预摘要签名/验签、裸ECDH不能与消息级/完整协商直接判定等价差距；目标尚未达成。
日志 `sm-round17-*.log`、`sm-round19-*.log`、`sm-round20-*.log`，
原始 Criterion JSON 归档 `sm-round20-criterion.tar.gz` 与时序CSV保留。

## 历史：SM2 固定基点预计算 + SM3 压缩优化（Pi 4B）

自动迭代最新SM4 CT结果见 `ITERATION-LOG.md`：第6轮短块标量/长块SWAR混合CT。
预扩展1块 **7.5748µs**（旧30.272），2块 **15.117µs**（旧30.269）；
单次1块 **15.060µs**（旧37.955），65块预扩展59.968→37.160µs。
1024块单次32.382MiB/s、预扩展32.951MiB/s（同进程GmSSL9.9950，预扩展约3.30×），
本项目NEON44.868仍更快；两种CT API口径和长/短消息分开。
已识别短路径帧和528bytes，bulk链5280bytes，不当全程序上界；构造+析构7.4879µs。
SM4 18/18、protocol10/10通过；下方原始表保留历史基线。
固定明文8×800的1/64块、单次/预扩展、各同密钥对照八组均KS0/28（Bonferroni），
预扩展1块KW=.3262、64块KW=.8213，详见迭代日志；
此前 SM4 CT 样本没有在每次重复前恢复明文，旧结果仅作历史记录。

| 运算 | 优化前 | 优化后 | 加速比 |
|---|---|---|---|
| keygen | 1.4559 ms | 0.19157 ms | 7.60× |
| pubkey_of | 1.4556 ms | 0.19130 ms | 7.61× |
| sign | 6.1582 ms | 0.44307 ms | 13.90× |
| sign_with_pk | 4.6930 ms | 0.25072 ms | **18.72×** |
| verify | 2.9978 ms | 0.81822 ms | 3.66× |
| key_exchange | 5.9350 ms | 1.7955 ms | 3.31× |
| link1/handshake | 12.075 ms | **2.2405 ms** | 5.39× |

优化：模 n Montgomery 运算、单次条件减法约减、完备点加公共子式复用、
4-bit 固定窗口（全表扫描掩码选择），固定 G 的公开预计算表、联合双标量验签。
SM2 **30/30**，SM3 **5/5**，protocol **10/10** 通过。
新 SM2 多密钥采样 8×800、不剔除样本：KS 0/28，KW p=0.2204；同密钥对照 p=0.8626。
原始测量：`sm2-precompute-run.log`、`link1-precompute-run.log`。
基点表占 96 KiB，首次调用初始化；性能数据为初始化后的稳态。
与 GmSSL 仍有差距：最新 keygen 约慢 6.61×，缓存公钥签名约慢 2.39×，验签约慢 3.27×。
我们的完整 SM2 协商不能与 GmSSL 裸 ECDH 当作完全同一运算直接比较。

SM3 采用展开轮函数、交错消息扩展、16-word 循环缓冲和布尔式简化。
1 KiB **112.10 MiB/s**（原 55.98），64 KiB **119.27 MiB/s**（原 59.48），约 **2.00×**。
同次 GmSSL 分别为 123.23、132.48 MiB/s；仍落后约 9–10%，不能称领先。
原始测量 `sm3-unrolled-run.log`，细节 `SM3-optimization.md`。

---

## 0. 测试环境

| 项 | Platform A（开发机） | Platform B（机载终端） |
|---|---|---|
| 主机 | Windows-10 | Raspberry Pi 4 Model B Rev 1.5, SoC bcm2711 |
| CPU | Intel Core Ultra 9 185H (x86_64) | Cortex-A72 (ARMv8.0-A, 4 核, 4 GB) |
| ISA 特性 | AVX2 | `fp asimd evtstrm crc32 cpuid` —— **仅 NEON，无 ARMv8.2 SM4/SM3 扩展** |
| Rust | 1.98.1 | 1.99.0 |
| 目标三元组 | `x86_64-pc-windows-msvc` | `aarch64-unknown-linux-gnu`（原生编译运行） |
| GmSSL | 3.3.0-dev.1183 (`24ae482`), Release + AVX2 | 同版本，Pi 原生编译，经同一 FFI 测试框架加载 |
| 调频 | — | governor 锁定 `performance`；全程 `get_throttled=0x0`（温度 36→52 °C），测后还原 `ondemand` |
| 编译配置 | `release`，`lto=true`，`codegen-units=1` | 同左 |

---

## 1. SM2 与协议（Platform B / Pi 4B）

| bench id | lower | **median** | upper | 备注 |
|---|---|---|---|---|
| sm2/keygen | 1.4608 ms | **1.4608 ms** | 1.4608 ms | |
| sm2/pubkey_of | 1.4606 ms | **1.4606 ms** | 1.4607 ms | |
| sm2/validate_public_key | 915.08 ns | **915.14 ns** | 915.20 ns | |
| sm2/sign | 6.1488 ms | **6.1501 ms** | 6.1520 ms | |
| sm2/sign_with_pk | 4.6989 ms | **4.6991 ms** | 4.6994 ms | 新增优化路径 |
| sm2/verify | 2.9870 ms | **2.9871 ms** | 2.9873 ms | |
| sm2/key_exchange | 5.9103 ms | **5.9116 ms** | 5.9136 ms | |
| link1/handshake | 12.071 ms | **12.075 ms** | 12.080 ms | change **−10.64%**（Criterion: "Performance has improved"） |

### link1 seal / open（稳态对称路径，握手后）

| bench id | median time | throughput |
|---|---|---|
| link1/seal/21 | 12.065 µs | 1.660 MiB/s |
| link1/seal/28 | 12.060 µs | 2.214 MiB/s |
| link1/seal/128 | 30.972 µs | 3.941 MiB/s |
| link1/seal/256 | 56.210 µs | 4.343 MiB/s |
| link1/open/21 | 11.224 µs | 1.784 MiB/s |
| link1/open/28 | 11.219 µs | 2.380 MiB/s |
| link1/open/128 | 30.211 µs | 4.041 MiB/s |
| link1/open/256 | 55.507 µs | 4.398 MiB/s |

### SM2 对照 GmSSL（Platform B / Pi 4B，同一 Criterion 进程）

`cargo bench -p sm2 --features gmssl-bench`（`GMSSL_DLL` 指向 GmSSL 共享库）。
GmSSL 侧调用 `sm2_key_generate` / `sm2_do_sign` / `sm2_do_verify` / `sm2_do_ecdh`；
我们的 `sign` 内部含一次 SM3 压缩，GmSSL `sm2_do_sign` 吃预摘要，对 32 字节消息差异可忽略。

| 运算 | 我们（median） | GmSSL（median） | GmSSL / 我们 |
|---|---|---|---|
| 密钥生成 | 1.4559 ms | **29.017 µs** | 0.020×（我们慢 **50.2×**） |
| 签名（`sign` / `do_sign`） | 6.1582 ms | **104.96 µs** | 0.017×（我们慢 **58.7×**） |
| 签名（`sign_with_pk` / `do_sign`） | 4.6930 ms | **104.96 µs** | 0.022×（我们慢 **44.7×**） |
| 验签 | 2.9978 ms | **248.73 µs** | 0.083×（我们慢 **12.0×**） |
| ECDH / 协商 | 5.9350 ms | **215.52 µs** | 0.036×（我们慢 **27.5×**） |

> 这是优化前历史结果。我们本来就是 4-limb 运算，主要可优化点是模 n 二进制长除法、
> 点加公共子式和标量乘策略。最新结果已缩小差距，见开头及 `SM2-optimization.md`。
> GmSSL 的具体汇编路径和周期数未验证，不据此作归因。
> 消息签名与预摘要签名、完整 SM2 协商与裸 ECDH 的口径不同，需分开解释。

---

## 2. SM4（Platform B / Pi 4B，含常量时间实现）

单块：`sm4/reference_single_block` = **1.1116 µs**（13.79 MiB/s）

| 单位（块） | reference（查表） | optimized（NEON） | bitsliced（常量时间） |
|---|---|---|---|
| 8 | 5.1135 µs / 23.87 MiB/s | 3.2758 µs / 37.26 MiB/s | 526.6 µs / 237.4 KiB/s |
| 64 | 37.068 µs / 26.35 MiB/s | 22.214 µs / 43.96 MiB/s | 526.6 µs / 1.854 MiB/s |
| 256 | — | — | 1.3475 ms / 2.899 MiB/s |
| 1024 | 585.88 µs / 26.67 MiB/s | 347.55 µs / 44.96 MiB/s | 4.6305 ms / 3.374 MiB/s |
| 4096 | 2.3433 ms / 26.67 MiB/s | 1.3908 ms / 44.94 MiB/s | — |

常量时间代价：1024 块时 44.96 → 3.37 MiB/s ≈ **13.3×** 慢；每 64 块一组约 **290–527 µs**。
输出正确性：bench 内 assert（`encrypt_blocks_constant_time` 与 `encrypt_blocks_reference` 逐块一致）通过。

### SM4 跨平台对照（`benchmarks/criterion-summary.csv`，锁定调频）

| 平台 | 实现 | 8 | 64 | 1024 | 4096 (MiB/s) |
|---|---|---|---|---|---|
| x86_64 | reference | 59.7 | 79.8 | 82.3 | 80.4 |
| x86_64 | optimized (AVX2) | 160.8 | 219.1 | 237.8 | 239.0 |
| x86_64 | GmSSL | 346.1 | 372.9 | 367.8 | 369.6 |
| **arm64** | reference | 23.93 | 26.43 | 26.80 | 26.80 |
| **arm64** | optimized (NEON) | 37.26 | 43.80 | 44.76 | 44.77 |
| **arm64** | GmSSL | 9.98 | 10.00 | 10.00 | 10.00 |

> Cortex-A72 无 AVX2 / ARMv8.2 SM4 指令，GmSSL 回退到标量 SM4（≈10 MiB/s）；
> 我们的 NEON 多块路径仅需基线 NEON，故在树莓派上反超 GmSSL。

### SM4 计时 K-S 检验（查表 vs 位切片，Platform B）

工具：`crates/sm4/examples/timing.rs`（采样）+ `benchmarks/sm4_timing_ks.py`（统计）。
方法：8 把不同密钥 × 轮转洗牌采样，每样本取 R 次重复最小值，消除槽位/漂移效应；
两两 KS 检验（Bonferroni）+ Kruskal–Wallis 全局检验，判据 α=0.05。
`--same-key` 为方法学对照（所有槽位放同一把密钥，KS **必须不显著**）。

| 实验 | 单位耗时（median） | 各密钥均值极差 | KS 显著对 | Kruskal–Wallis p | 结论 |
|---|---|---|---|---|---|
| 查表 `encrypt_block` | 1.148 µs / 块 | 0.04% | 0 / 28 | 0.703 | 无显著差异 |
| 位切片 `encrypt_blocks_constant_time` | 525.654 µs / 64 块 | **0.00%** | 0 / 28 | 0.132 | 无显著差异 |
| 位切片 `--same-key` 对照 | 524.357 µs / 64 块 | 0.00% | 0 / 28 | 0.982 | （对照通过） |

> 读数受 Pi `Instant` 约 8 ns 量化限制：查表版 1150 ns/块只有约 3 个量化台阶。
> **诚实结论**：在该测量分辨率与工作集（S 盒 256 B 常驻 L1）下，查表版也测不出
> 与密钥相关的时序差；K-S 检验未检出位切片版跨密钥分布差异，不能证明差异严格为零，
> 但**不能**替代算法层面的常数时间保证——位切片的价值正是「无秘密索引访存」这一
> 结构性事实，而非「依赖某次测试偶然未发现差异」。

---

## 3. SM3（MiB/s）

| 平台 | 单位 | Rust | GmSSL |
|---|---|---|---|
| x86_64 | 1 KiB | 297.0 | 215.7 |
| x86_64 | 64 KiB | 306.0 | 227.0 |
| **arm64** | 1 KiB | **55.98** | 123.42 |
| **arm64** | 64 KiB | **59.48** | 132.30 |

---

## 4. 端到端密码开销占比（Platform B / Pi 4B）

指标定义（对齐参考报告「时延组成」口径）：把密码运算耗时放进真实链路节拍，看它占比多少。
遥测方向为终端 `terminal` 单向 `link1_seal` → UDP:9600 → 地面站 `link1_open`；
机载实测转发速率约 **33 帧/秒**（帧周期 ≈ 30.3 ms，即 30 303 µs）。

| 帧长 | seal | open | 单帧密码合计 | 占 33 Hz 节拍 | 单核可支撑帧率 | 相对当前负载余量 |
|---|---|---|---|---|---|---|
| 21 B | 12.065 µs | 11.224 µs | **23.289 µs** | 0.077% | ≈42 900 帧/s | ≈1 300× |
| 28 B | 12.060 µs | 11.219 µs | 23.279 µs | 0.077% | ≈42 900 帧/s | ≈1 300× |
| 128 B | 30.972 µs | 30.211 µs | 61.183 µs | 0.202% | ≈16 300 帧/s | ≈495× |
| 256 B | 56.210 µs | 55.507 µs | 111.717 µs | 0.369% | ≈8 900 帧/s | ≈270× |

一次性握手（`link1_handshake`，SM2 认证 + 静态-静态协商）：**12.075 ms** ≈ 0.4 个帧周期；
即便每 60 s 重握手一次，摊销占比仍 **< 0.02%**。

对照（若把稳态对称路径换成常量时间位切片 SM4）：一个 ≤64 块帧仍需整组一次调用，
约 **526.6 µs/方向**，单帧 ≈ **1.053 ms**，占 33 Hz 节拍 ≈ **3.47%**——
即「侧信道安全」换约 **45×** 的单帧密码耗时（23.3 µs → 1.05 ms），
但仍只占单核约 **3.5%**，实时性不受威胁。

> 说明：链路总时延还含 MAVLink 解析、UDP 收发、QGC 转发与网络；本节只量化**密码**
> 分项。密码开销在 33 Hz 下占比 < 0.4%，说明当前瓶颈不在密码运算。

---

## 5. 关键比值（报告可用）

| 对比 | 结果 | 谁赢 |
|---|---|---|
| SM4 NEON vs 可移植，arm64 | 44.77 vs 26.80 = **1.67×** | 我们 |
| SM4 NEON vs GmSSL，arm64 | 44.77 vs 10.00 = **≈4.5×** | 我们 |
| SM4 AVX2 vs 可移植，x86_64 | 239.0 vs 80.4 = **2.97×** | 我们 |
| SM4 GmSSL vs 我们 AVX2，x86_64 | 369.6 vs 239.0 = **1.55×** | GmSSL |
| SM3 Rust vs GmSSL，x86_64 | 306 vs 227 = **1.35×** | 我们 |
| SM3 GmSSL vs Rust，arm64 | 132.3 vs 59.5 = **2.22×** | GmSSL |
| SM2 sign → sign_with_pk | 6.150 → 4.699 ms = **−23.6%** | 优化 |
| SM2 握手（link1）优化 | 13.512 → 12.075 ms = **−10.64%** | 优化 |
| SM4 常量时间代价 | 44.96 → 3.37 MiB/s @1024 块 | ≈13.3× 慢 |
| SM2 vs GmSSL，arm64（keygen） | 29.0 µs vs 1456 µs = **50.2×** | GmSSL |
| SM2 vs GmSSL，arm64（sign） | 105 µs vs 4693 µs = **44.7×** | GmSSL |
| SM2 vs GmSSL，arm64（verify） | 249 µs vs 2998 µs = **12.0×** | GmSSL |
| SM2 vs GmSSL，arm64（ecdh） | 216 µs vs 5935 µs = **27.5×** | GmSSL |
| SM4 K-S 位切片跨密钥 | 极差 **0.00%**，Kruskal–Wallis p=0.132 | 通过 |
| 端到端密码占比（21 B 帧） | 23.3 µs / 30.3 ms = **0.077%** | 余量 ≈1 300× |

---

## 6. 正确性测试计数

| 命令 | 结果 |
|---|---|
| `cargo test -p sm2 --release` | **27 / 27** |
| `cargo test -p sm4 --release` | **12 / 12**（含位切片 4 项） |
| `cargo test -p protocol --release` | **10 / 10** |

位切片新增测试：S 盒 256 个输入与查表版逐一比对、GB/T 32907 单块向量、长度 {1,2,31,63,64,65,127,128,129,130,200} 批量对照、解密还原对照。

---

## 7. 复现命令

Pi 4B（原生，锁定调频）：

```bash
# SM2 + protocol
cargo test  -p sm2 -p protocol --release
cargo bench -p sm2 -p protocol

# SM2 对照 GmSSL（同一 Criterion 进程）
export GMSSL_DLL=$HOME/GmSSL/build/bin/libgmssl.so
export LD_LIBRARY_PATH=$HOME/GmSSL/build/bin:$LD_LIBRARY_PATH
cargo bench -p sm2 --features gmssl-bench --bench sm2_bench

# SM4（reference / NEON / 常量时间）
cargo test  -p sm4 --release
cargo bench -p sm4

# SM4 计时 K-S 检验
cargo run --release -p sm4 --example timing -- --impl table --keys 8 --iters 1200 --repeat 8 --csv table.csv
cargo run --release -p sm4 --example timing -- --impl ct    --keys 8 --iters 500  --repeat 3 --csv ct.csv
cargo run --release -p sm4 --example timing -- --impl ct    --keys 8 --iters 500  --repeat 3 --same-key --csv ct_samekey.csv
python3 benchmarks/sm4_timing_ks.py table.csv --label table -o benchmarks
python3 benchmarks/sm4_timing_ks.py ct.csv    --label bitslice -o benchmarks
```

x86_64（开发机，与 GmSSL 对照）：

```bash
GMSSL_DLL=<libgmssl.dll> RUSTFLAGS="-C target-feature=+avx2" \
  cargo bench -p sm4 --features gmssl-bench --bench sm4_bench
GMSSL_DLL=<libgmssl.dll> cargo bench -p sm3 --features gmssl-bench --bench sm3_bench
```
