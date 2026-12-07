# 成员 A 交付与验收记录

## 已完成

- SM3 流式实现，通过 GB/T 32905-2016 两组测试向量、7 字节分片一致性及填充边界测试。
- SM4 基础加解密，通过 GB/T 32907-2016 单块向量与 1,000,000 次迭代向量。
- OFB 分段调用和预取密钥流；GCM 加解密、AAD/密文/标签认证失败拒绝，以及独立 GHASH 已知答案测试。
- x86_64 AVX2 与 AArch64 NEON 多块路径。优化路径对照参考实现的批量输出一致。
- Criterion Rust/GmSSL 对照 harness；汇总从 Criterion `estimates.json` 自动生成。

## 当前实测

### x86_64（开发机）

主机：Windows 10，Intel Core Ultra 9 185H，Rust 1.98.1 x86_64-pc-windows-msvc。GmSSL 为 Release + AVX2，版本 3.3.0-dev.1183，commit 24ae482。

同一 Criterion 进程的 SM4 大块数据吞吐约为：Rust portable 80-82 MiB/s，Rust AVX2 238-239 MiB/s，GmSSL 360-373 MiB/s。Rust AVX2 相对本项目 portable batch 提升约 2.9 倍；当前实现仍慢于成熟的 GmSSL。小批量（8 blocks）约 2.7 倍，但含统一输入缓冲处理开销。

SM3 Criterion 对照（同一算法输入大小）约为：1 KiB 时 Rust 297 MiB/s、GmSSL 216 MiB/s；64 KiB 时 Rust 306 MiB/s、GmSSL 227 MiB/s。

### arm64（树莓派 4B，实测）

硬件：`Raspberry Pi 4 Model B Rev 1.5`，SoC `bcm2711`，CPU **Cortex-A72**（ARMv8.0-A），4 核 4GB；特性 `fp asimd evtstrm crc32 cpuid` —— **仅 NEON，无 ARMv8.2 SM4/SM3/AES 加密扩展**。Rust 1.99.0，`aarch64-unknown-linux-gnu`，在 Pi 上本地构建运行。运行前锁频 `performance`，全程 `get_throttled=0x0`，温度 36→50.6 °C，跑完恢复 `ondemand`。

SM4 大块吞吐：Rust portable 约 26.9 MiB/s，Rust NEON 约 44.8 MiB/s（**约 1.67 倍**）。SM3：1 KiB 约 55.8 MiB/s，64 KiB 约 59.3 MiB/s。原始数据在 `benchmarks/arm-raw/`，控制台日志 `benchmarks/arm-raw/arm_bench_run.txt`。

**与 GmSSL 对比（同版本 3.3.0-dev.1183，同 Criterion FFI 口径）**：

- **SM4：本实现 NEON 约 44.8 MiB/s，GmSSL 仅约 10.0 MiB/s → 本实现约 4.5 倍领先。** 原因：GmSSL 的快速 SM4 依赖 AVX2（x86）或 ARMv8.2 SM4 指令，Cortex-A72 两者都没有，故退化到标量实现；本实现只用基线 NEON 即满速。
- **SM3：GmSSL 约 132 MiB/s，本实现约 59 MiB/s → GmSSL 约 2.2 倍领先**（GmSSL 有 aarch64 优化的 SM3，本实现是标量参考版）。注意这与 x86 相反：x86 上本实现 SM3 反超 GmSSL。

NEON 增益（1.67×）低于 AVX2（2.9×）：NEON 每向量 4 块（128-bit），AVX2 为 8 块（256-bit），且逐 lane S 盒占主导；Cortex-A72 频率也更低。

## 尚未完成/不可宣称

- 当前 AVX2/NEON 优化的是线性轮变换，S 盒仍逐 lane 查表；这不是 bitslice 常数时间实现，也不应描述为 cache-timing 安全。
- **双平台 vs GmSSL 已补齐**：x86_64 与 arm64（树莓派 4B）均使用同版本 GmSSL `3.3.0-dev.1183`、同一 Criterion FFI 口径。ARM 上 SM4 领先 GmSSL 约 4.5 倍（GmSSL 在无 AVX2/ARMv8.2-SM4 时退化标量），SM3 落后约 2.2 倍。
- `cargo test --workspace` 仍被 `keymgmt` 的 `todo!()` 测试失败阻断，workspace Clippy 也被 `protocol::ReplayWindow::new()` TODO 阻断；SM3/SM4 定向检查全绿。
- 本次还修复了 `gcs` 认证端口只接受一次连接的问题（现支持终端重连并重置会话），已实测首连+重连累计解密 10 条零误拒。

## 可复现命令

```bash
GMSSL_DLL="$(pwd)/external/gmssl/build/bin/libgmssl.dll" \
RUSTFLAGS="-C target-feature=+avx2" \
cargo bench -p sm4 --features gmssl-bench --bench sm4_bench \
  -- --sample-size 30 --warm-up-time 1 --measurement-time 2

GMSSL_DLL="$(pwd)/external/gmssl/build/bin/libgmssl.dll" \
cargo bench -p sm3 --features gmssl-bench --bench sm3_bench

python benchmarks/summarize.py
```

Criterion 汇总：`benchmarks/criterion-summary.md` 与 `benchmarks/criterion-summary.csv`。原始估计位于 `target/criterion/`。
