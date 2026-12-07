# SM3 压缩函数优化

## 2026-10-14：实机候选筛选与当前 GmSSL 复核

在隔离副本 `/tmp/a136-gcm-production.PyvPIK` 测量，生产源码不变。
CPU2/performance，Rust 1.99.0，release/LTO/codegen-units=1。
四个候选各 16 对交替顺序测量，每批 262144 次压缩，批量 inline 使用
256 × 1024 块。相同初态和输入，现有 1000 组随机压缩对照及 5 项正确性测试通过。

| 候选 | 候选/原版耗时比范围 | 判断 |
|---|---:|---|
| 提前安排加法与 majority 依赖 | 0.992333–0.998127 | 约 0.4% 微基准收益，未验证完整摘要收益，不接入 |
| 消息扩展提前一轮 | 1.007930–1.011194 | 慢约 1.1%，不接入 |
| 完整 68-word 调度 | 1.000186–1.003382 | 慢约 0.2%，不接入 |
| 多块内联压缩 | 1.011616–1.015306 | 慢约 1.45%，不接入 |

另重新运行当前完整摘要接口的同进程 GmSSL Criterion 对比，20 samples、
1s warmup、2s measurement；计时均包含初始化、update、padding 和 finish，
不含输入生成。摘要一致性断言通过，GmSSL 头文件验证 `SM3_CTX=112`、
num 偏移和 init/update/finish 函数签名。

| 输入 | 当前 Rust | 当前 GmSSL | Rust 吞吐落后 |
|---|---:|---:|---:|
| 1 KiB | 112.08 MiB/s（8.7127 µs） | 123.36 MiB/s（7.9162 µs） | 约 9.1% |
| 64 KiB | 119.29 MiB/s（523.94 µs） | 132.28 MiB/s（472.49 µs） | 约 9.8% |

候选阶段温度 43.3→44.3°C，对比阶段 43.3→43.8°C，均 throttled=0x0。
退出时恢复 governor；线上 terminal PID 7448 不变。
当前源码 SHA256 `297caf96339109460a10568b51e8b23c50c8bb80ff3c233bd3f866e0a094f8dc`；
GmSSL 库 SHA256 `ca0699475ca92f5a05d109c5fe021d8aaddbf696d9ce414686602416d5a85b53`。

原始日志：`pi-sm3-candidates-20261014.log`、`pi-sm3-current-reference-20261014.log`。
复现脚本在本机临时目录：`pi_sm3_candidates.sh`、`pi_sm3_reference.sh`。
本轮没有新增生产算法改动，不能宣称进一步提速或已经追平 GmSSL。
后续若需明显收益，应转向 A72 汇编/寄存器调度审计，或独立的多消息 SIMD API；
多消息吞吐不能替代单消息延迟，也不能假设 A72 支持专用 SM3 指令。

## 后续实验：四字分组扩展调度（仅测试候选）

Pi 恢复后在 CPU 2 / performance governor 下完成 16 对交替顺序测量：
分组版相对交错版比值 1.02699–1.03262，稳定慢约 3%，因此否决生产接入。
数据见 `sm-round17-probes.log`；相同版本生产完整摘要仍为
1KB 112.09、64KB 119.28 MiB/s，Criterion 未检出相对原部署的显著变化。
生产调度不变的回归证据见 `sm-round17-finish.log`（该日志在最后一个 GmSSL 档前超时）。

将原展开压缩函数抽成共享代码生成宏，比较交错调度和“先扩展四字、再执行四轮”。
生产仍选择原交错调度，分组候选只在 `cfg(test)` 下生成。
两种调度都保留 16 字（64 字节）逻辑消息缓冲、64 固定轮数、公开固定索引，
不增加秘密索引访存或数据相关控制流；实际栈和指令尺寸尚未测量。

新增候选对独立参考的 1000 组随机状态/消息块校验全部通过。
进程内探针交替测量顺序，先测短批次，再增加到每批 262144 次压缩并设置父进程
CPU 亲和性 mask=4；未独立检查子进程亲和性，未锁定频率。
长批次 16 对测量比值约 0.890–1.199，未显示稳定速度优势。
不将该探针当作 1KB/64KB 完整摘要吞吐或 Pi 的性能证据。

最终检查：SM3 5 项、SM2 32 项、SM4 18 项、protocol 10 项通过，另有 3 个忽略计时探针。
Pi SSH 仍返回连接关闭，无法补跑目标平台验收。
原始输出摘录和复现命令：`sm3-grouped-schedule-local-trial.log`。
下一步评估其他轮函数调度/运算依赖候选，优先采用能在受控实验中复现的收益。

## 已部署优化

修改 `crates/sm3/src/lib.rs`，保留原压缩函数作为测试参考。

- 展开 64 轮压缩，轮序号、消息索引、旋转次数均为编译期常量。
- 消除运行期前 16 轮/后 48 轮分支和 W' 数组。
- 消息扩展与轮函数交错执行，消息表由 68 words 缩为 16-word 循环缓冲。
- 简化后 48 轮 majority/choice 布尔式。
- 保持原有 digest/streaming API、国标语义及平台可移植性。

## Pi 4B 实测

release、LTO、codegen-units=1、performance governor，同一 Criterion 进程加载 GmSSL。
20 samples、warmup 1s、measurement 2s。日志 `sm3-unrolled-run.log`。

| 输入 | 原版 Rust | 当前 Rust | GmSSL 同次 | Rust 加速 |
|---|---|---|---|---|
| 1 KiB | 55.98 MiB/s | 112.10 MiB/s | 123.23 MiB/s | 2.00× |
| 64 KiB | 59.48 MiB/s | 119.27 MiB/s | 132.48 MiB/s | 2.01× |

结论：吞吐近翻倍，仍比本次 GmSSL 低约 9–10%，尚未领先。
循环缓冲版本相对 68-word 交错版本没有显著速度变化，但减少了工作数组空间。
未重新测量 x86，不能直接把 Pi 提升外推到 x86。

## 验证

SM3 5/5、SM2 30/30、protocol 10/10 通过。
包含 abc/abcd 国标向量、分块/填充边界、1000 组随机初始状态和消息块对原压缩函数交叉验证。
bench 对 1 KiB/64 KiB 输入额外 assert Rust 摘要等于 GmSSL 摘要。

```bash
cargo test -p sm3 -p sm2 -p protocol --release
export GMSSL_DLL=$HOME/GmSSL/build/bin/libgmssl.so
export LD_LIBRARY_PATH=$HOME/GmSSL/build/bin:$LD_LIBRARY_PATH
cargo bench -p sm3 --features gmssl-bench --bench sm3_bench -- --sample-size 20 --warm-up-time 1 --measurement-time 2
```
