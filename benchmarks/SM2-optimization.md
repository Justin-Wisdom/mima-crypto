# SM2 算法优化与验证

## 2026-10-16：Pi AArch64 专用平方部署与性能复测

只启用 10-product 对称平方，不启用 sparse Montgomery candidate。
部署前已确认 Pi 的 `sm2/src/lib.rs` 与旧版 SHA256 为
`29b5e2fce4bc50b5645d5d24e95cc13477f195697b24b0154e933819c0e18ea2`；隔离候选
SHA256 为 `e4db40951e09a746ef9ebc461d896adde7f40c01556005a9e2d6b13741fd2de7`。
SM3/SM4/protocol/terminal 源码均直接取自 Pi 当前部署，并以 SHA256 前后核对一致。

在 Pi 的隔离 workspace 通过 SM2 **39 项**、protocol **10 项**测试，终端 release 构建成功。
AArch64 单元测试将旧 CIOS、sparse、对称平方和 sparse+平方四种模式逐一跑完整公开 API
向量/边界回归。正式选择对称平方，不启用单独 sparse 或 sparse+square 的额外复杂度。

CPU2/performance，ABBA/BAAB 同进程、每 operation 128 次/样本、6 对；比值为
candidate / 原 CIOS（<1 表示候选快）：

| 运算 | 对称平方中位比值 | 平均耗时约值 | 耗时下降 |
|---|---:|---:|---:|
| 公钥推导 | 0.9563 | 144.3 → 138.0 µs | 4.4% |
| 固定 nonce 签名（含公钥推导） | 0.9625 | 333.8 → 321.3 µs | 3.8% |
| 验签 | 0.9676 | 739.3 → 715.4 µs | 3.2% |
| 标准完整 SM2 协商 | 0.9630 | 1.472 → 1.417 ms | 3.7% |

sparse 单独候选的 API 比值均接近 1.0；与平方组合也没有可靠的额外收益，故不纳入生产。
温度 34.5→41.8°C，throttled=0x0。

同一 Pi、同一 Criterion 进程，release/LTO、CPU2/performance、20 samples、1s warmup、
2s measurement 的 Rust/GmSSL 参考：

| 运算/API | Rust 候选 | GmSSL | 备注 |
|---|---:|---:|---|
| 系统随机源 keygen / GmSSL keygen | 140.82 µs | 28.982 µs | Rust 约慢 4.86× |
| `sign_with_pk` / GmSSL `sign_message32` | 184.64 µs | 125.19 µs | Rust 约慢 1.47×；两侧都含 ZA/SM3 |
| `verify` / GmSSL `verify_message32` | 722.91 µs | 267.92 µs | Rust 约慢 2.70× |
| `key_exchange_full_prepared` / GmSSL full exchange | 1.1512 ms | 382.32 µs | Rust 约慢 3.01×；key 准备口径需结合 bench 说明 |

GmSSL FFI 按 Pi 实际头文件做 C11 ABI/函数签名断言并通过；这些是 API 层参考，
不是同一内部表示或相同指令路径。系统 RNG、消息哈希和 prepared 输入边界见现有 bench 注释。
日志 `pi-sm2-after-deploy-20261016.log`。

优化终端已安装到 `/home/pi/a1-36/target/release/terminal`，SHA256
`e46b1fb8658e417220823eeac4cdffb986107a0a7137a7bac7e7a9eee0a039fb`；旧二进制备份为
`target/release/terminal.pre-sm2-square.20261016-075821`，旧 SHA256
`d2a5e739ae94cea65482ab26826f0c94a3e4a4316e4ff8334d0970c847c33d05`。
二进制 `--help` smoke test 通过，Pi 上其他部署源码哈希不变。**由于部署时 Pi 上原本没有
terminal 进程，且基站认证端口 [private-ip]:9601 不可达，新二进制尚未启动；以上是隔离
API 性能结果，不应误认为线上控制链已切换。**

## 用户指定第二项：5-bit 有符号固定基点窗口

固定基点从64个4-bit无符号窗口改为52个5-bit平衡有符号窗口。
每行存0..16的17个公开倍点，在线始终扫描全部17项；符号/绝对值使用掩码，
仅跨limb读取分支依赖公开窗口序号。在线点加64→52；全表访问候选1024→884。
进位状态用后清零；没有新秘密索引或秘密缓存。验签继续原4-bit/16项公开G表调度。
新增跨64/128/192/255bit边界、进位链、0/n/全1对独立ladder的验证；
Pi及Windows SM2 34项、protocol10项通过，GmSSL签名及完整协商互操作继续通过。

PiCPU2/performance/20samples/1s+2s、throttled0x0，日志 `sm-user-step2-before.log`/`after.log`：

| 运算 | 4-bit基线 | 5-bit有符号 | Criterion耗时变化 |
|---|---|---|---|
| keygen | 178.95 us | 156.23 us | -12.70% |
| sign | 407.87 us | 358.54 us | -12.05% |
| sign_with_pk | 225.27 us | 202.62 us | -10.03% |
| verify | 757.05 us | 754.78 us | 噪声阈值内 |
| 完整协商 | 1.5555 ms | 1.5103 ms | -2.88% |
| 预准备完整协商 | 1.1968 ms | 1.1989 ms | 噪声阈值内 |

点表98304→84864bytes（减少13440bytes，约13.7%），nm含OnceLock状态84872bytes。
独立冷启动工具：首调用2.528–2.564ms→2.239–2.241ms，随后固定合法私钥1的平均
168.5–168.9us→144.1–144.8us（含一致性断言，不含进程创建）。
该工具text284220→284788（+568bytes），data107736→94296（-13440bytes）；
合计工具映像减少12872bytes，不外推整个固件大小。
scalar_mul_base符号972bytes，直接帧560bytes（比前轮已识别512多48bytes），
不作整个调用链栈上界；反汇编保留在 `sm-user-sm2-security.log`。
读取跨limb、扫描终止与OnceLock分支由公开状态控制；符号/选点为掩码与条件选择。
最终无穷远点检查为既有行为，未新增秘钥相关分支。

8x800多密钥及同密钥签名对照，KS均0/28（阈值.05/28），KW分别.43432/.80141。
原始CSV `timing-data/sm-user-sm2.csv`、`sm-user-sm2-control.csv` 全量保留；
统计 `sm-user-sm2-timing-stats.log`。只表示此条件未检出差异，不作恒时形式证明。

## 用户指定第一项：减少重复公钥推导和中间仿射转换

协商组合运算改为 `scalar_mul_projective` + 射影点加，最后一次转换仿射；
去掉原先中间点乘/点加的两次模逆。固定窗口轮数和扫描不变，peer点仍每次校验，
私钥 d/r/t 临时量按原路径清零。仿射点加保留为测试独立参考。

新增 `PreparedPrivateKey`：校验合法私钥并一次性推导匹配公钥，只缓存公共坐标，
通过不可变借用约束私钥在对象存活期内不能改变；不缓存私钥标量或nonce。
`.sign()` 仍每次重算ZA并取新k；`key_exchange_prepared` 仍每次解析并校验两个peer公钥。
静态与临时预准备对象不会改变临时密钥必须每会话新生成的要求。

Pi CPU2/performance/20samples/1s+2s，throttled0，日志 `sm-user-step1-before.log`、
`sm-user-step1-after.log`；同一实际准备与互操作自检：

| 运算 | 优化前 | 优化后 |
|---|---|---|
| 非缓存完整协商 | 1.6404 ms | 1.5582 ms（-5.00%） |
| 预准备完整协商稳态 | — | 1.1990 ms |
| 单把私钥预准备 | — | 178.86 us |
| 预准备消息签名 | — | 225.75 us |
| 普通消息签名 | 404.55 us | 405.21 us（噪声阈值内） |
| keygen | 179.55 us | 180.41 us（噪声阈值内） |
| verify | 754.50 us | 754.82 us（噪声阈值内） |

准备两把本方密钥需约357.72us，加上1.1990ms协商约1.5567ms；单次使用没有免费缓存收益。
静态公钥能跨会话复用，但临时公钥每会话的准备成本仍须计入。
`PreparedPrivateKey` 实测152bytes/对象，无新堆分配；新增benchmark组后工具text增22680bytes、
data增248bytes，不能全归因于算法代码。nm: core4340bytes、射影乘1624bytes、构造320bytes；
实际最大栈尚未测量，不以对象大小代替全链空间。
本地及Pi SM2 33项、protocol10项通过（2个忽略计时探针），覆盖准备输入非法、
篡改消息/peer拒绝、两种角色及KDF长度0/16/32/64，并与GmSSL四方结果交叉验证。

## 完整协商对照补齐（独立静态/临时密钥）

Pi 实际头文件与动态库均确认提供 `sm2_key_exchange`，新增 C11 函数签名断言。
基准使用双方各自独立的静态与临时密钥、相同默认 ID、32 字节 KDF 输出。
Rust 与 GmSSL 的发起方/响应方四个结果全部一致；签名互操作自检也继续通过。
对照组 `sm2/key_exchange_full` 与 `sm2/gmssl-key_exchange_full`：
Rust **1.6361 ms**，GmSSL **382.39 us**，完整协商耗时比约 **4.28x**。
CPU2/performance、20 samples/1s+2s、throttled=0x0，温度36.5→40.4°C。
原始日志 `sm-round22-full.log`，源码哈希与库哈希均已记录。

这替代“完整协商对裸ECDH”的错误口径，并非新增算法提速。
输入准备仍需区分：GmSSL 的 SM2_KEY 已带本方公钥，Rust 当前 API 在调用内推导本方
静态/临时公钥；密钥准备成本在这组 C 基准计时之外，不能说是完全相同缓存状态。
此差异提示下一步评估匹配公钥的安全预准备接口，并单独报告准备/稳态成本。
原有裸ECDH组仅留作参考，不用于完整协商达标判定。

## 最新基准口径：同密钥、同消息的 GmSSL 消息级对照

`sm2_bench.rs` 新增系统随机源 keygen 和 GmSSL 32 字节消息签名/验签组。
从 Rust 合法私钥导入 GmSSL，导出公钥断言完全一致，双方使用同一默认 ID 和消息。
GmSSL 包装每次计算 ZA、SM3(ZA||M)，再调用 do_sign/do_verify；验签还做曲线检查。
两种方向的签名互操作通过，篡改消息双方均拒绝。GmSSL 的预期拒绝会打印
`sm2_do_verify` 诊断，不代表自检失败。

同一 Criterion 进程、CPU2/performance、20samples/1s warmup/2s measurement、
throttled=0x0，温度34.5→41.3°C；数据 `sm-round21-fair.log`：

原始 Criterion JSON 归档 `sm-round21-criterion.tar.gz`（包含历史基线，不含图像/HTML），
SHA256 `43d0987ab959cabdde4b98447565b7083681b741ac2b2e042d430358b61ea9a9`。

| 共同工作量 | Rust | GmSSL | Rust/GmSSL 耗时比 |
|---|---|---|---|
| keygen，系统随机源 | 179.96 us | 28.990 us | 6.21x |
| 签名，公钥已提供，每次 ZA+32字节消息摘要 | 225.14 us | 125.08 us | 1.80x |
| 验签，每次 ZA+32字节消息摘要及曲线检查 | 756.98 us | 265.33 us | 2.85x |

这是口径校准，不是本轮算法提速。两边均不缓存 ZA 或摘要。
输入表示仍不同：Rust 接收65字节公钥并解析，GmSSL持有已构造的内部公钥点；
GmSSL包装额外执行曲线检查但没有重新解析字节编码。不能把这组表当同指令路径。
签名比较采用 `sign_with_pk`，不把 Rust `sign` 的重复公钥推导与持有公钥的 C API混比。
完整 SM2 协商仍不能与裸 ECDH 判定等价差距，下一步建立完整协商互操作基准。

FFI 在测量前用 Pi 实际安装的 GmSSL 头文件编译 C11 静态断言：
SM2_KEY128/align8/public_key offset0、point96、signature64、SM3_CTX112/num offset104，
以及 key setter、ZA、SM3 streaming 函数签名。源码 `gmssl-sm2-abi.c` 可复现。
最初假设的 `sm3_digest` 在该头文件中不存在，ABI检查在部署前拦截；
最终改为已核实的 sm3_init/update/finish。
新对照仅在 bench/`gmssl-bench` 下编译，无生产代码或工作空间成本增量。

```bash
export GMSSL_DLL="$HOME/GmSSL/build/bin/libgmssl.so"
export LD_LIBRARY_PATH="$HOME/GmSSL/build/bin:${LD_LIBRARY_PATH:-}"
gcc -std=c11 -Wall -Werror -I "$HOME/GmSSL/include" benchmarks/gmssl-sm2-abi.c -o /tmp/gmssl-sm2-abi
/tmp/gmssl-sm2-abi
taskset -c 2 cargo bench -p sm2 --features gmssl-bench --bench sm2_bench -- 'sm2/(keygen_system_rng|gmssl-keygen|sign_with_pk|gmssl-sign-message32|verify|gmssl-verify-message32)$' --sample-size 20 --warm-up-time 1 --measurement-time 2 --noplot --save-baseline round21-message32
```

## 最新阶段四：Pi 验证窗口求逆与完备倍点接入

Pi SSH 恢复后重新测量，rustc 1.99.0 / LLVM 23.1.1，release/LTO，
performance governor、CPU 2、Criterion 20 samples/1s warmup/2s measurement。
各完整测量阶段 `throttled=0x0`；测后恢复 governor。
GmSSL 共享库 SHA256：`ca0699475ca92f5a05d109c5fe021d8aaddbf696d9ce414686602416d5a85b53`。

### 窗口求逆与选点掩码优化相对旧 Pi 部署

| 运算 | 本次旧部署基线 | 窗口版 | Criterion 耗时变化 |
|---|---|---|---|
| keygen | 190.75 us | 179.12 us | -6.12% |
| sign | 442.47 us | 405.08 us | -8.45% |
| sign_with_pk | 251.49 us | 226.78 us | -9.81% |
| verify | 817.92 us | 804.56 us | -1.78% |
| 完整 key_exchange | 1.8018 ms | 1.7408 ms | -3.26% |

这些是组合改动的端到端收益，不把全部提升单独归因于求逆。
同进程求逆探针：40554.6 vs 52604.7 ns/call（初步 -22.9%，固定先测新版，辅助证据）。
同阶段 GmSSL keygen 28.984 us、预摘要签名 105.00 us、预摘要验签 246.61 us、
裸 ECDH 220.33 us。后三项与我们的消息签名/验签、完整协商口径仍不等价。
目标尚未达成，需要建立等价完整接口或等价核心运算基准。

### 完备齐次倍点从测试候选接入生产

Pi 的 12 对交替顺序探针稳定快约 11.3%，因此将 RCB 倍点接入 `scalar_mul`、
`verify_mul` 和基点表构造的倍点循环。仍为齐次坐标、固定直线运算，无秘密索引，
对无穷远点无需特判；参考 ladder 与点加倍点实现保持独立。

| 运算 | 窗口版独立基线 | 加入完备倍点 | Criterion 耗时变化 |
|---|---|---|---|
| keygen 稳态 | 179.40 us | 179.27 us | 未检出显著变化 |
| verify | 806.49 us | 754.27 us | -6.46% |
| 完整 key_exchange | 1.7367 ms | 1.6430 ms | -5.40% |

Pi 与 Windows 均 SM2 32 项、protocol 10 项通过；另有 2 个忽略计时探针。
Pi 同阶段 SM3 5 项、SM4 18 项通过。

### 空间与冷启动

相同 SM2 Criterion 程序由窗口版 text=2025413 改为 text=2024421（-992 bytes），
data=142008、bss=464 均不变。这是工具二进制，不是生产固件大小。
`nm`/反汇编识别：pow_mont_fixed 5340 bytes、直接帧 656 bytes；
projective_double 3076 bytes、直接帧 736 bytes；scalar_mul_base 600 bytes、直接帧 512 bytes。
直接帧不包含被调用函数，不是整条链或整个应用的最大栈上界。
窗口幂表逻辑空间为 512 bytes；公开基点表仍为 96 KiB，无新增秘密缓存。

新增 `cold_start` 示例，在 5 个全新进程测量固定合法私钥 1 的首次 `pubkey_of`：
2.504–2.602 ms；随后 100 次平均 167.3–168.9 us（包含返回值一致性断言）。
这不是旧版对照，也不包括进程启动耗时；不能把稳态数字当成首次链路成本。

### 多密钥时序与数据归档

签名固定消息、单槽、轮转洗牌、8x800、min-of-3，保留全部 CSV 样本。
多密钥 KS 0/28（最小 p=.14199）、KW p=.31370；
同密钥对照 KS 0/28（最小 p=.50432）、KW p=.84904。
未检出差异，结论限于这组条件，不作形式化恒时证明。

- 日志：`sm-round17-before.log`、`sm-round17-after.log`、`sm-round17-finish.log`、
  `sm-round17-probes.log`、`sm-round19-windowed.log`、`sm-round19-double.log`、
  `sm-round20-security.log`、`sm-round20-timing-stats.log`。
- `after` 与 `finish` 是工具超时中断的部分日志；剩余实验另起独立阶段，未并发重复跑。
- CSV：`timing-data/sm2-round20.csv`、`timing-data/sm2-round20-control.csv`。
- Criterion 原始 JSON（含历史基线，排除图像/HTML）：`sm-round20-criterion.tar.gz`，
  SHA256 `239fd3b93020b9822faa8a040277734ef7df397be9b99af6f4d92811c8ab4487`。

复现：
```bash
cargo test -p sm2 -p protocol --release
# 在分别保存旧源码与窗口版的基线后，对照 Criterion baseline：
taskset -c 2 cargo bench -p sm2 --features gmssl-bench --bench sm2_bench -- 'sm2/(keygen|verify|key_exchange)$' --sample-size 20 --warm-up-time 1 --measurement-time 2 --noplot --baseline round19-windowed
cargo build -p sm2 --release --example timing --example cold_start
taskset -c 2 target/release/examples/timing --keys 8 --iters 800 --repeat 3 --csv multi.csv
taskset -c 2 target/release/examples/timing --keys 8 --iters 800 --repeat 3 --same-key --csv control.csv
python3 benchmarks/timing_stats_raw.py multi.csv control.csv
taskset -c 2 target/release/examples/cold_start
```

## 最新阶段三：常数时间定长窗口模逆

### 历史本地实验：经核实的齐次完备倍点（当时未接入生产）

EFD `https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective-3.html`
列出与当前坐标体系一致的 RCB 2015 Appendix A.1 倍点公式。
实现测试专用 `projective_double`：3 次平方、8 次通用乘法、2 次乘公开 3b，
合计 13 次域乘，对照原完备点加倍点为 14 次。
保持固定直线运算和无秘密索引，并正确处理 `(0:1:0)`。
新增随机点、无穷远点及非单位射影缩放与 `projective_add(P,P)` 的交叉验证。

临时接入三个倍点循环后，SM2 32 项、protocol 10 项通过。
本地 Criterion 验签 258.35→281.97 us，变化区间 [-1.28%, +19.29%]，p=0.13，
没有检出性能改善。交替测量顺序的进程内探针也存在大幅波动。
因此生产倍点已恢复原路径，仅在 `cfg(test)` 下保留正确候选与探针；
生产代码与静态数据没有因该候选增加，候选实际栈/指令空间尚待测量。
原始输出摘录及复现命令：`sm2-rcb-double-local-trial.log`。
尚无 Pi 性能或恒时采样结论，不宣称该候选更快。

`fe_inv`（模 p）与 `n_inv`（模 n）此前为逐位平方-乘：各执行 256 次平方。
`p-2` 的汉明重量为 222，模 p 求逆共 478 次 Montgomery 运算；
`n-2` 的汉明重量为 187，模 n 求逆的模幂核心共 443 次（不计进出 Montgomery 域）。
本轮改为定长 4-bit 窗口模幂 `pow_mont_fixed`（指数为**公开常量**）：

- 预计算 16 项幂表（`base^0..base^15`，14 次乘法），每窗口固定 4 平方 + 1 查表乘；
- 表下标由公开指数导出，无任何秘密相关访存或分支，链路仍常数时间；
- 模 p 模幂核心从 478 次降到 334 次；模 n 核心从 443 次降到 334 次。

同时把 `select_window` 的掩码计算提到候选循环内只算一次，再一次性选 x/y/z 三坐标
（旧版每个坐标各推导一次掩码），减少标量开销。

### 本地进程内 A/B（Pi 不可用时的替代证据）

Pi 本轮 SSH 不可用（TCP 能连、`kex_exchange_identification` 阶段被服务端断开），
无法上机。改用**同一进程内交替计时**的 A/B：`fe_inv_timing_probe`（`#[ignore]`）在
同一次运行中交替调用窗口版与保留的独立逐位参考 `fe_inv_legacy`，各迭代 64 个随机非零
输入 ×2000 轮，减少跨进程/跨时间的机器状态漂移。当前总是先测窗口版再测参考版，
尚未控制测量顺序、频率、CPU 亲和性与代码布局；此探针仅作初步证据。

| 版本 | 单次求逆 (ns/call) |
|---|---|
| 窗口版 `fe_inv` | ~6480 |
| 逐位参考 `fe_inv_legacy` | ~7575 |

约 **-14.5%**（3 次独立运行比值稳定在 -12%~-15%；机器负载变化时绝对值会同向漂移，
故只取进程内比值，不把绝对值当跨平台结论）。

正确性交叉验证：新增 `windowed_fe_inv_matches_legacy`，对随机值断言
`fe_inv(a) == fe_inv_legacy(a)` 且 `fe_mul(a, fe_inv(a)) == ONE_MONT`；
既有 `scalar_montgomery_matches_binary_division` 亦用独立 `pow_mod` 校验 `n_inv`。
`cargo test -p sm2 --release`：31 passed / 1 ignored；`protocol` 10/10。

### 已试并否决：`a=-3` 专用倍点公式

曾尝试用 `dbl-2001-b`（3 乘 + 5 平方 = 8 次域乘，取代完备公式 14 次）替换倍点，
期望验证 `[s]G+[t]P` 的 256 次倍点收益。结果全量测试失败——**本层用的是齐次射影坐标
`x = X/Z`（`Z3 = 8Y³Z³` 展开），而 `dbl-2001-b` 属于 Jacobian（`x = X/Z²`）**。
已整体回退错误的 Jacobian 公式。此前“齐次倍点约 12 次域乘、收益太小”的判断
只是手工展开估算，未核实专用齐次公式，不能据此排除该优化方向。
`lib.rs` 保留窗口求逆、选点掩码优化与测试。此负结果留档以避免坐标体系混用。

## 最新阶段二：固定基点预计算、联合验签及 SM3 优化

固定基点 G 的 64×16 张公开射影点表由 OnceLock 首次生成，后续复用，占 **96 KiB**。
每个窗口扫描全部 16 点并掩码选点；每次 [k]G 只需 64 次点加，无在线倍点。
表中不存储私钥或 nonce。首次初始化成本不包含在下面的稳态基准中。
验签 [s]G+[t]P 共享 256 次倍点和最终一次求逆，不再分别转换两次仿射再点加。

| 运算 | 阶段一 | 当前 | 相对最初版本加速 |
|---|---|---|---|
| keygen | 675.07 µs | 191.57 µs | 7.60× |
| pubkey_of | 674.85 µs | 191.30 µs | 7.61× |
| sign | 1.4163 ms | 443.07 µs | 13.90× |
| sign_with_pk | 737.73 µs | 250.72 µs | 18.72× |
| verify | 1.4114 ms | 818.22 µs | 3.66× |
| key_exchange | 2.7669 ms | 1.7955 ms | 3.31× |
| link1/handshake | 4.1935 ms | 2.2405 ms | 5.39× |

当前数值已包含 SM3 压缩优化。日志 `sm2-precompute-run.log`、`link1-precompute-run.log`。
GmSSL 同次 keygen 28.993 µs、do_sign 104.97 µs、do_verify 250.44 µs，
相应我们约慢 6.61×、2.39×、3.27×（接口口径差异见下）。

SM2 30/30、protocol 10/10 通过。新增基点预计算与联合验签和 ladder 交叉验证，
包括随机标量、0、1、n、n-1、全 1，公钥含 G、17G、无穷远点；原国标向量保持通过。

当前时延采样沿用下方条件，8×800 原始样本全部保留：

| 采样 | 均值极差/总均值 | KS 显著对 | KS 最小 p | KW p |
|---|---|---|---|---|
| 多密钥 | 0.003816% | 0/28 | 0.07743 | 0.2204 |
| 同密钥对照 | 0.001531% | 0/28 | 0.3929 | 0.8626 |

数据 `timing-data/sm2-precompute.csv`、`timing-data/sm2-precompute-control.csv`，
`python3 benchmarks/sm2_window_stats.py` 可复现统计。未检出显著差异，并非形式化恒时证明。

以下保留阶段一的历史结果。

## 实现

修改 `crates/sm2/src/lib.rs`：

1. 模 n 乘法与求逆改为 4-limb CIOS Montgomery 运算。求逆全过程保留 Montgomery 表示，
   避免每次乘法执行 512 轮二进制长除法。
2. 对 p、n 的 256 位输入约减改为一次减法和掩码选择：两者均大于 2^255，最多减一次。
3. 完备点加的交叉项用 `(u1+v1)(u2+v2)-u1u2-v1v2` 复用乘积；
   a=-3、a²=9 用模加减实现，复用 3bZ1Z2，总计 14 次域乘。
4. 标量乘使用 4-bit 固定窗口，64 窗口，每窗口固定四次倍点与一次点加；
   16 项表全扫描、掩码选择，禁止秘密索引访存。含预计算共 334 次点运算，原 ladder 为 512 次。
5. 强制内联 Montgomery 上下文核心以便编译器对公开 p/n 常量特化。

实验中的中间版本曾使点乘退步；已修复。日志记录的是最终版本。
这些优化保持固定轮数和选点访存结构；时延统计仅作为辅助证据，不是形式化恒时证明。

## Pi 4B 实测

release / LTO / codegen-units=1，governor=performance，Criterion 20 samples，warmup 1s，measurement 2s。
下表为 Criterion time 中间估计值。原始日志 `sm2-montgomery-run.log`、`link1-montgomery-run.log`。

| 运算 | 原版 | 优化后 | 加速 |
|---|---|---|---|
| keygen | 1.4559 ms | 675.07 µs | 2.16× |
| pubkey_of | 1.4556 ms | 674.85 µs | 2.16× |
| sign | 6.1582 ms | 1.4163 ms | 4.35× |
| sign_with_pk | 4.6930 ms | 737.73 µs | 6.36× |
| verify | 2.9978 ms | 1.4114 ms | 2.12× |
| key_exchange | 5.9350 ms | 2.7669 ms | 2.15× |
| link1/handshake | 12.075 ms | 4.1935 ms | 2.88× |

GmSSL 同次测量：keygen 28.992 µs、do_sign 105.01 µs、do_verify 250.67 µs。
我们仍分别慢约 23.3×、7.03×（缓存公钥签名）、5.63×。
签名/验签接口口径不同：我们包含 ZA 和消息摘要，GmSSL do_* 接收预摘要。
key_exchange 为完整 SM2 协商，GmSSL do_ecdh 为裸 ECDH，不能用其比值声称等价运算差距。
此前关于 GmSSL 汇编路径、周期数和差距成因的推断未做逐项验证，不作为本报告结论。

## 正确性

`cargo test -p sm2 -p protocol --release`：SM2 29/29，protocol 10/10。

- 模 n 快速乘法对旧二进制长除法交叉验证 131×131 组，包括 0、1、n-1。
- 求逆与旧模幂交叉验证；常量关系、n/p 边界约减验证。
- 固定窗口与旧 ladder 比较随机标量、0、1、n、n-1、全 1，覆盖 G、17G、无穷远点。
- 原有国标密钥对、签名、加密、协商向量和仿射参考验证全部通过。

## 多密钥计时

performance governor，taskset -c 2，8×800，轮转洗牌、单一槽位、每样本取三次最小值。
对原始 CSV 全部样本分析，不作离群点剔除。两两 KS 阈值 0.05/28，全局 KW 阈值 0.05。

| 采样 | 均值极差/总均值 | KS 显著对 | KS 最小 p | KW p |
|---|---|---|---|---|
| 多密钥 | 0.0001138% | 0/28 | 0.5043 | 0.8371 |
| 同密钥对照 | 0.0001625% | 0/28 | 0.08786 | 0.1568 |

原始文件 `timing-data/sm2-window.csv`、`timing-data/sm2-window-control.csv`。
两组均未检出显著分布差异；结论限于这组测量条件。

```bash
cargo test -p sm2 -p protocol --release
cargo bench -p sm2 --features gmssl-bench --bench sm2_bench -- --sample-size 20 --warm-up-time 1 --measurement-time 2
cargo bench -p protocol --bench link1_bench -- --sample-size 20 --warm-up-time 1 --measurement-time 2
cargo build --release -p sm2 --example timing
taskset -c 2 target/release/examples/timing --keys 8 --iters 800 --repeat 3 --csv window.csv
taskset -c 2 target/release/examples/timing --keys 8 --iters 800 --repeat 3 --same-key --csv control.csv
# 对已保存的原始 CSV 复现无过滤统计（需要 numpy/scipy）
python3 benchmarks/sm2_window_stats.py
```
