//! SM2 椭圆曲线公钥密码算法（GB/T 32918 第 1–5 部分）
//!
//! 负责人：B（安全与协议线），A 支援标量乘优化
//! 功能：密钥生成 / 签名 / 验签 / ECDH 密钥协商 / 公钥加密（密钥封装用）
//!
//! # 分层与进度
//!
//! | 层 | 内容 | 状态 |
//! |---|---|---|
//! | 域运算 | Montgomery 域上的加 / 减 / 乘 / 平方 / 求逆（全程无分支） | 已完成 |
//! | 点运算 | 射影完备加法 + 常数时间 4-bit 固定窗口 | 已完成 |
//! | 密钥 | [`keygen`] / [`pubkey_of`] / [`validate_public_key`] | 已完成 |
//! | 上层 | `sign` / `verify` / `key_exchange` / `encrypt` / `decrypt` | 已完成 |
//!
//! # 实现要点
//!
//! - 域元素统一以 **Montgomery 形式**（`aR mod p`）存放，只在字节串边界转换；
//! - SM2 素数 `p` 的低 64 位为 `2^64 - 1`，使 Montgomery 归约常数 `n0' = 1`，
//!   白送一次乘法（见 [`N0INV`] 上的断言测试）；
//! - 标量乘用 **4-bit 固定窗口**：每窗口固定四次倍点、一次完备点加；
//!   选择窗口点时扫描全部 16 项并用掩码选择，不以秘密值索引表。
//! - 模 n 求逆在 Montgomery 域中完成，二进制长除法仅作测试参考。
//!
//! # 常数时间（B5 交付）
//!
//! 泄漏面有两层，缺一层都不够：
//!
//! 1. **点运算层**：早期的仿射点加 / 点倍要特判无穷远点、`P == Q`、`P == -Q`，
//!    ladder 结构掩盖不了这些分支。改用**射影坐标上的完备加法公式**
//!    （Renes–Costello–Batina 2015 的通用展开式代入 `a ≡ -3`，
//!    见 [`projective_add`]）后，任意输入都走同一条路径，特判彻底消失；
//!    顺带把模逆次数从"每次点运算一次"降到"整条标量乘一次"。
//! 2. **域运算层**：`mont_mul` 的最终条件减法、`add_mod` / `sub_mod`、
//!    `reduce_wide` 原本都用 `cmp_scalar` + `if` 判断"要不要减模数"，
//!    而 `cmp_scalar` 在首个不同 limb 处就提前返回，分支走向直接依赖数据。
//!    签名的模 `n` 求逆要对**私钥相关**的 `1 + d` 做 384 次乘法、每次 512 轮
//!    512 位约减，这些分支累积起来是实测可测的泄漏。现改用[`lt_ct`] /
//!    [`select_fe`]（借位 + 掩码）实现无分支版本。
//!
//! 验收证据：`crates/sm2/examples/timing.rs` 采集多密钥签名时延，
//! `benchmarks/sm2_timing_ks.py` 做两两 KS 与 Kruskal–Wallis 检验并出盒须图。
//! 改造前后对比（8 密钥 × 800 样本，各密钥分布）：
//!
//! | | 改造前（仿射 + 有分支算术） | 改造后（射影完备公式 + 无分支算术） |
//! |---|---|---|
//! | 各密钥均值极差 | 0.65% | **0.02%** |
//! | 两两 KS 显著对数 | 24 / 28 | **0 / 28** |
//! | Kruskal–Wallis p | 0.0000（显著） | **0.8955**（不显著） |
//! | 签名耗时 | 10.12 ms | **1.465 ms** |
//!
//! 方法学上还有两个坑，都写进了 `timing.rs` 的模块文档：
//! 采样顺序必须每轮洗牌（否则"轮内第几个"与密钥序号相关），
//! 且所有测量必须复用同一个私钥内存位置（否则槽位地址会带来约 0.2% 的
//! 系统性差异——实测中"8 个槽放同一把密钥"都会被 KS 判为显著）。
//!
//! **残留风险**：SSE/AVX 指令与乘法器本身在部分微架构上存在数据相关的
//! 执行时间；本实现只保证**控制流**与**内存访问模式**与秘密无关。
//! 进一步的防护需要恒定延迟指令序列或掩码方案，不在本次范围内。
//!
//! # 正确性依据
//!
//! 全部曲线常数与算法在实现前先用独立参考实现逐位交叉验证过：
//! Montgomery 域四则运算对 BigInt 参考 500 组随机输入一致、`n·G == O`、
//! 点加结合律，以及 **GB/T 32918.5 附录 A 官方密钥对向量 `[d_A]G == P_A`**。
//! 完备加法公式同样先在参考实现里穷举退化输入验证通过才落到 Rust。
//!
//! 测试里保留了一套**仿射参考实现**（`affine_*_reference`，仅 `#[cfg(test)]`），
//! 两套独立实现互相印证：射影公式一旦抄错，与它的比对会立刻失败。

use core::cmp::Ordering;
use std::sync::OnceLock;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ===========================================================================
// 曲线常数（GB/T 32918.5）
//
// 所有域元素用 4 个 u64 limb 表示，**小端序**：limb[0] 是最低 64 位。
// ===========================================================================

/// 素域特征 `p = 2^256 - 2^224 - 2^96 + 2^64 - 1`
const P: Fe = [
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0xffff_fffe_ffff_ffff,
];

/// 曲线参数 `a ≡ p - 3 (mod p)`
const A: Fe = [
    0xffff_ffff_ffff_fffc,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0xffff_fffe_ffff_ffff,
];

/// 曲线参数 `b`
const B: Fe = [
    0xddbc_bd41_4d94_0e93,
    0xf397_89f5_15ab_8f92,
    0x4d5a_9e4b_cf65_09a7,
    0x28e9_fa9e_9d9f_5e34,
];

/// 基点 `G` 的阶 `n`
const N: Fe = [
    0x53bb_f409_39d5_4123,
    0x7203_df6b_21c6_052b,
    0xffff_ffff_ffff_ffff,
    0xffff_fffe_ffff_ffff,
];

/// 基点 `G` 的 x 坐标
const GX: Fe = [
    0x715a_4589_334c_74c7,
    0x8fe3_0bbf_f266_0be1,
    0x5f99_0446_6a39_c994,
    0x32c4_ae2c_1f19_8119,
];

/// 基点 `G` 的 y 坐标
const GY: Fe = [
    0x02df_32e5_2139_f0a0,
    0xd0a9_877c_c62a_4740,
    0x59bd_cee3_6b69_2153,
    0xbc37_36a2_f4f6_779c,
];

/// `R² mod p`，`R = 2^256`；用于「普通整数 → Montgomery 形式」转换
const R2: Fe = [
    0x0000_0002_0000_0003,
    0x0000_0002_ffff_ffff,
    0x0000_0001_0000_0001,
    0x0000_0004_0000_0002,
];

/// Montgomery 域的 `1`，即 `R mod p`
const ONE_MONT: Fe = [
    0x0000_0000_0000_0001,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0x0000_0001_0000_0000,
];

/// 普通整数 `1`（非 Montgomery 形式），用于转换出 Montgomery 域
const ONE_PLAIN: Fe = [1, 0, 0, 0];

/// `p - 2`：费马小定理求逆的指数（模 `p` 逆已改走加法链，仅窗口参考/逐位参考用）
#[cfg(test)]
const P_MINUS_2: Fe = [
    0xffff_ffff_ffff_fffd,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0xffff_fffe_ffff_ffff,
];

/// `n - 2`：SM2 私钥取值上界
const N_MINUS_2: Fe = [
    0x53bb_f409_39d5_4121,
    0x7203_df6b_21c6_052b,
    0xffff_ffff_ffff_ffff,
    0xffff_fffe_ffff_ffff,
];

/// Montgomery 归约常数 `n0' = -p^{-1} mod 2^64`。
///
/// SM2 的 `p mod 2^64 == 2^64 - 1 ≡ -1`，故 `p^{-1} ≡ -1`、`n0' = 1`。
/// 这省掉了归约内层对 `t[0]` 的一次乘法；正确性由
/// [`tests::curve_parameters_are_consistent`] 断言。
const N0INV: u64 = 1;

// Montgomery context for the scalar field (modulo the group order n).
const N_MONT_INV: u64 = 0x327f_9e88_7235_0975;
const N_R2: Fe = [
    0x9011_92af_7c11_4f20, 0x3464_504a_de6f_a2fa,
    0x620f_c84c_3aff_e0d4, 0x1eb5_e412_a22b_3d3b,
];
const N_ONE_MONT: Fe = [
    0xac44_0bf6_c62a_bedd, 0x8dfc_2094_de39_fad4,
    0, 0x0000_0001_0000_0000,
];

/// 完备加法公式所需常量在 **Montgomery 形式**下的预计算值：
/// `a`、`3`、`3b`、`a²` 分别乘以 `R = 2^256 mod p`。
///
/// 预先算好是为了避免在标量乘热路径里反复做转换。正确性由
/// [`tests::montgomery_constants_are_consistent`] 用 [`to_mont`] 逐一断言，
/// 因此这里即使抄错也会被测试立刻抓住。
///
/// 另外注意 `a ≡ -3 (mod p)` 蕴含 `a² ≡ 9`，即 `A2_MONT` 应等于 `9R`。
#[cfg(test)]
const A_MONT: Fe = [
    0xffff_ffff_ffff_fffc,
    0xffff_fffc_0000_0003,
    0xffff_ffff_ffff_ffff,
    0xffff_fffb_ffff_ffff,
];

/// `3R mod p`
#[cfg(test)]
const THREE_MONT: Fe = [
    0x0000_0000_0000_0003,
    0x0000_0002_ffff_fffd,
    0x0000_0000_0000_0000,
    0x0000_0003_0000_0000,
];

/// `3bR mod p`
const B3_MONT: Fe = [
    0xb276_9129_8342_97c6,
    0x556d_a6d0_bd1f_a702,
    0xf76c_83f1_1bef_54b5,
    0x6c2f_a49a_2e62_a858,
];

/// `a²R = 9R mod p`
#[cfg(test)]
const A2_MONT: Fe = [
    0x0000_0000_0000_0009,
    0x0000_0008_ffff_fff7,
    0x0000_0000_0000_0000,
    0x0000_0009_0000_0000,
];

/// 域元素：4 个 u64 limb，**小端序**。
type Fe = [u64; 4];

// ===========================================================================
// 底层有限域运算（全部在 Montgomery 域内）
// ===========================================================================

/// 计算 `x * y + z + carry`，返回 `(进位, 低位)`。
///
/// 用 `u128` 承载中间结果：最大值 `(2^64-1)² + 2·(2^64-1) = 2^128 - 1`，恰好不溢出。
#[inline(always)]
fn mac(x: u64, y: u64, z: u64, carry: u64) -> (u64, u64) {
    let t = (x as u128) * (y as u128) + (z as u128) + (carry as u128);
    ((t >> 64) as u64, t as u64)
}

/// 无符号 256 位减法，返回 `(差, 借位)`。
#[inline]
fn sub_raw(a: &Fe, b: &Fe) -> (Fe, u64) {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    for ((ai, bi), out) in a.iter().zip(b.iter()).zip(r.iter_mut()) {
        let (v, b1) = ai.overflowing_sub(*bi);
        let (v, b2) = v.overflowing_sub(borrow);
        *out = v;
        borrow = (b1 as u64) | (b2 as u64);
    }
    (r, borrow)
}

// ---------------------------------------------------------------------------
// 常数时间原语
//
// 为什么不能直接用 `<` 和 `if`：Rust 的 `<` 在一个 limb 就能定序时会提前返回，
// 分支的走向直接暴露"两个数从哪一位开始不同"。模约减、模加、模减每次都要做
// "是否借位/是否该减模数"的判断，这些判断在标量乘和模逆的每一轮里都会执行，
// 一旦有分支，耗时就会随私钥相关数据变化——这正是 B5 要消除的东西。
//
// 下面三个原语用减法借位与掩码实现同样的语义，且完全没有分支。
// ---------------------------------------------------------------------------

/// 常数时间判断 `a < b`，返回 `1` 或 `0`。
///
/// 利用 `a - b` 的借位：借位为 1 当且仅当 `a < b`。
#[inline]
fn lt_ct(a: &Fe, b: &Fe) -> u64 {
    sub_raw(a, b).1
}

/// 常数时间选择：`bit == 1` 时返回 `b`，否则返回 `a`。`bit` 必须是 0 或 1。
#[inline]
fn select_fe(a: &Fe, b: &Fe, bit: u64) -> Fe {
    let mask = 0u64.wrapping_sub(bit);
    let mut out = [0u64; 4];
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *o = (x & !mask) | (y & mask);
    }
    out
}

/// 按大端顺序（高位 limb 优先）比较两个普通整数 limb。
///
/// ⚠️ 含提前返回分支，**只可用于公开数据**（私钥取值域检查、公钥编码合法性等
/// 一次性判断）。热路径上的比较请用 [`lt_ct`]。
fn cmp_scalar(a: &Fe, b: &Fe) -> Ordering {
    for (x, y) in a.iter().zip(b.iter()).rev() {
        match x.cmp(y) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

/// 判断 `a < p`。注意 `a == p` 时返回 `false`。
///
/// 内部用常数时间比较，供 [`mont_mul`] 等热路径使用。
#[inline]
fn lt_p(a: &Fe) -> bool {
    lt_ct(a, &P) == 1
}

/// Montgomery 乘法（CIOS）：返回 `a * b * R^{-1} mod p`。
///
/// 两个易错点，都在实现前用参考实现抓出来过，留在这里当路标：
///
/// 1. 中间值 `t < 2p` 而 `2p > 2^256`，所以 `t` **必须按 5 个字
///    （`t[0..4]` + 进位字 `t[4]`）参与最终条件减法**。只看低 4 个字会漏掉
///    `t[4] == 1` 的情况，结果整体少 `2^256 ≡ R (mod p)`，随机测试里约有一半
///    输入会错，而"往返转换"这类对称测试却看不出来。
/// 2. `N0INV` 若写错，`t[0]` 不会被归约清零；`debug_assert` 专门守这一点。
#[allow(clippy::needless_range_loop)]
fn mont_mul(a: &Fe, b: &Fe) -> Fe {
    #[cfg(test)]
    {
        return if FIELD_BACKEND.with(|mode| mode.get() & 1 != 0) {
            mont_mul_p_sparse(a, b)
        } else {
            mont_mul_mod(a, b, &P, N0INV)
        };
    }
    #[cfg(not(test))]
    mont_mul_mod(a, b, &P, N0INV)
}

/// Four fixed CIOS rounds; the modulus/context are public constants.
#[inline(always)]
fn mont_mul_mod(a: &Fe, b: &Fe, modulus: &Fe, inv: u64) -> Fe {
    let mut t = [0u64; 6];

    for i in 0..4 {
        // ---- t += a * b[i] ----
        let mut carry = 0u64;
        for j in 0..4 {
            let (hi, lo) = mac(a[j], b[i], t[j], carry);
            t[j] = lo;
            carry = hi;
        }
        let s = t[4] as u128 + carry as u128;
        t[4] = s as u64;
        t[5] = (s >> 64) as u64;

        // ---- Montgomery 归约一步：m = t[0] * n0' mod 2^64 ----
        let m = t[0].wrapping_mul(inv);
        let (hi, lo) = mac(m, modulus[0], t[0], 0);
        debug_assert_eq!(lo, 0, "Montgomery 归约常数 N0INV 不正确");
        let mut cc = hi;
        for j in 1..4 {
            let (hi, lo) = mac(m, modulus[j], t[j], cc);
            t[j - 1] = lo;
            cc = hi;
        }
        let s2 = t[4] as u128 + cc as u128;
        t[3] = s2 as u64;
        t[4] = t[5] + ((s2 >> 64) as u64);
        t[5] = 0;
    }

    // 最终条件减法（常数时间）：结果 < 2p，最多减一次 p。
    // take = 1 当且仅当 (high != 0) 或 (r >= p)（即 borrow == 0）。
    let r = [t[0], t[1], t[2], t[3]];
    let high = t[4];
    let (d, borrow) = sub_raw(&r, modulus);
    debug_assert!(
        high == borrow || high == 0,
        "Montgomery 结果破坏了 t < 2p 不变式"
    );
    select_fe(&r, &d, high | (1 - borrow))
}

/// Test-only specialization: p's limbs are B-1, B-2^32, B-1, B-2^32-1.
/// Fixed CIOS rounds and the same final masked subtraction as the reference.
#[cfg(test)]
fn mont_mul_p_sparse(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0u64; 6];
    for i in 0..4 {
        let mut carry = 0;
        for j in 0..4 {
            let (hi, lo) = mac(a[j], b[i], t[j], carry);
            t[j] = lo;
            carry = hi;
        }
        let sum = t[4] as u128 + carry as u128;
        t[4] = sum as u64;
        t[5] = (sum >> 64) as u64;
        let m = t[0] as u128;
        let full = m << 64;
        let shifted = m << 32;
        let products = [full - m, full - shifted, full - m, full - shifted - m];
        let first = products[0] + t[0] as u128;
        debug_assert_eq!(first as u64, 0);
        let mut carry = (first >> 64) as u64;
        for j in 1..4 {
            let sum = products[j] + t[j] as u128 + carry as u128;
            t[j - 1] = sum as u64;
            carry = (sum >> 64) as u64;
        }
        let sum = t[4] as u128 + carry as u128;
        t[3] = sum as u64;
        t[4] = t[5] + (sum >> 64) as u64;
        t[5] = 0;
    }
    let r = [t[0], t[1], t[2], t[3]];
    let (d, borrow) = sub_raw(&r, &P);
    select_fe(&r, &d, t[4] | (1 - borrow))
}

/// 模加 `(a + b) mod m`，要求 `a, b < m`。
///
/// 必须保留 `a + b` 的进位字：两个 `< m` 的数相加可达 `2m - 2`，
/// 当 `m > 2^255` 时会超过 `2^256`。
fn add_mod(a: &Fe, b: &Fe, m: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut carry = 0u64;
    for ((ai, bi), out) in a.iter().zip(b.iter()).zip(r.iter_mut()) {
        let (s1, c1) = ai.overflowing_add(*bi);
        let (s2, c2) = s1.overflowing_add(carry);
        *out = s2;
        carry = (c1 as u64) | (c2 as u64);
    }
    // 常数时间：无条件算出 a+b-m，再由掩码决定是否采用。
    // take = 1 当且仅当 (carry == 1) 或 (r >= m)（即 borrow == 0）。
    let (d, borrow) = sub_raw(&r, m);
    let take = carry | (1 - borrow);
    debug_assert!(carry == borrow || carry == 0, "add_mod 破坏了 2m 不变式");
    select_fe(&r, &d, take)
}

/// 模减 `(a - b) mod m`（含下溢回绕），要求 `a, b < m`。
fn sub_mod(a: &Fe, b: &Fe, m: &Fe) -> Fe {
    let (r, borrow) = sub_raw(a, b);
    // 常数时间：无条件算出 r + m，由 borrow 决定是否采用。
    // borrow == 1 时 r 是 a - b + 2^256，加上 m 后进位被丢弃，正好得 a - b + m。
    let mut added = [0u64; 4];
    let mut carry = 0u64;
    for ((out, ri), mi) in added.iter_mut().zip(r.iter()).zip(m.iter()) {
        let (s1, c1) = ri.overflowing_add(*mi);
        let (s2, c2) = s1.overflowing_add(carry);
        *out = s2;
        carry = (c1 as u64) | (c2 as u64);
    }
    select_fe(&r, &added, borrow)
}

/// 模加 `a + b mod p`（Montgomery 域内加法与普通域相同）。
#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    add_mod(a, b, &P)
}

/// 模减 `a - b mod p`（含下溢回绕）。
#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    sub_mod(a, b, &P)
}

/// 无符号 256×256 → 512 位乘法（普通整数表示，不做模约减）。
#[cfg(test)]
fn mul_wide(a: &Fe, b: &Fe) -> [u64; 8] {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u64;
        for j in 0..4 {
            let (hi, lo) = mac(a[j], b[i], t[i + j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        t[i + 4] = carry;
    }
    t
}

/// 512 位整数对任意 256 位模数取模（二进制长除法）。
/// Symmetric Comba square: ten products, with a three-word column accumulator.
/// Public column/limb indices only; no carry-dependent propagation loop.
#[cfg(any(test, target_arch = "aarch64"))]
fn square_wide_symmetric(a: &Fe) -> [u64; 8] {
    let mut out = [0; 8];
    let mut acc = [0u64; 3];
    for column in 0..8 {
        for i in 0..4 {
            if column >= i {
                let j = column - i;
                if j < 4 && i <= j {
                    let product = a[i] as u128 * a[j] as u128;
                    for _ in 0..if i == j { 1 } else { 2 } {
                        let sum = acc[0] as u128 + (product as u64) as u128;
                        acc[0] = sum as u64;
                        let sum = acc[1] as u128 + (product >> 64) + (sum >> 64);
                        acc[1] = sum as u64;
                        acc[2] += (sum >> 64) as u64;
                    }
                }
            }
        }
        out[column] = acc[0];
        acc = [acc[1], acc[2], 0];
    }
    debug_assert_eq!(acc, [0; 3]);
    out
}

/// Separated Montgomery reduction of the symmetric square (AArch64).
#[cfg(any(test, target_arch = "aarch64"))]
fn mont_square_symmetric(a: &Fe) -> Fe {
    let wide = square_wide_symmetric(a);
    let mut t = [0u64; 9];
    t[..8].copy_from_slice(&wide);
    for i in 0..4 {
        let m = t[i]; // N0INV == 1 for the field prime.
        let mut carry = 0;
        for j in 0..4 {
            let (hi, lo) = mac(m, P[j], t[i + j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        for k in i + 4..9 {
            let sum = t[k] as u128 + carry as u128;
            t[k] = sum as u64;
            carry = (sum >> 64) as u64;
        }
        debug_assert_eq!(carry, 0);
        debug_assert_eq!(t[i], 0);
    }
    let r = [t[4], t[5], t[6], t[7]];
    let (d, borrow) = sub_raw(&r, &P);
    debug_assert!(t[8] == borrow || t[8] == 0);
    select_fe(&r, &d, t[8] | (1 - borrow))
}

/// 512 位整数对任意 256 位模数取模（二进制长除法）。
///
/// 仅测试参考：生产模 n 路径使用四轮 CIOS Montgomery 约减。
///
/// 不变量：`r < m` 在每轮开始时成立，故 `2r + bit ≤ 2m - 1 < 2^257`，
/// 用一个溢出位即可表示，且每轮最多减一次 `m`。
#[cfg(test)]
fn reduce_wide(t: &[u64; 8], m: &Fe) -> Fe {
    let mut r = [0u64; 4];
    for bit in (0..512).rev() {
        let incoming = (t[bit / 64] >> (bit % 64)) & 1;
        // r = 2r + incoming，溢出位单独记
        let overflow = r[3] >> 63;
        r[3] = (r[3] << 1) | (r[2] >> 63);
        r[2] = (r[2] << 1) | (r[1] >> 63);
        r[1] = (r[1] << 1) | (r[0] >> 63);
        r[0] = (r[0] << 1) | incoming;

        // 常数时间条件减法：无条件算 r - m，再由掩码决定是否采用。
        // 每轮都执行同样的指令序列，分支模式不随 r 变化。
        let (d, borrow) = sub_raw(&r, m);
        debug_assert!(
            overflow == borrow || overflow == 0,
            "reduce_wide 破坏了 r < 2m 不变式"
        );
        r = select_fe(&r, &d, overflow | (1 - borrow));
    }
    r
}

/// 模乘 `(a * b) mod m`。
#[cfg(test)]
fn mul_mod(a: &Fe, b: &Fe, m: &Fe) -> Fe {
    reduce_wide(&mul_wide(a, b), m)
}

/// 把 256 位整数约减到 `[0, m)`，要求公开模数 `m > 2^255`。
///
/// 关键：SM2 的 `p` **大于** `n`，所以点坐标（`< p`）和杂凑值 `e`（`< 2^256`）
/// 在参与模 `n` 运算前都必须先约减，否则 [`add_mod`] 的 `a, b < m` 前提被破坏。
fn reduce_256(a: &Fe, m: &Fe) -> Fe {
    // Both SM2 moduli exceed 2^255, so a < 2^256 < 2m.
    // One unconditional subtraction and masked selection suffice.
    debug_assert!(m[3] >> 63 == 1);
    let (d, borrow) = sub_raw(a, m);
    select_fe(a, &d, 1 - borrow)
}

/// 模幂 `a^e mod m`（从高位到低位的平方-乘，指数分支只依赖公开指数）。
#[cfg(test)]
fn pow_mod(a: &Fe, e: &Fe, m: &Fe) -> Fe {
    let base = reduce_256(a, m);
    let mut r = ONE_PLAIN;
    for i in (0..256).rev() {
        r = mul_mod(&r, &r, m);
        if (e[i / 64] >> (i % 64)) & 1 == 1 {
            r = mul_mod(&r, &base, m);
        }
    }
    r
}

/// 模 `n` 的乘法。
#[inline]
fn n_mul(a: &Fe, b: &Fe) -> Fe {
    // a,b are canonical. Convert just a: (aR)*b/R = ab (normal form).
    let am = mont_mul_mod(a, &N_R2, &N, N_MONT_INV);
    mont_mul_mod(&am, b, &N, N_MONT_INV)
}

/// 模 `n` 的加法。
#[inline]
fn n_add(a: &Fe, b: &Fe) -> Fe {
    add_mod(a, b, &N)
}

/// 模 `n` 的减法。
#[inline]
fn n_sub(a: &Fe, b: &Fe) -> Fe {
    sub_mod(a, b, &N)
}

/// 模 `n` 的逆（费马小定理：`n` 为素数，`a^{n-2}`）。
fn n_inv(a: &Fe) -> Fe {
    // Stay in Montgomery form for the entire exponentiation, rather than
    // executing 512 rounds of binary division after each multiplication.
    let base = mont_mul_mod(&reduce_256(a, &N), &N_R2, &N, N_MONT_INV);
    let r = pow_mont_fixed(&base, &N_MINUS_2, &N, N_MONT_INV, &N_ONE_MONT);
    mont_mul_mod(&r, &ONE_PLAIN, &N, N_MONT_INV)
}

/// 模乘 `a * b mod p`（Montgomery 域内）。
#[inline]
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    mont_mul(a, b)
}

/// 模平方 `a² mod p`。
///
/// AArch64 uses ten-product symmetric squaring; other targets retain CIOS.
#[inline]
fn fe_sqr(a: &Fe) -> Fe {
    #[cfg(test)]
    {
        return if FIELD_BACKEND.with(|mode| mode.get() & 2 != 0) {
            mont_square_symmetric(a)
        } else {
            mont_mul(a, a)
        };
    }
    #[cfg(all(not(test), target_arch = "aarch64"))]
    { mont_square_symmetric(a) }
    #[cfg(all(not(test), not(target_arch = "aarch64")))]
    mont_mul(a, a)
}

#[cfg(test)]
std::thread_local! {
    // Test-only A/B selector: 0=CIOS, 1=sparse, 2=square, 3=both.
    static FIELD_BACKEND: std::cell::Cell<u8> = const {
        std::cell::Cell::new(if cfg!(target_arch = "aarch64") { 2 } else { 0 })
    };
}

#[cfg(test)]
fn with_field_backend<T>(mode: u8, run: impl FnOnce() -> T) -> T {
    struct Restore(u8);
    impl Drop for Restore {
        fn drop(&mut self) { FIELD_BACKEND.with(|mode| mode.set(self.0)); }
    }
    let _restore = Restore(FIELD_BACKEND.with(|current| current.replace(mode)));
    run()
}

/// 定长 4-bit 窗口模幂（Montgomery 域内），指数为**公开常量**。
///
/// 每个窗口固定执行 4 次平方与 1 次查表乘；表的检索下标由公开指数导出，
/// 不含任何秘密相关访存或分支，故整条链路仍是常数时间。
/// 相比逐位平方-乘（约 222 次乘），这里把乘法降到 14（预计算）+ 64（窗口）。
///
/// 模 `p` 的模逆已改走加法链 [`fe_inv_chain`]；本函数仍服务于模 `n` 的逆
/// [`n_inv`]（指数 `n-2` 公开），并作为窗口版模逆供测试交叉验证。
fn pow_mont_fixed(base: &Fe, exp: &Fe, modulus: &Fe, inv: u64, one: &Fe) -> Fe {
    let mut table = [*one; 16];
    table[1] = *base;
    for i in 2..16 {
        table[i] = mont_mul_mod(&table[i - 1], base, modulus, inv);
    }
    let mut acc = *one;
    for window in (0..64).rev() {
        acc = mont_mul_mod(&acc, &acc, modulus, inv);
        acc = mont_mul_mod(&acc, &acc, modulus, inv);
        acc = mont_mul_mod(&acc, &acc, modulus, inv);
        acc = mont_mul_mod(&acc, &acc, modulus, inv);
        let digit = ((exp[window / 16] >> ((window % 16) * 4)) & 15) as usize;
        acc = mont_mul_mod(&acc, &table[digit], modulus, inv);
    }
    acc
}

/// 模逆 `a^{-1} mod p`，费马小定理 `a^{p-2}`。
///
/// 指数是**公开常量** `p - 2`，窗口检索下标由其导出，与秘密数据无关，故时序安全。
/// 调用方必须保证 `a != 0`（`0` 无逆元，会得到 `0`）。
fn fe_inv(a: &Fe) -> Fe {
    #[cfg(test)]
    if INVERSION_WINDOW_REF.with(|flag| flag.get()) {
        return fe_inv_window(a);
    }
    fe_inv_chain(a)
}

/// 参考：定长窗口模幂版模逆。生产改走 [`fe_inv_chain`] 后仅测试交叉验证用。
#[cfg(test)]
fn fe_inv_window(a: &Fe) -> Fe {
    pow_mont_fixed(a, &P_MINUS_2, &P, N0INV, &ONE_MONT)
}

#[cfg(test)]
std::thread_local! {
    /// true 时强制走窗口参考实现；默认 false 走生产加法链。
    static INVERSION_WINDOW_REF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn with_inversion_window_ref<T>(use_window: bool, run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) { INVERSION_WINDOW_REF.with(|flag| flag.set(self.0)); }
    }
    let _restore = Restore(INVERSION_WINDOW_REF.with(|flag| flag.replace(use_window)));
    run()
}

/// 生产模逆：p-2 的固定加法链，255 次平方 + 16 次乘法，指数为公开常量。
/// 位游程 1^31, 0, 1^128, 0^32, 1^62, 0, 1；无秘密相关访存或分支。
fn fe_inv_chain(a: &Fe) -> Fe {
    let square_n = |mut value: Fe, count: usize| {
        for _ in 0..count { value = fe_sqr(&value); }
        value
    };
    // Keep only a^(2^2-1), a^(2^4-1), a^(2^31-1).
    let mut powers = [[0; 4]; 3];
    powers[0] = fe_mul(&fe_sqr(a), a);
    powers[1] = fe_mul(&square_n(powers[0], 2), &powers[0]);
    let mut run8 = fe_mul(&square_n(powers[1], 4), &powers[1]);
    let mut value = fe_mul(&square_n(run8, 8), &run8);
    value = fe_mul(&square_n(value, 8), &run8);
    run8.zeroize();
    value = fe_mul(&square_n(value, 4), &powers[1]);
    value = fe_mul(&square_n(value, 2), &powers[0]);
    powers[2] = fe_mul(&fe_sqr(&value), a);
    value.zeroize();
    let mut result = fe_sqr(&powers[2]);
    for _ in 0..4 { result = fe_mul(&square_n(result, 31), &powers[2]); }
    result = fe_mul(&square_n(result, 4), &powers[1]);
    result = square_n(result, 32);
    for _ in 0..2 { result = fe_mul(&square_n(result, 31), &powers[2]); }
    result = fe_mul(&square_n(result, 2), a);
    powers.zeroize();
    result
}

/// 判断是否为零元素（无数据相关分支）。
#[inline]
fn fe_is_zero(a: &Fe) -> bool {
    a.iter().fold(0u64, |acc, &l| acc | l) == 0
}

/// 常数时间条件交换：`bit == 1` 时交换 `a`、`b`，`bit == 0` 时不变。
///
/// `bit` 必须是 0 或 1。用掩码而非 `if`，这是 ladder 常数时间的核心。
#[inline]
#[cfg(test)]
fn fe_cswap(a: &mut Fe, b: &mut Fe, bit: u64) {
    let mask = 0u64.wrapping_sub(bit); // bit=1 -> 全 1；bit=0 -> 全 0
    for (ai, bi) in a.iter_mut().zip(b.iter_mut()) {
        let t = mask & (*ai ^ *bi);
        *ai ^= t;
        *bi ^= t;
    }
}

// ===========================================================================
// 字节序与 Montgomery 形式转换
// ===========================================================================

/// 大端 32 字节 → 普通整数 limb（**不做** `< p` 检查）。
fn fe_from_be(bytes: &[u8; 32]) -> Fe {
    let mut fe = [0u64; 4];
    for (i, limb) in fe.iter_mut().rev().enumerate() {
        let mut v = 0u64;
        for j in 0..8 {
            v = (v << 8) | bytes[i * 8 + j] as u64;
        }
        *limb = v;
    }
    fe
}

/// 普通整数 limb → 大端 32 字节。
fn fe_to_be(fe: &Fe) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in fe.iter().rev().enumerate() {
        for j in 0..8 {
            out[i * 8 + j] = (limb >> (8 * (7 - j))) as u8;
        }
    }
    out
}

/// 普通整数 → Montgomery 形式：`a ↦ a·R mod p`。
#[inline]
fn to_mont(a: &Fe) -> Fe {
    mont_mul(a, &R2)
}

/// Montgomery 形式 → 普通整数：`aR ↦ a`。
#[inline]
fn from_mont(a: &Fe) -> Fe {
    mont_mul(a, &ONE_PLAIN)
}

/// 判断普通整数 `d` 是否落在 SM2 私钥合法区间 `[1, n-2]`（GB/T 32918.1）。
fn scalar_in_range(d: &Fe) -> bool {
    !fe_is_zero(d) && cmp_scalar(d, &N_MINUS_2) != Ordering::Greater
}

// ===========================================================================
// 椭圆曲线点运算（仿射坐标，坐标为 Montgomery 形式）
// ===========================================================================

/// 仿射坐标点。`infinity == true` 时 `x`、`y` 无意义（恒为 0）。
#[derive(Clone, Copy)]
struct AffinePoint {
    x: Fe,
    y: Fe,
    infinity: bool,
}

impl AffinePoint {
    /// 无穷远点 `O`（群单位元）
    const INFINITY: Self = Self {
        x: [0; 4],
        y: [0; 4],
        infinity: true,
    };

    fn new(x: Fe, y: Fe) -> Self {
        Self {
            x,
            y,
            infinity: false,
        }
    }
}

/// 基点 `G`（转换为 Montgomery 形式）。
fn base_point() -> AffinePoint {
    AffinePoint::new(to_mont(&GX), to_mont(&GY))
}

/// 校验点是否在曲线 `y² = x³ + ax + b` 上（无穷远点视为合法）。
fn is_on_curve(p: &AffinePoint) -> bool {
    if p.infinity {
        return true;
    }
    let lhs = fe_sqr(&p.y);
    let x2 = fe_sqr(&p.x);
    let rhs = fe_add(
        &fe_add(&fe_mul(&x2, &p.x), &fe_mul(&to_mont(&A), &p.x)),
        &to_mont(&B),
    );
    lhs == rhs
}

/// 射影坐标点（齐次坐标 `x = X/Z`、`y = Y/Z`），三个坐标都是 Montgomery 形式。
///
/// 无穷远点编码为 `(0 : 1 : 0)`。**不设单独的 infinity 标志位**——这本身就是
/// 常数时间路径的一部分：标志位会多出一份需要条件交换的状态，
/// 而齐次坐标把无穷远点完全编码进坐标里，交换坐标就等于交换点。
#[derive(Clone, Copy)]
struct ProjectivePoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl ProjectivePoint {
    /// 无穷远点 `O = (0 : 1 : 0)`
    const INFINITY: Self = Self {
        x: [0; 4],
        y: ONE_MONT,
        z: [0; 4],
    };

    /// 仿射 → 射影
    fn from_affine(p: &AffinePoint) -> Self {
        if p.infinity {
            Self::INFINITY
        } else {
            Self {
                x: p.x,
                y: p.y,
                z: ONE_MONT,
            }
        }
    }

    /// 射影 → 仿射。整条标量乘路径只在最后做这一次模逆。
    fn to_affine(self) -> AffinePoint {
        if fe_is_zero(&self.z) {
            return AffinePoint::INFINITY;
        }
        let zi = fe_inv(&self.z);
        AffinePoint::new(fe_mul(&self.x, &zi), fe_mul(&self.y, &zi))
    }
}

/// **完备**点加：Renes–Costello–Batina 2015 的通用展开式（令 `a ≡ -3`）。
///
/// ```text
/// X₃ = (X₁Y₂+X₂Y₁)(Y₁Y₂ − a(X₁Z₂+X₂Z₁) − 3bZ₁Z₂)
///      − (Y₁Z₂+Y₂Z₁)(aX₁X₂ + 3b(X₁Z₂+X₂Z₁) − a²Z₁Z₂)
/// Y₃ = (3X₁X₂ + aZ₁Z₂)(aX₁X₂ + 3b(X₁Z₂+X₂Z₁) − a²Z₁Z₂)
///      + (Y₁Y₂ + a(X₁Z₂+X₂Z₁) + 3bZ₁Z₂)(Y₁Y₂ − a(X₁Z₂+X₂Z₁) − 3bZ₁Z₂)
/// Z₃ = (Y₁Z₂+Y₂Z₁)(Y₁Y₂ + a(X₁Z₂+X₂Z₁) + 3bZ₁Z₂) + (X₁Y₂+X₂Y₁)(3X₁X₂ + aZ₁Z₂)
/// ```
///
/// 对**任意**输入都给出正确结果：无穷远点、`P == Q`、`P == -Q` 全都不需要特判，
/// 因此函数体内没有任何数据相关分支——这正是常数时间的关键。
/// 完备性要求曲线阶为奇数；SM2 的 `n` 是素数，满足。
///
/// 共 14 次域乘（含两次乘以 3b），乘以 -3 和 9 用加减法；仿射点运算每次要一次模逆
/// （约 380 次域乘），所以射影路径不只是更安全，也快一个数量级以上。
fn projective_add(p: &ProjectivePoint, q: &ProjectivePoint) -> ProjectivePoint {
    let x1x2 = fe_mul(&p.x, &q.x);
    let y1y2 = fe_mul(&p.y, &q.y);
    let z1z2 = fe_mul(&p.z, &q.z);
    // (u1+v1)(u2+v2)-u1u2-v1v2: one multiplication per cross term.
    let s1 = fe_sub(&fe_sub(&fe_mul(&fe_add(&p.x, &p.z), &fe_add(&q.x, &q.z)), &x1x2), &z1z2);
    let s2 = fe_sub(&fe_sub(&fe_mul(&fe_add(&p.x, &p.y), &fe_add(&q.x, &q.y)), &x1x2), &y1y2);
    let s3 = fe_sub(&fe_sub(&fe_mul(&fe_add(&p.y, &p.z), &fe_add(&q.y, &q.z)), &y1y2), &z1z2);

    // a=-3, a²=9: additions are cheaper than Montgomery multiplication.
    let three = |v: &Fe| fe_add(&fe_add(v, v), v);
    let three_s1 = three(&s1);
    let three_xx = three(&x1x2);
    let three_zz = three(&z1z2);
    let b3zz = fe_mul(&B3_MONT, &z1z2);
    let t1 = fe_sub(&fe_add(&y1y2, &three_s1), &b3zz);
    let t2 = fe_sub(&fe_sub(&fe_mul(&B3_MONT, &s1), &three_xx), &three(&three_zz));
    let t3 = fe_add(&fe_sub(&y1y2, &three_s1), &b3zz);
    let t4 = fe_sub(&three_xx, &three_zz);

    ProjectivePoint {
        x: fe_sub(&fe_mul(&s2, &t1), &fe_mul(&s3, &t2)),
        y: fe_add(&fe_mul(&t4, &t2), &fe_mul(&t3, &t1)),
        z: fe_add(&fe_mul(&s3, &t3), &fe_mul(&s2, &t4)),
    }
}

/// Complete homogeneous doubling (RCB 2015 Appendix A.1, a = -3).
/// Uses 3 squares, 8 general products and 2 products by public 3b (13 total).
/// Unlike Jacobian formulas, this uses x=X/Z, y=Y/Z and preserves (0:1:0).
/// All operations and accesses are fixed, including doubling infinity.
fn projective_double(p: &ProjectivePoint) -> ProjectivePoint {
    let xx = fe_sqr(&p.x);
    let yy = fe_sqr(&p.y);
    let zz = fe_sqr(&p.z);
    let twice = |v: &Fe| fe_add(v, v);
    let three = |v: &Fe| fe_add(&twice(v), v);
    let xz = twice(&fe_mul(&p.x, &p.z));
    let xy = twice(&fe_mul(&p.x, &p.y));
    let yz = twice(&fe_mul(&p.y, &p.z));
    let three_xz = three(&xz);
    let three_xx = three(&xx);
    let three_zz = three(&zz);
    let b3zz = fe_mul(&B3_MONT, &zz);
    let t1 = fe_sub(&fe_add(&yy, &three_xz), &b3zz);
    let t2 = fe_sub(&fe_sub(&fe_mul(&B3_MONT, &xz), &three_xx), &three(&three_zz));
    let t3 = fe_add(&fe_sub(&yy, &three_xz), &b3zz);
    let t4 = fe_sub(&three_xx, &three_zz);
    ProjectivePoint {
        x: fe_sub(&fe_mul(&xy, &t1), &fe_mul(&yz, &t2)),
        y: fe_add(&fe_mul(&t4, &t2), &fe_mul(&t3, &t1)),
        // yz = 2YZ; RCB's two final doublings give Z3 = 8 Y^3 Z.
        z: twice(&twice(&fe_mul(&yz, &yy))),
    }
}

/// 射影点的常数时间条件交换（掩码实现，不产生分支）。
#[inline]
#[cfg(test)]
fn projective_cswap(a: &mut ProjectivePoint, b: &mut ProjectivePoint, bit: u64) {
    fe_cswap(&mut a.x, &mut b.x, bit);
    fe_cswap(&mut a.y, &mut b.y, bit);
    fe_cswap(&mut a.z, &mut b.z, bit);
}

/// 仿射点加参考：生产组合运算保持射影表示，测试仍可逐步归一化。
#[cfg(test)]
#[inline]
fn point_add(p: &AffinePoint, q: &AffinePoint) -> AffinePoint {
    projective_add(
        &ProjectivePoint::from_affine(p),
        &ProjectivePoint::from_affine(q),
    )
    .to_affine()
}

/// 点倍 `2P`（生产路径）。
///
/// 测试参考仍用完备点加计算 `P + P`；生产射影路径使用独立的
/// [`projective_double`]，避免测试参考与优化倍点共用实现。
#[cfg(test)]
#[inline]
fn point_double(p: &AffinePoint) -> AffinePoint {
    point_add(p, p)
}

/// 标量乘 `[k]P`：4-bit 固定窗口 + 完备加法。
/// 64 个窗口固定执行四次倍点与一次点加；每次扫描全部 16 项掩码选点。
/// 表构造需 14 次点加，共 334 次点运算，旧 ladder 需要 512 次。
/// 旧 ladder 留在测试中交叉验证；最终转仿射仍仅需一次求逆。
fn scalar_mul(k: &Fe, p: &AffinePoint) -> AffinePoint {
    scalar_mul_projective(k, &ProjectivePoint::from_affine(p)).to_affine()
}

/// Keep intermediate products homogeneous; only the final caller normalizes.
fn scalar_mul_projective(k: &Fe, p: &ProjectivePoint) -> ProjectivePoint {
    // Fixed four-bit windows: always four doublings and one complete addition.
    // Scan all 16 entries for selection; never index the table with a secret.
    let mut table = [ProjectivePoint::INFINITY; 16];
    table[1] = *p;
    for i in 2..16 {
        table[i] = projective_add(&table[i - 1], &table[1]);
    }
    let mut r = ProjectivePoint::INFINITY;
    for window in (0..64).rev() {
        for _ in 0..4 {
            r = projective_double(&r);
        }
        let digit = ((k[window / 16] >> ((window % 16) * 4)) & 15) as u8;
        r = projective_add(&r, &select_window(&table, digit));
    }
    r
}

const BASE_WINDOW_BITS: usize = 5;
const BASE_WINDOW_COUNT: usize = 52;
const BASE_TABLE_LEN: usize = 17;

/// Point-table storage only, excluding OnceLock bookkeeping and setup stack.
pub const BASE_PRECOMPUTATION_BYTES: usize =
    std::mem::size_of::<[[ProjectivePoint; BASE_TABLE_LEN]; BASE_WINDOW_COUNT]>();

/// Public, immutable precomputation: row w contains [d * 32^w]G, d=0..16.
/// Initialized once; no private key or nonce is retained in this table.
static BASE_WINDOWS: OnceLock<[[ProjectivePoint; BASE_TABLE_LEN]; BASE_WINDOW_COUNT]> = OnceLock::new();

fn base_windows() -> &'static [[ProjectivePoint; BASE_TABLE_LEN]; BASE_WINDOW_COUNT] {
    BASE_WINDOWS.get_or_init(|| {
        let mut rows = [[ProjectivePoint::INFINITY; BASE_TABLE_LEN]; BASE_WINDOW_COUNT];
        let mut base = ProjectivePoint::from_affine(&base_point());
        for (index, row) in rows.iter_mut().enumerate() {
            row[1] = base;
            for digit in 2..BASE_TABLE_LEN {
                row[digit] = projective_add(&row[digit - 1], &base);
            }
            // The last row has no successor; this guard is a public index.
            if index + 1 < BASE_WINDOW_COUNT {
                for _ in 0..BASE_WINDOW_BITS {
                    base = projective_double(&base);
                }
            }
        }
        rows
    })
}

#[inline]
fn select_window<const N: usize>(table: &[ProjectivePoint; N], digit: u8) -> ProjectivePoint {
    let mut selected = ProjectivePoint::INFINITY;
    for (index, candidate) in table.iter().enumerate() {
        // 掩码只随公开下标计算一次，再一次性选中 x/y/z 三个坐标，
        // 避免每个坐标重复推导掩码（旧版 select_fe 各算一遍）。
        let mask = 0u64.wrapping_sub((index as u8).ct_eq(&digit).unwrap_u8() as u64);
        for k in 0..4 {
            selected.x[k] = (selected.x[k] & !mask) | (candidate.x[k] & mask);
            selected.y[k] = (selected.y[k] & !mask) | (candidate.y[k] & mask);
            selected.z[k] = (selected.z[k] & !mask) | (candidate.z[k] & mask);
        }
    }
    selected
}

/// Signed 5-bit fixed-base multiplication: 52 additions, no online doublings.
/// All 17 entries are scanned; sign and magnitude are selected with masks.
fn scalar_mul_base(k: &Fe) -> AffinePoint {
    let mut r = ProjectivePoint::INFINITY;
    let mut carry = 0u8;
    for (window, table) in base_windows().iter().enumerate() {
        let bit = window * BASE_WINDOW_BITS;
        let limb = bit / 64;
        let offset = bit % 64;
        let mut bits = k[limb] >> offset;
        if offset > 64 - BASE_WINDOW_BITS && limb + 1 < 4 {
            bits |= k[limb + 1] << (64 - offset);
        }
        let value = (bits & 31) as u8 + carry;
        carry = (value + 16) >> 5;
        let signed = value.wrapping_sub(carry << 5);
        let digit = (signed ^ 0u8.wrapping_sub(carry)).wrapping_add(carry);
        let mut selected = select_window(table, digit);
        let negative_y = fe_sub(&[0; 4], &selected.y);
        selected.y = select_fe(&selected.y, &negative_y, carry as u64);
        r = projective_add(&r, &selected);
    }
    carry.zeroize();
    r.to_affine()
}

/// Joint [s]G + [t]P: share the 256 doublings and final inversion.
fn verify_mul(s: &Fe, t: &Fe, p: &AffinePoint) -> AffinePoint {
    let mut table = [ProjectivePoint::INFINITY; 16];
    table[1] = ProjectivePoint::from_affine(p);
    for digit in 2..16 {
        table[digit] = projective_add(&table[digit - 1], &table[1]);
    }
    // Verification keeps its public four-bit schedule and scans exactly 16 points.
    let g_table: &[ProjectivePoint; 16] = base_windows()[0][..16].try_into().expect("fixed generator row");
    let mut r = ProjectivePoint::INFINITY;
    for window in (0..64).rev() {
        for _ in 0..4 {
            r = projective_double(&r);
        }
        let shift = (window % 16) * 4;
        let sd = ((s[window / 16] >> shift) & 15) as u8;
        let td = ((t[window / 16] >> shift) & 15) as u8;
        r = projective_add(&r, &select_window(g_table, sd));
        r = projective_add(&r, &select_window(&table, td));
    }
    r.to_affine()
}

#[cfg(test)]
fn scalar_mul_ladder_reference(k: &Fe, p: &AffinePoint) -> AffinePoint {
    let mut r0 = ProjectivePoint::INFINITY;
    let mut r1 = ProjectivePoint::from_affine(p);
    for i in (0..256).rev() {
        let bit = (k[i / 64] >> (i % 64)) & 1;
        projective_cswap(&mut r0, &mut r1, bit);
        r1 = projective_add(&r0, &r1);
        r0 = projective_add(&r0, &r0);
        projective_cswap(&mut r0, &mut r1, bit);
    }
    r0.to_affine()
}

// ---------------------------------------------------------------------------
// 仿射参考实现（**仅供测试**，不是生产路径）
// ---------------------------------------------------------------------------

/// 仿射点加参考实现：直白的教科书公式 + 全部特判分支。
///
/// 保留它是为了让两套完全独立的实现在测试里互相印证——
/// 射影完备公式一旦抄错，与它的比对会立刻失败。
/// 因为它含数据相关分支，**不可**用于生产。
#[cfg(test)]
fn affine_add_reference(p: &AffinePoint, q: &AffinePoint) -> AffinePoint {
    if p.infinity {
        return *q;
    }
    if q.infinity {
        return *p;
    }
    if p.x == q.x {
        // 同 x：要么同点（倍点），要么 y 互为相反数（结果为 O）
        if p.y == q.y && !fe_is_zero(&p.y) {
            return affine_double_reference(p);
        }
        return AffinePoint::INFINITY;
    }
    let lambda = fe_mul(&fe_sub(&q.y, &p.y), &fe_inv(&fe_sub(&q.x, &p.x)));
    let x3 = fe_sub(&fe_sub(&fe_sqr(&lambda), &p.x), &q.x);
    let y3 = fe_sub(&fe_mul(&lambda, &fe_sub(&p.x, &x3)), &p.y);
    AffinePoint::new(x3, y3)
}

/// 仿射点倍参考实现。利用 `a ≡ -3`：`3x² + a = 3(x² - 1)`。
#[cfg(test)]
fn affine_double_reference(p: &AffinePoint) -> AffinePoint {
    if p.infinity || fe_is_zero(&p.y) {
        return AffinePoint::INFINITY;
    }
    let num = fe_mul(&THREE_MONT, &fe_sub(&fe_sqr(&p.x), &ONE_MONT));
    let lambda = fe_mul(&num, &fe_inv(&fe_add(&p.y, &p.y)));
    let x3 = fe_sub(&fe_sqr(&lambda), &fe_add(&p.x, &p.x));
    let y3 = fe_sub(&fe_mul(&lambda, &fe_sub(&p.x, &x3)), &p.y);
    AffinePoint::new(x3, y3)
}

// ===========================================================================
// 点 ←→ 字节串，以及 SM3 相关的协议级工具
// ===========================================================================

/// 默认用户标识（GB/T 32918.2 推荐的缺省可辨别标识）。
pub const DEFAULT_ID: &[u8] = b"1234567812345678";

/// 用系统 CSPRNG 填充 `buf`。
///
/// 单独暴露出来，供 `protocol`、`keymgmt` 生成 IV / 会话密钥使用，
/// 避免各 crate 各自引入随机数依赖。
pub fn fill_random(buf: &mut [u8]) {
    getrandom::getrandom(buf).expect("系统随机数源不可用");
}

/// 由未压缩点字节串构造内部点（Montgomery 形式）。
///
/// 只做**编码合法性**检查：前缀必须为 `0x04`，`X`、`Y` 必须 `< p`；
/// **不检查曲线方程**，调用方需要时应另外调用 [`is_on_curve`]。
fn point_from_bytes(bytes: &[u8; 65]) -> Option<AffinePoint> {
    if bytes[0] != 0x04 {
        return None;
    }
    let mut xb = [0u8; 32];
    let mut yb = [0u8; 32];
    xb.copy_from_slice(&bytes[1..33]);
    yb.copy_from_slice(&bytes[33..65]);
    let (x_plain, y_plain) = (fe_from_be(&xb), fe_from_be(&yb));
    if !lt_p(&x_plain) || !lt_p(&y_plain) {
        return None; // 非法的域元素编码
    }
    Some(AffinePoint::new(to_mont(&x_plain), to_mont(&y_plain)))
}

/// 内部点 → 未压缩公钥字节串。
fn public_key_from_point(p: &AffinePoint) -> PublicKey {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&fe_to_be(&from_mont(&p.x)));
    out[33..65].copy_from_slice(&fe_to_be(&from_mont(&p.y)));
    PublicKey(out)
}

/// 计算 `ZA = SM3(ENTL ‖ ID ‖ a ‖ b ‖ Gx ‖ Gy ‖ Px ‖ Py)`（GB/T 32918.2 5.5）。
///
/// `ENTL` 为 `ID` 的**比特长度**，占 2 字节大端。
fn compute_za(pk: &PublicKey, id: &[u8]) -> [u8; 32] {
    let entl = ((id.len() as u16).wrapping_mul(8)).to_be_bytes();
    let mut buf = Vec::with_capacity(2 + id.len() + 32 * 6);
    buf.extend_from_slice(&entl);
    buf.extend_from_slice(id);
    buf.extend_from_slice(&fe_to_be(&A));
    buf.extend_from_slice(&fe_to_be(&B));
    buf.extend_from_slice(&fe_to_be(&GX));
    buf.extend_from_slice(&fe_to_be(&GY));
    buf.extend_from_slice(&pk.0[1..33]);
    buf.extend_from_slice(&pk.0[33..65]);
    sm3::digest(&buf)
}

/// SM3-KDF（GB/T 32918.4 5.4.3）：`Z → klen` 字节。
///
/// 计数器 `ct` 从 1 开始，按 `SM3(Z ‖ ct)` 逐块拼接。
/// 返回 `None` 表示派生结果**全零**——标准要求此时报错或重选随机数，
/// 不能拿全零密钥继续。
pub fn kdf(z: &[u8], klen: usize) -> Option<Vec<u8>> {
    if klen == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(klen);
    let mut ct: u32 = 1;
    while out.len() < klen {
        let mut buf = Vec::with_capacity(z.len() + 4);
        buf.extend_from_slice(z);
        buf.extend_from_slice(&ct.to_be_bytes());
        let h = sm3::digest(&buf);
        let take = (klen - out.len()).min(32);
        out.extend_from_slice(&h[..take]);
        ct = ct.wrapping_add(1);
    }
    if out.iter().all(|&b| b == 0) {
        return None; // 派生结果全零：标准要求报错或重选随机数
    }
    Some(out)
}

/// `x̄ = 2^w + (x mod 2^w)`，`w = 127`（GB/T 32918.3 5.2 的密钥协商预处理）。
fn x_bar(x: &Fe) -> Fe {
    let mut r = *x;
    r[1] &= 0x7fff_ffff_ffff_ffff; // 保留低 127 位
    r[2] = 0;
    r[3] = 0;
    r[1] |= 0x8000_0000_0000_0000; // 加上 2^127
    r
}

// ===========================================================================
// 公开 API
// ===========================================================================

/// SM2 私钥（32 字节标量，自动清零）
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PrivateKey(pub [u8; 32]);

/// SM2 公钥（未压缩点：04 || X || Y，65 字节）
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey(pub [u8; 65]);

/// 签名（R || S，64 字节）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signature(pub [u8; 64]);

/// Validated private-key reference with matching public data prepared once.
/// The immutable borrow prevents mutation of the private bytes while this lives.
/// Only public coordinates are cached; no private scalar or nonce is copied.
pub struct PreparedPrivateKey<'a> {
    private: &'a PrivateKey,
    public: PublicKey,
    point: AffinePoint,
}

impl<'a> PreparedPrivateKey<'a> {
    /// Includes one fixed-base multiplication; account for it as setup cost.
    pub fn new(private: &'a PrivateKey) -> Option<Self> {
        let mut d = fe_from_be(&private.0);
        if !scalar_in_range(&d) {
            d.zeroize();
            return None;
        }
        let point = scalar_mul_base(&d);
        d.zeroize();
        Some(Self { private, public: public_key_from_point(&point), point })
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Reuses the validated matching public key, but recomputes ZA and fresh k.
    pub fn sign(&self, msg: &[u8]) -> Signature {
        sign_with_pk(self.private, &self.public, msg)
    }
}

/// 生成密钥对。RNG 由调用方注入（便于测试固定向量）。
///
/// 私钥 `d` 用拒绝采样保证落在 `[1, n-2]`（GB/T 32918.1 的取值域要求）；
/// 越界概率约 `2^-32`，实际几乎不会重试。
pub fn keygen(rng: &mut dyn FnMut(&mut [u8])) -> (PrivateKey, PublicKey) {
    loop {
        let mut buf = [0u8; 32];
        rng(&mut buf);
        let d = fe_from_be(&buf);
        if !scalar_in_range(&d) {
            buf.zeroize();
            continue;
        }
        let sk = PrivateKey(buf);
        let pk = pubkey_of(&sk);
        return (sk, pk);
    }
}

/// 由私钥推导公钥（未压缩格式 `04 || X || Y`）。
///
/// 这是密钥生成、密钥协商和签名共用的基础操作，也是单元测试直接验证
/// 标量乘正确性的入口（见 GB/T 32918.5 附录 A 向量测试）。
///
/// 契约：`sk` 必须已经是合法私钥（`keygen` 已保证）。若传入越界值，
/// 结果不是合法公钥，调用方可用 [`validate_public_key`] 兜底检查。
pub fn pubkey_of(sk: &PrivateKey) -> PublicKey {
    let mut d = fe_from_be(&sk.0);
    let point = scalar_mul_base(&d);
    d.zeroize();
    public_key_from_point(&point)
}

/// 校验公钥字节串是否为合法的未压缩曲线点。
///
/// 检查项：前缀必须为 `0x04`；`X`、`Y` 必须是合法域元素（即 `< p`）；
/// 点必须满足曲线方程。公钥合法性校验是抗**小子群/无效曲线攻击**的第一道闸门，
/// 密钥协商与验签入口都应先过这里。
pub fn validate_public_key(pk: &PublicKey) -> bool {
    match point_from_bytes(&pk.0) {
        Some(p) => is_on_curve(&p),
        None => false,
    }
}

/// 校验 32 字节大端标量 `s` 是否落在签名值的合法区间 `[1, n-1]`。
///
/// GB/T 32918.2 验签必须先用它挡住 `r == 0`、`s == 0` 以及 `>= n` 的退化输入，
/// 否则存在可伪造性。协议层解析任何**外部传入**的标量时也应先过这里。
pub fn is_valid_signature_scalar(s: &[u8; 32]) -> bool {
    let v = fe_from_be(s);
    !fe_is_zero(&v) && cmp_scalar(&v, &N) == Ordering::Less
}

/// SM2 签名（GB/T 32918.2），`k` 由系统 CSPRNG 生成。
///
/// 需要可复现的固定 `k`（例如跑官方向量、复现问题）时用 [`sign_with_k`]。
///
/// 性能提示：ZA 需要签名者公钥，而 `PrivateKey` 不携带公钥，因此本函数每次
/// 都会额外做一次 `[d]G`，耗时约为「一次标量乘 × 2」。调用方若已持有公钥
/// （如握手 / 协商 / 批量签名路径），请改用 [`sign_with_pk`] 直接传入，
/// 省下这次冗余标量乘。
pub fn sign(sk: &PrivateKey, msg: &[u8]) -> Signature {
    let pk = pubkey_of(sk);
    sign_with_pk(sk, &pk, msg)
}

/// 与 [`sign`] 相同，但由调用方提供**已经算好**的公钥 `pk`。
///
/// 契约：`pk` 必须与 `sk` 对应（即 `pk == pubkey_of(sk)`）。ZA 由 `pk` 派生，
/// 若传入不匹配的 `pk`，产出的签名在 `pk` 下验证会失败（这是一处调用方错误，
/// 而非静默降级）。
///
/// 动机：`PrivateKey` 不携带公钥，[`sign`] 每次都要重算一次 `[d]G`。对已经
/// 握有公钥的调用方（链路握手、密钥协商、批量签名），本函数把签名耗时压回
/// 约「一次标量乘」，即省掉一半左右。
pub fn sign_with_pk(sk: &PrivateKey, pk: &PublicKey, msg: &[u8]) -> Signature {
    loop {
        let mut kb = [0u8; 32];
        fill_random(&mut kb);
        let k = fe_from_be(&kb);
        if let Some(sig) = sign_inner(sk, pk, msg, &k) {
            return sig;
        }
    }
}

/// 与 [`sign`] 相同，但使用调用方给定的 `k`（大端 32 字节）。
///
/// ⚠️ `k` 必须保密且**一次性**：同一私钥下重复使用同一个 `k` 会直接泄漏私钥。
/// 正式代码请用 [`sign`]，本函数只用于跑官方向量与复现问题。
///
/// 返回 `None` 表示 `k` 越界，或出现 `r == 0` / `r + k == n` / `s == 0`
/// 的退化情况，此时调用方应换一个 `k` 重试。
pub fn sign_with_k(sk: &PrivateKey, msg: &[u8], k: &[u8; 32]) -> Option<Signature> {
    let pk = pubkey_of(sk);
    sign_inner(sk, &pk, msg, &fe_from_be(k))
}

/// 签名核心：私钥 + 公钥 + 固定 `k`。
fn sign_inner(sk: &PrivateKey, pk: &PublicKey, msg: &[u8], k: &Fe) -> Option<Signature> {
    if !scalar_in_range(k) {
        return None;
    }
    let mut d = fe_from_be(&sk.0);
    let result = sign_with_scalar(&d, pk, msg, k);
    d.zeroize();
    result
}

fn sign_with_scalar(d: &Fe, pk: &PublicKey, msg: &[u8], k: &Fe) -> Option<Signature> {
    // e = SM3(ZA ‖ M)
    let za = compute_za(pk, DEFAULT_ID);
    let mut em = Vec::with_capacity(32 + msg.len());
    em.extend_from_slice(&za);
    em.extend_from_slice(msg);
    let e = reduce_256(&fe_from_be(&sm3::digest(&em)), &N);

    // r = (e + x1) mod n，其中 (x1, y1) = [k]G
    let kg = scalar_mul_base(k);
    if kg.infinity {
        return None;
    }
    // 注意 p > n：点坐标恒 < p，参与模 n 运算前必须先约减
    let x1 = reduce_256(&from_mont(&kg.x), &N);
    let r = n_add(&e, &x1);
    if fe_is_zero(&r) || fe_is_zero(&n_add(&r, k)) {
        return None;
    }

    // s = (1 + d)^{-1} · (k - r·d) mod n
    let one_plus_d = n_add(&ONE_PLAIN, d);
    if fe_is_zero(&one_plus_d) {
        return None;
    }
    let s = n_mul(&n_inv(&one_plus_d), &n_sub(k, &n_mul(&r, d)));
    if fe_is_zero(&s) {
        return None;
    }

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&fe_to_be(&r));
    out[32..].copy_from_slice(&fe_to_be(&s));
    Some(Signature(out))
}

/// SM2 验签（GB/T 32918.2）。
///
/// 入口先做公钥合法性校验（抗无效曲线攻击），最后一步用
/// `subtle::ConstantTimeEq` 常数时间比较，避免比较过程泄漏信息。
pub fn verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
    // 1. 公钥必须落在曲线上
    let Some(p) = point_from_bytes(&pk.0) else {
        return false;
    };
    if !is_on_curve(&p) {
        return false;
    }

    // 2. r, s ∈ [1, n-1]
    let mut rb = [0u8; 32];
    let mut sb = [0u8; 32];
    rb.copy_from_slice(&sig.0[..32]);
    sb.copy_from_slice(&sig.0[32..]);
    if !is_valid_signature_scalar(&rb) || !is_valid_signature_scalar(&sb) {
        return false;
    }
    let r = fe_from_be(&rb);
    let s = fe_from_be(&sb);

    // 3. e = SM3(ZA ‖ M)
    let za = compute_za(pk, DEFAULT_ID);
    let mut em = Vec::with_capacity(32 + msg.len());
    em.extend_from_slice(&za);
    em.extend_from_slice(msg);
    let e = reduce_256(&fe_from_be(&sm3::digest(&em)), &N);

    // 4. t = (r + s) mod n；t == 0 直接失败
    let t = n_add(&r, &s);
    if fe_is_zero(&t) {
        return false;
    }

    // 5. (x1', y1') = [s]G + [t]P
    let sum = verify_mul(&s, &t, &p);
    if sum.infinity {
        return false;
    }

    // 6. R = (e + x1') mod n，常数时间比较 R == r
    let rr = n_add(&e, &reduce_256(&from_mont(&sum.x), &N));
    bool::from(fe_to_be(&rr).as_slice().ct_eq(rb.as_slice()))
}

/// SM2 密钥协商（GB/T 32918.3）：双方各自贡献静态与临时密钥对，
/// 输出长度为 `kdf_len` 的共享会话密钥。
///
/// 返回 `None` 表示对端公钥非法（前缀 / 域元素 / 曲线方程任一不通过）、
/// 协商结果落在无穷远点，或 KDF 输出全零。
///
/// 安全要点：
///   - 入口对**两个对端公钥**都做合法性校验，挡住无效曲线攻击；
///   - `Z_A ‖ Z_B` 中发起方恒在前，两侧都不能按「自己在前」拼接——
///     这是实现时最容易写错、且只有双向联调才会暴露的一处。
pub fn key_exchange(
    our_static: &PrivateKey,
    our_ephemeral: &PrivateKey,
    peer_static: &PublicKey,
    peer_ephemeral: &PublicKey,
    we_are_initiator: bool,
    kdf_len: usize,
) -> Option<Vec<u8>> {
    key_exchange_inner(our_static, our_ephemeral, None, peer_static, peer_ephemeral,
        we_are_initiator, kdf_len)
}

/// Full SM2 exchange with our matching static/ephemeral public data prepared.
/// Peer keys are still parsed and curve-validated on every call. Ephemeral keys
/// must retain their normal fresh-per-session lifecycle; setup is not free.
pub fn key_exchange_prepared(
    our_static: &PreparedPrivateKey<'_>,
    our_ephemeral: &PreparedPrivateKey<'_>,
    peer_static: &PublicKey,
    peer_ephemeral: &PublicKey,
    we_are_initiator: bool,
    kdf_len: usize,
) -> Option<Vec<u8>> {
    key_exchange_inner(our_static.private, our_ephemeral.private,
        Some((&our_static.public, &our_ephemeral.point)), peer_static, peer_ephemeral,
        we_are_initiator, kdf_len)
}

fn key_exchange_inner(
    our_static: &PrivateKey,
    our_ephemeral: &PrivateKey,
    prepared: Option<(&PublicKey, &AffinePoint)>,
    peer_static: &PublicKey,
    peer_ephemeral: &PublicKey,
    we_are_initiator: bool,
    kdf_len: usize,
) -> Option<Vec<u8>> {
    // 对端两个公钥都必须合法
    let peer_s = point_from_bytes(&peer_static.0)?;
    let peer_e = point_from_bytes(&peer_ephemeral.0)?;
    if !is_on_curve(&peer_s) || !is_on_curve(&peer_e) {
        return None;
    }

    let mut d = fe_from_be(&our_static.0);
    let mut r = fe_from_be(&our_ephemeral.0);
    // This branch selects a public API mode, never a secret scalar bit.
    let (self_eph_point, self_pub) = match prepared {
        Some((public, point)) => (*point, public.clone()),
        None => (scalar_mul_base(&r), pubkey_of(our_static)),
    };

    // t = (d + x̄(R_self) · r) mod n
    let x_self = x_bar(&from_mont(&self_eph_point.x));
    let mut t = n_add(&reduce_256(&d, &N), &n_mul(&x_self, &reduce_256(&r, &N)));

    // U = [t] · (P_peer + x̄(R_peer) · R_peer)
    let x_peer = x_bar(&from_mont(&peer_e.x));
    let peer_product = scalar_mul_projective(&x_peer, &ProjectivePoint::from_affine(&peer_e));
    let inner = projective_add(&ProjectivePoint::from_affine(&peer_s), &peer_product);
    let u = scalar_mul_projective(&t, &inner).to_affine();

    let mut result = None;
    if !u.infinity {
        // KDF(x_U ‖ y_U ‖ Z_A ‖ Z_B)，发起方恒在前
        let z_self = compute_za(&self_pub, DEFAULT_ID);
        let z_peer = compute_za(peer_static, DEFAULT_ID);
        let (za, zb) = if we_are_initiator {
            (z_self, z_peer)
        } else {
            (z_peer, z_self)
        };
        let mut z = Vec::with_capacity(128);
        z.extend_from_slice(&fe_to_be(&from_mont(&u.x)));
        z.extend_from_slice(&fe_to_be(&from_mont(&u.y)));
        z.extend_from_slice(&za);
        z.extend_from_slice(&zb);
        result = kdf(&z, kdf_len);
    }

    d.zeroize();
    r.zeroize();
    t.zeroize();
    result
}

/// SM2 公钥加密（GB/T 32918.4），`k` 由系统 CSPRNG 生成。
///
/// 输出格式 **`C1 ‖ C3 ‖ C2`**（本工程约定，与 GB/T 32918.1 允许的两种顺序之一一致）：
///   - `C1 = 04 ‖ X1 ‖ Y1`，65 字节未压缩点；
///   - `C3` 32 字节杂凑；
///   - `C2` 与明文等长。
///
/// 公钥非法时直接 panic——传错参数属于调用方的编程错误；
/// 协议层处理外部输入时应先用 [`validate_public_key`] 校验并自行返回错误。
pub fn encrypt(pk: &PublicKey, plaintext: &[u8]) -> Vec<u8> {
    assert!(
        validate_public_key(pk),
        "SM2 加密：公钥未通过合法性校验（前缀 / 域元素 / 曲线方程）"
    );
    loop {
        let mut kb = [0u8; 32];
        fill_random(&mut kb);
        let k = fe_from_be(&kb);
        if let Some(ct) = encrypt_inner(pk, plaintext, &k) {
            return ct;
        }
    }
}

/// 与 [`encrypt`] 相同，但使用调用方给定的 `k`（大端 32 字节），便于跑向量。
///
/// ⚠️ `k` 必须保密且一次性。返回 `None` 表示 `k` 越界、公钥非法或 KDF 输出全零。
pub fn encrypt_with_k(pk: &PublicKey, plaintext: &[u8], k: &[u8; 32]) -> Option<Vec<u8>> {
    encrypt_inner(pk, plaintext, &fe_from_be(k))
}

fn encrypt_inner(pk: &PublicKey, plaintext: &[u8], k: &Fe) -> Option<Vec<u8>> {
    if !scalar_in_range(k) {
        return None;
    }
    let p = point_from_bytes(&pk.0)?;
    if !is_on_curve(&p) {
        return None;
    }

    // C1 = [k]G；(x2, y2) = [k]P
    let c1 = scalar_mul_base(k);
    if c1.infinity {
        return None;
    }
    let xy = scalar_mul(k, &p);
    if xy.infinity {
        return None;
    }
    let x2 = fe_to_be(&from_mont(&xy.x));
    let y2 = fe_to_be(&from_mont(&xy.y));

    // t = KDF(x2 ‖ y2, klen)，C2 = M ⊕ t
    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2);
    z.extend_from_slice(&y2);
    let t = kdf(&z, plaintext.len())?;
    let c2: Vec<u8> = plaintext.iter().zip(t.iter()).map(|(m, k)| m ^ k).collect();

    // C3 = SM3(x2 ‖ M ‖ y2)
    let mut h = Vec::with_capacity(64 + plaintext.len());
    h.extend_from_slice(&x2);
    h.extend_from_slice(plaintext);
    h.extend_from_slice(&y2);
    let c3 = sm3::digest(&h);

    let mut out = Vec::with_capacity(65 + 32 + c2.len());
    out.extend_from_slice(&public_key_from_point(&c1).0);
    out.extend_from_slice(&c3);
    out.extend_from_slice(&c2);
    Some(out)
}

/// SM2 私钥解密，配合 [`encrypt`] 的 `C1 ‖ C3 ‖ C2` 格式。
///
/// 以下任一情况返回 `None`：长度不足、`C1` 前缀或域元素非法、
/// `C1` 不在曲线上、`[d]C1` 落在无穷远点、KDF 输出全零、`C3` 杂凑不匹配。
pub fn decrypt(sk: &PrivateKey, ciphertext: &[u8]) -> Option<Vec<u8>> {
    const C1_LEN: usize = 65;
    const C3_LEN: usize = 32;
    if ciphertext.len() < C1_LEN + C3_LEN {
        return None;
    }
    let c1_bytes: [u8; C1_LEN] = ciphertext[..C1_LEN].try_into().ok()?;
    let c1 = point_from_bytes(&c1_bytes)?;
    if !is_on_curve(&c1) {
        return None;
    }
    let c3 = &ciphertext[C1_LEN..C1_LEN + C3_LEN];
    let c2 = &ciphertext[C1_LEN + C3_LEN..];

    let mut d = fe_from_be(&sk.0);
    let xy = scalar_mul(&d, &c1);
    d.zeroize();
    if xy.infinity {
        return None;
    }
    let x2 = fe_to_be(&from_mont(&xy.x));
    let y2 = fe_to_be(&from_mont(&xy.y));

    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2);
    z.extend_from_slice(&y2);
    let t = kdf(&z, c2.len())?;
    let m: Vec<u8> = c2.iter().zip(t.iter()).map(|(c, k)| c ^ k).collect();

    let mut h = Vec::with_capacity(64 + m.len());
    h.extend_from_slice(&x2);
    h.extend_from_slice(&m);
    h.extend_from_slice(&y2);
    let u = sm3::digest(&h);
    if !bool::from(u.as_slice().ct_eq(c3)) {
        return None;
    }
    Some(m)
}

// ===========================================================================
// 测试
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_base_windows_match_ladder_at_carry_boundaries() {
        let g = base_point();
        let mut scalars = vec![[0; 4], [16, 0, 0, 0], [17, 0, 0, 0],
            [31, 0, 0, 0], [32, 0, 0, 0], [u64::MAX; 4], N];
        for bit in [1, 4, 5, 59, 60, 63, 64, 65, 127, 128, 191, 192, 255] {
            let mut scalar = [0; 4];
            scalar[bit / 64] = 1u64 << (bit % 64);
            scalars.push(scalar);
            scalars.push(sub_raw(&scalar, &ONE_PLAIN).0);
            let mut plus_one = scalar;
            plus_one[0] |= 1;
            scalars.push(plus_one);
        }
        for scalar in scalars {
            let actual = scalar_mul_base(&scalar);
            let expected = scalar_mul_ladder_reference(&scalar, &g);
            assert_eq!(actual.infinity, expected.infinity);
            assert_eq!(actual.x, expected.x);
            assert_eq!(actual.y, expected.y);
        }
        assert_eq!(BASE_PRECOMPUTATION_BYTES, 52 * 17 * 96);
    }

    #[test]
    fn prepared_keys_preserve_signing_and_exchange() {
        let mut rng = test_rng(0x5052_4550_4152_4544);
        let (a, pa) = keygen(&mut rng);
        let (b, pb) = keygen(&mut rng);
        let (ea, pea) = keygen(&mut rng);
        let (eb, peb) = keygen(&mut rng);
        let prepared_a = PreparedPrivateKey::new(&a).unwrap();
        let prepared_b = PreparedPrivateKey::new(&b).unwrap();
        let prepared_ea = PreparedPrivateKey::new(&ea).unwrap();
        let prepared_eb = PreparedPrivateKey::new(&eb).unwrap();
        assert_eq!(prepared_a.public_key(), &pa);
        assert_eq!(prepared_ea.public_key(), &pea);
        let sig = prepared_a.sign(b"prepared signing");
        assert!(verify(&pa, b"prepared signing", &sig));
        assert!(!verify(&pa, b"tampered", &sig));
        for len in [0, 16, 32, 64] {
            let expected = key_exchange(&a, &ea, &pb, &peb, true, len);
            assert_eq!(key_exchange_prepared(&prepared_a, &prepared_ea, &pb, &peb, true, len), expected);
            assert_eq!(key_exchange_prepared(&prepared_b, &prepared_eb, &pa, &pea, false, len), expected);
        }
        let mut invalid = pb.clone();
        invalid.0[0] = 0;
        assert!(key_exchange_prepared(&prepared_a, &prepared_ea, &invalid, &peb, true, 32).is_none());
        assert!(key_exchange_prepared(&prepared_a, &prepared_ea, &pb, &invalid, true, 32).is_none());
        for bytes in [[0; 32], fe_to_be(&sub_raw(&N, &ONE_PLAIN).0), fe_to_be(&N)] {
            let invalid = PrivateKey(bytes);
            assert!(PreparedPrivateKey::new(&invalid).is_none());
        }
    }

    #[test]
    fn homogeneous_double_matches_complete_add() {
        let g = base_point();
        let mut rng = test_rng(0x444f_5542_4c45);
        let mut points = vec![AffinePoint::INFINITY, g];
        for _ in 0..24 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            points.push(scalar_mul_ladder_reference(&fe_from_be(&bytes), &g));
        }
        // Include non-unit projective scale and independently generated points.
        for p in points {
            for scale in [ONE_MONT, to_mont(&[7, 0, 0, 0])] {
                let q = ProjectivePoint::from_affine(&p);
                let q = ProjectivePoint {
                    x: fe_mul(&q.x, &scale),
                    y: fe_mul(&q.y, &scale),
                    z: fe_mul(&q.z, &scale),
                };
                let actual = projective_double(&q).to_affine();
                let expected = projective_add(&q, &q).to_affine();
                assert_eq!(actual.infinity, expected.infinity);
                assert_eq!(actual.x, expected.x);
                assert_eq!(actual.y, expected.y);
            }
        }
    }

    #[test]
    #[ignore = "paired doubling timing probe; --ignored --nocapture"]
    fn homogeneous_double_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let p = ProjectivePoint::from_affine(&base_point());
        let run = |specialized: bool| {
            let start = Instant::now();
            for _ in 0..128 {
                let mut q = black_box(p);
                if specialized {
                    for _ in 0..256 { q = projective_double(black_box(&q)); }
                } else {
                    for _ in 0..256 { q = projective_add(black_box(&q), black_box(&q)); }
                }
                black_box(q);
            }
            start.elapsed().as_nanos()
        };
        run(false);
        run(true);
        for pair in 0..12 {
            let (specialized, reference) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let reference = run(false);
                (run(true), reference)
            };
            println!("pair={pair} specialized_ns={specialized} reference_ns={reference} ratio={:.6}",
                specialized as f64 / reference as f64);
        }
    }

    #[test]
    fn precomputed_base_and_joint_verify_match_reference() {
        let g = base_point();
        let p = scalar_mul_ladder_reference(&[17, 0, 0, 0], &g);
        let mut values = vec![[0; 4], ONE_PLAIN, N, sub_raw(&N, &ONE_PLAIN).0, [u64::MAX; 4]];
        let mut rng = test_rng(0x4241_5345_4a4f_494e);
        for _ in 0..20 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            values.push(fe_from_be(&bytes));
        }
        let check = |a: AffinePoint, b: AffinePoint| {
            assert_eq!(a.infinity, b.infinity);
            assert_eq!(a.x, b.x);
            assert_eq!(a.y, b.y);
        };
        for (i, s) in values.iter().enumerate() {
            let t = &values[(i + 1) % values.len()];
            check(scalar_mul_base(s), scalar_mul_ladder_reference(s, &g));
            for q in [g, p, AffinePoint::INFINITY] {
                check(verify_mul(s, t, &q), point_add(&scalar_mul_ladder_reference(s, &g), &scalar_mul_ladder_reference(t, &q)));
            }
        }
    }

    #[test]
    fn fixed_window_matches_ladder() {
        let mut rng = test_rng(0x5749_4e44_4f57);
        let mut scalars = vec![[0; 4], ONE_PLAIN, N, sub_raw(&N, &ONE_PLAIN).0, [u64::MAX; 4]];
        for _ in 0..20 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            scalars.push(fe_from_be(&bytes));
        }
        let g = base_point();
        let other = scalar_mul_ladder_reference(&[17, 0, 0, 0], &g);
        for p in [g, other, AffinePoint::INFINITY] {
            for k in &scalars {
                let actual = scalar_mul(k, &p);
                let expected = scalar_mul_ladder_reference(k, &p);
                assert_eq!(actual.infinity, expected.infinity);
                assert_eq!(actual.x, expected.x);
                assert_eq!(actual.y, expected.y);
            }
        }
    }

    #[test]
    fn scalar_montgomery_matches_binary_division() {
        assert_eq!(N[0].wrapping_mul(N_MONT_INV), u64::MAX);
        let mut r_squared = [0u64; 8];
        r_squared[4..].copy_from_slice(&N_ONE_MONT);
        assert_eq!(reduce_wide(&r_squared, &N), N_R2);
        assert_eq!(mont_mul_mod(&N_ONE_MONT, &ONE_PLAIN, &N, N_MONT_INV), ONE_PLAIN);
        let mut rng = test_rng(0x5343_414c_4152);
        let mut values = vec![[0; 4], ONE_PLAIN, sub_raw(&N, &ONE_PLAIN).0];
        for _ in 0..128 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            let raw = fe_from_be(&bytes);
            let mut wide = [0; 8];
            wide[..4].copy_from_slice(&raw);
            assert_eq!(reduce_256(&raw, &N), reduce_wide(&wide, &N));
            values.push(reduce_256(&raw, &N));
        }
        for a in &values {
            for b in &values {
                assert_eq!(n_mul(a, b), mul_mod(a, b, &N));
            }
        }
        for a in values.iter().take(12) {
            assert_eq!(n_inv(a), pow_mod(a, &N_MINUS_2, &N));
            if *a != [0; 4] {
                assert_eq!(n_mul(a, &n_inv(a)), ONE_PLAIN);
            }
        }
        for m in [&N, &P] {
            for raw in [[0; 4], *m, sub_raw(m, &ONE_PLAIN).0, [u64::MAX; 4]] {
                let mut wide = [0; 8];
                wide[..4].copy_from_slice(&raw);
                assert_eq!(reduce_256(&raw, m), reduce_wide(&wide, m));
            }
        }
    }

    #[test]
    fn sparse_montgomery_matches_reference() {
        let mut rng = test_rng(0x5350_4152_5345);
        let mut values = vec![[0; 4], ONE_PLAIN, ONE_MONT,
            sub_raw(&P, &ONE_PLAIN).0, sub_raw(&P, &[2, 0, 0, 0]).0];
        for _ in 0..128 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            values.push(reduce_256(&fe_from_be(&bytes), &P));
        }
        for a in &values {
            for b in &values {
                let result = mont_mul_p_sparse(a, b);
                assert_eq!(result, mont_mul(a, b));
                assert_eq!(from_mont(&result), mul_mod(&from_mont(a), &from_mont(b), &P));
            }
        }
    }

    #[test]
    fn symmetric_square_matches_reference() {
        let mut rng = test_rng(0x5351_5541_5245);
        let mut values = vec![[0; 4], ONE_PLAIN, [u64::MAX; 4], P,
            sub_raw(&P, &ONE_PLAIN).0];
        for bit in 0..256 {
            let mut value = [0; 4];
            value[bit / 64] = 1 << (bit % 64);
            values.push(value);
        }
        for _ in 0..4096 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            values.push(fe_from_be(&bytes));
        }
        for value in values {
            assert_eq!(square_wide_symmetric(&value), mul_wide(&value, &value));
            let value = reduce_256(&value, &P);
            let result = mont_square_symmetric(&value);
            assert_eq!(result, mont_mul(&value, &value));
            assert_eq!(from_mont(&result), mul_mod(&from_mont(&value), &from_mont(&value), &P));
        }
    }

    #[test]
    fn inversion_chain_matches_window_and_binary() {
        let mut rng = test_rng(0x494e_5643_4841_494e);
        for index in 0..1024 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            let a = match index {
                0 => [0; 4], 1 => ONE_MONT,
                2 => sub_raw(&P, &ONE_PLAIN).0,
                _ => reduce_256(&fe_from_be(&bytes), &P),
            };
            let result = fe_inv_chain(&a);
            assert_eq!(result, fe_inv(&a));
            assert_eq!(result, fe_inv_window(&a));
            assert_eq!(result, fe_inv_legacy(&a));
            if a != [0; 4] { assert_eq!(fe_mul(&a, &result), ONE_MONT); }
        }
    }

    #[test]
    fn inversion_chain_public_regression() {
        let vectors = || {
            vector_sign();
            vector_encrypt();
            vector_key_exchange();
            complete_formula_handles_all_exceptional_inputs();
            signed_base_windows_match_ladder_at_carry_boundaries();
            prepared_keys_preserve_signing_and_exchange();
            verify_rejects_forgery_and_degenerate_input();
            decrypt_rejects_tampered_ciphertext();
            key_exchange_rejects_invalid_peer_key();
        };
        // 生产默认（加法链）
        vectors();
        // 窗口参考实现
        with_inversion_window_ref(true, vectors);
        assert!(!INVERSION_WINDOW_REF.with(|flag| flag.get()));
    }

    #[test]
    fn field_backends_preserve_public_api_vectors() {
        for mode in 0..4 {
            with_field_backend(mode, || {
                vector_sign();
                vector_encrypt();
                vector_key_exchange();
                complete_formula_handles_all_exceptional_inputs();
                signed_base_windows_match_ladder_at_carry_boundaries();
                prepared_keys_preserve_signing_and_exchange();
                verify_rejects_forgery_and_degenerate_input();
                decrypt_rejects_tampered_ciphertext();
                key_exchange_rejects_invalid_peer_key();
                field_arithmetic_properties();
            });
        }
    }

    #[test]
    #[ignore = "paired public API field-backend comparison"]
    fn field_backend_api_timing_probe() {
        use std::{hint::black_box, time::Instant};
        let mut rng = test_rng(0x4649_454c_4441_4242);
        let (a, pa) = keygen(&mut rng);
        let (_, pb) = keygen(&mut rng);
        let (ea, _) = keygen(&mut rng);
        let (_, peb) = keygen(&mut rng);
        let nonce = fe_to_be(&[7, 0, 0, 0]);
        let message = [0x42; 32];
        let sig = sign_with_k(&a, &message, &nonce).unwrap();
        for operation in ["pubkey", "sign_fixed_nonce", "verify", "key_exchange"] {
            let run = |mode| with_field_backend(mode, || {
                let start = Instant::now();
                for _ in 0..128 {
                    match operation {
                        "pubkey" => { black_box(pubkey_of(black_box(&a))); }
                        "sign_fixed_nonce" => { black_box(sign_with_k(black_box(&a), &message, &nonce)); }
                        "verify" => { black_box(verify(black_box(&pa), &message, &sig)); }
                        _ => { black_box(key_exchange(black_box(&a), &ea, &pb, &peb, true, 32)); }
                    }
                }
                start.elapsed().as_nanos() as f64 / 128.0
            });
            run(0);
            for candidate in 1..4 {
                run(candidate);
                for pair in 0..6 {
                    let order = if pair % 2 == 0 { [0, candidate, candidate, 0] } else { [candidate, 0, 0, candidate] };
                    let mut totals = [0.0; 2];
                    let samples = order.map(|mode| {
                        let ns = run(mode);
                        totals[usize::from(mode != 0)] += ns / 2.0;
                        ns
                    });
                    println!("operation={operation} candidate={candidate} pair={pair} samples_ns={samples:?} baseline_ns={:.3} candidate_ns={:.3} ratio={:.6}", totals[0], totals[1], totals[1]/totals[0]);
                }
            }
        }
    }

    #[test]
    #[ignore = "paired end-to-end inversion A/B, fixed nonce signing"]
    fn inversion_chain_api_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        #[cfg(windows)]
        unsafe {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetCurrentProcess() -> *mut std::ffi::c_void;
                fn GetProcessAffinityMask(handle: *mut std::ffi::c_void,
                    process: *mut usize, system: *mut usize) -> i32;
            }
            let (mut process, mut system) = (0usize, 0usize);
            assert_ne!(GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system), 0);
            println!("actual_test_process_affinity={process:#x} system_affinity={system:#x}");
            assert_eq!(process.count_ones(), 1, "run the probe with single-core affinity");
        }
        let mut rng = test_rng(0x4150_495f_5452_4941);
        let (a, pa) = keygen(&mut rng);
        let (b, pb) = keygen(&mut rng);
        let (ea, _) = keygen(&mut rng);
        let (_, peb) = keygen(&mut rng);
        let nonce = fe_to_be(&[7, 0, 0, 0]);
        let message = [0x42; 32];
        let signature = sign_with_k(&a, &message, &nonce).unwrap();
        assert!(with_inversion_window_ref(true, || verify(&pa, &message, &signature)));
        black_box(b);
        for operation in ["pubkey", "sign_fixed_nonce", "verify", "key_exchange"] {
            let run = |use_window: bool, count: usize| with_inversion_window_ref(use_window, || {
                let start = Instant::now();
                for _ in 0..count {
                    match operation {
                        "pubkey" => { black_box(pubkey_of(black_box(&a))); }
                        "sign_fixed_nonce" => { black_box(sign_with_k(black_box(&a), &message, &nonce)); }
                        "verify" => { black_box(verify(black_box(&pa), &message, &signature)); }
                        _ => { black_box(key_exchange(black_box(&a), &ea, &pb, &peb, true, 32)); }
                    }
                }
                start.elapsed().as_nanos()
            });
            run(false, 32);
            run(true, 32);
            for pair in 0..8 {
                let order = if pair % 2 == 0 { [false, true, true, false] }
                    else { [true, false, false, true] };
                let samples = order.map(|use_window| run(use_window, 512));
                let mut totals = [0u128; 2];
                for (use_window, sample) in order.into_iter().zip(samples) {
                    totals[usize::from(use_window)] += sample;
                }
                println!("operation={operation} pair={pair} order={order:?} samples_ns={samples:?} ratio_window_over_chain={:.6}",
                    totals[1] as f64 / totals[0] as f64);
            }
        }
    }

    #[test]
    #[ignore = "paired inversion timing probe"]
    fn inversion_chain_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let run = |chain: bool| {
            let mut value = B3_MONT;
            let start = Instant::now();
            for _ in 0..32768 {
                value = if chain { fe_inv_chain(black_box(&value)) }
                    else { fe_inv(black_box(&value)) };
            }
            black_box(value);
            start.elapsed().as_nanos()
        };
        for pair in 0..12 {
            let (chain, reference) = if pair % 2 == 0 { (run(true), run(false)) }
                else { let reference = run(false); (run(true), reference) };
            println!("pair={pair} chain_ns={chain} reference_ns={reference} ratio={:.6}",
                chain as f64 / reference as f64);
        }
    }

    #[test]
    #[ignore = "alternating square microbenchmark; not a correctness test"]
    fn symmetric_square_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let run = |symmetric: bool| {
            let mut value = B3_MONT;
            let start = Instant::now();
            for _ in 0..8388608 {
                value = if symmetric {
                    mont_square_symmetric(black_box(&value))
                } else {
                    mont_mul(black_box(&value), black_box(&value))
                };
            }
            black_box(value);
            start.elapsed().as_nanos()
        };
        for pair in 0..12 {
            let (symmetric, reference) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let reference = run(false);
                (run(true), reference)
            };
            println!("pair={pair} symmetric_ns={symmetric} reference_ns={reference} ratio={:.6}",
                symmetric as f64 / reference as f64);
        }
    }

    #[test]
    #[ignore = "alternating microbenchmark; not a correctness test"]
    fn sparse_montgomery_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let run = |sparse: bool| {
            let mut value = ONE_MONT;
            let start = Instant::now();
            for _ in 0..8388608 {
                value = if sparse {
                    mont_mul_p_sparse(black_box(&value), black_box(&B3_MONT))
                } else {
                    mont_mul(black_box(&value), black_box(&B3_MONT))
                };
            }
            black_box(value);
            start.elapsed().as_nanos()
        };
        for pair in 0..12 {
            let (sparse, reference) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let reference = run(false);
                (run(true), reference)
            };
            println!("pair={pair} sparse_ns={sparse} reference_ns={reference} ratio={:.6}",
                sparse as f64 / reference as f64);
        }
    }

    /// 确定性伪随机源（仅测试用；正式代码由调用方注入系统 RNG）。
    fn test_rng(mut seed: u64) -> impl FnMut(&mut [u8]) {
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (seed >> 33) as u8;
            }
        }
    }

    /// 旧版逐位平方-乘模逆。生产路径已改为定长窗口版 [`fe_inv`]；
    /// 保留此实现作为独立参考，用于交叉验证窗口版不改变结果。
    fn fe_inv_legacy(a: &Fe) -> Fe {
        let mut r = ONE_MONT;
        let base = *a;
        for i in (0..256).rev() {
            r = fe_sqr(&r);
            if (P_MINUS_2[i / 64] >> (i % 64)) & 1 == 1 {
                r = fe_mul(&r, &base);
            }
        }
        r
    }

    #[test]
    fn windowed_fe_inv_matches_legacy() {
        let mut rng = test_rng(0x494e_5645_5253_4521);
        let mut values = vec![ONE_PLAIN, to_mont(&[2, 0, 0, 0]), sub_raw(&P, &ONE_PLAIN).0];
        for _ in 0..24 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            values.push(reduce_256(&fe_from_be(&bytes), &P));
        }
        for a in &values {
            if *a == [0; 4] {
                continue;
            }
            let fast = fe_inv(a);
            assert_eq!(fast, fe_inv_legacy(a), "窗口版 fe_inv 与逐位版结果不一致");
            assert_eq!(fe_mul(a, &fast), ONE_MONT, "fe_inv 结果不是真正的乘法逆元");
        }
    }

    #[test]
    #[ignore = "计时探针；用 --ignored --nocapture 运行"]
    fn fe_inv_timing_probe() {
        use std::time::Instant;
        let mut rng = test_rng(0x5449_4d45_5052_4f42);
        let mut values = Vec::new();
        for _ in 0..64 {
            let mut bytes = [0; 32];
            rng(&mut bytes);
            let v = reduce_256(&fe_from_be(&bytes), &P);
            if v != [0; 4] {
                values.push(v);
            }
        }
        for a in &values {
            std::hint::black_box(fe_inv(a));
            std::hint::black_box(fe_inv_legacy(a));
        }
        let iters = 2000u32;
        let mut new_ns = 0u128;
        let mut old_ns = 0u128;
        for _ in 0..iters {
            for a in &values {
                let t = Instant::now();
                std::hint::black_box(fe_inv(a));
                new_ns += t.elapsed().as_nanos();
                let t = Instant::now();
                std::hint::black_box(fe_inv_legacy(a));
                old_ns += t.elapsed().as_nanos();
            }
        }
        let n = (iters as u128 * values.len() as u128) as f64;
        println!("fe_inv 窗口版: {:.1} ns/call", new_ns as f64 / n);
        println!("fe_inv 逐位版: {:.1} ns/call", old_ns as f64 / n);
    }

    fn be32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn pk_from_xy(x_hex: &str, y_hex: &str) -> PublicKey {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&be32(x_hex));
        out[33..65].copy_from_slice(&be32(y_hex));
        PublicKey(out)
    }

    /// GB/T 32918.5 附录 A 给出的官方密钥对
    const VEC_A_D: &str = "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8";
    const VEC_A_X: &str = "09f9df311e5421a150dd7d161e4bc5c672179fad1833fc076bb08ff356f35020";
    const VEC_A_Y: &str = "ccea490ce26775a52dc6ea718cc1aa600aed05fbf35e084a6632f6072da9ad13";

    // ---------------- 常数与曲线自检 ----------------

    #[test]
    fn curve_parameters_are_consistent() {
        // a 必须等于 p - 3（point_double 的加速公式依赖这一点）
        let (p_minus_3, borrow) = sub_raw(&P, &[3, 0, 0, 0]);
        assert_eq!(borrow, 0);
        assert_eq!(A, p_minus_3, "SM2 的 a 必须等于 p-3");

        // 基点必须在曲线上
        assert!(is_on_curve(&base_point()), "基点 G 必须在曲线上");

        // Montgomery 归约常数：n0' * p mod 2^64 必须等于 -1
        assert_eq!(N0INV.wrapping_mul(P[0]), u64::MAX, "N0INV 不正确");

        // 私钥取值域 [1, n-2] 的四个边界点
        let (n_minus_1, _) = sub_raw(&N, &[1, 0, 0, 0]);
        let (n_minus_2, _) = sub_raw(&N, &[2, 0, 0, 0]);
        assert!(scalar_in_range(&ONE_PLAIN), "1 应合法（闭区间下界）");
        assert!(scalar_in_range(&n_minus_2), "n-2 应合法（闭区间上界）");
        assert!(!scalar_in_range(&n_minus_1), "n-1 应越界");
        assert!(!scalar_in_range(&N), "n 本身越界");
        assert!(!scalar_in_range(&[0, 0, 0, 0]), "0 越界");
    }

    // ---------------- 有限域运算 ----------------

    #[test]
    fn field_arithmetic_properties() {
        let mut rng = test_rng(0xC0FF_EE00);
        for _ in 0..64 {
            let (mut xb, mut yb) = ([0u8; 32], [0u8; 32]);
            rng(&mut xb);
            rng(&mut yb);
            let x = to_mont(&fe_from_be(&xb));
            let y = to_mont(&fe_from_be(&yb));

            assert_eq!(fe_add(&x, &y), fe_add(&y, &x), "加法应可交换");
            assert_eq!(fe_mul(&x, &y), fe_mul(&y, &x), "乘法应可交换");
            assert_eq!(fe_add(&fe_sub(&x, &y), &y), x, "减法应可还原");
            assert_eq!(fe_sqr(&x), fe_mul(&x, &x), "平方应与自乘一致");
            // 分配律
            let z = to_mont(&[0x9e37_79b9, 7, 0, 0]);
            assert_eq!(
                fe_mul(&x, &fe_add(&y, &z)),
                fe_add(&fe_mul(&x, &y), &fe_mul(&x, &z))
            );

            if !fe_is_zero(&x) {
                assert_eq!(fe_mul(&x, &fe_inv(&x)), ONE_MONT, "a * a^-1 必须为 1");
            }
        }

        // 边界：0 与 1 的表示
        assert!(fe_is_zero(&to_mont(&[0, 0, 0, 0])));
        assert_eq!(
            to_mont(&ONE_PLAIN),
            ONE_MONT,
            "1 的 Montgomery 形式必须是 R"
        );
        assert_eq!(from_mont(&ONE_MONT), ONE_PLAIN);
    }

    #[test]
    fn field_conversion_roundtrip() {
        let mut rng = test_rng(0x5EED);
        for _ in 0..64 {
            let mut b = [0u8; 32];
            rng(&mut b);
            let plain = fe_from_be(&b);
            // 字节序往返
            assert_eq!(fe_to_be(&plain), b, "大端序列化必须可往返");
            // Montgomery 往返
            assert_eq!(
                from_mont(&to_mont(&plain)),
                plain,
                "Montgomery 转换必须可往返"
            );
        }
    }

    // ---------------- 点运算：射影完备公式 vs 仿射参考 ----------------

    #[test]
    fn montgomery_constants_are_consistent() {
        assert_eq!(A_MONT, to_mont(&A), "a 的 Montgomery 常量抄错");
        assert_eq!(THREE_MONT, to_mont(&[3, 0, 0, 0]), "3 的常量抄错");
        assert_eq!(
            B3_MONT,
            to_mont(&mul_mod(&[3, 0, 0, 0], &B, &P)),
            "3b 的常量抄错"
        );
        assert_eq!(A2_MONT, to_mont(&mul_mod(&A, &A, &P)), "a² 的常量抄错");

        // a ≡ -3 (mod p) ⟹ a² ≡ 9 ⟹ A2_MONT 必须等于 3·THREE_MONT
        assert_eq!(
            A2_MONT,
            fe_add(&fe_add(&THREE_MONT, &THREE_MONT), &THREE_MONT),
            "a² == 9 的自检失败"
        );
    }

    /// 生产路径（射影完备公式）必须与仿射参考实现逐点一致，含全部退化输入。
    ///
    /// 两套实现完全独立：一套是齐次射影上的无分支完备公式，
    /// 一套是直白的仿射公式加特判。任一方写错都会在这里暴露。
    #[test]
    fn projective_add_matches_affine_reference() {
        let g = base_point();
        let neg_g = AffinePoint::new(g.x, fe_sub(&[0, 0, 0, 0], &g.y));
        let o = AffinePoint::INFINITY;
        let two_g = scalar_mul(&[2, 0, 0, 0], &g);

        let specials = [o, g, neg_g, two_g];
        for p in &specials {
            for q in &specials {
                let got = point_add(p, q);
                let want = affine_add_reference(p, q);
                assert_eq!(got.infinity, want.infinity, "无穷远性不一致");
                if !got.infinity {
                    assert_eq!(got.x, want.x, "特殊输入 P+Q 的 x 不一致");
                    assert_eq!(got.y, want.y, "特殊输入 P+Q 的 y 不一致");
                }
            }
        }

        // 随机点上的加法与倍点
        let mut rng = test_rng(0x9C2A);
        for _ in 0..24 {
            let (mut ab, mut bb) = ([0u8; 32], [0u8; 32]);
            rng(&mut ab);
            rng(&mut bb);
            let p = scalar_mul(&fe_from_be(&ab), &g);
            let q = scalar_mul(&fe_from_be(&bb), &g);

            let got = point_add(&p, &q);
            let want = affine_add_reference(&p, &q);
            assert_eq!(got.infinity, want.infinity);
            if !got.infinity {
                assert_eq!(got.x, want.x, "P+Q 的 x 与仿射参考不一致");
                assert_eq!(got.y, want.y, "P+Q 的 y 与仿射参考不一致");
            }

            let dbl = point_double(&p);
            let want_dbl = affine_double_reference(&p);
            assert_eq!(dbl.infinity, want_dbl.infinity);
            if !dbl.infinity {
                assert_eq!(dbl.x, want_dbl.x, "2P 的 x 与仿射参考不一致");
                assert_eq!(dbl.y, want_dbl.y, "2P 的 y 与仿射参考不一致");
            }
        }
    }

    /// 完备性：无穷远点、`P + P`、`P + (-P)` 都不需要特判，
    /// 且结果落在正确的点上。
    #[test]
    fn complete_formula_handles_all_exceptional_inputs() {
        let g = base_point();
        let o = AffinePoint::INFINITY;
        let neg_g = AffinePoint::new(g.x, fe_sub(&[0, 0, 0, 0], &g.y));

        assert!(point_add(&o, &o).infinity, "O + O 必须是 O");
        assert_eq!(point_add(&o, &g).x, g.x, "O + G 必须是 G");
        assert_eq!(point_add(&g, &o).x, g.x, "G + O 必须是 G");
        assert!(point_add(&g, &neg_g).infinity, "G + (-G) 必须是 O");
        assert!(point_add(&neg_g, &g).infinity, "(-G) + G 必须是 O");
        assert!(!point_add(&o, &neg_g).infinity, "O + (-G) 必须是 -G");

        // (G + G) + (-G) == G
        let back = point_add(&point_add(&g, &g), &neg_g);
        assert!(!back.infinity);
        assert_eq!(back.x, g.x, "(2G - G) 的 x");
        assert_eq!(back.y, g.y, "(2G - G) 的 y");

        // 加倍与同点相加等价（完备公式下就是同一件事）
        assert_eq!(point_double(&g).x, point_add(&g, &g).x);
        assert!(point_double(&o).infinity, "2O 必须是 O");
    }

    #[test]
    fn point_add_double_consistency() {
        let g = base_point();
        let dbl = point_double(&g);
        let sum = point_add(&g, &g);
        assert_eq!(dbl.x, sum.x);
        assert_eq!(dbl.y, sum.y);

        // a ≡ -3 的倍点公式与通用公式一致（用非 2 倍点验证一遍）
        let three_g = scalar_mul(&[3, 0, 0, 0], &g);
        let sum_2g_g = point_add(&scalar_mul(&[2, 0, 0, 0], &g), &g);
        assert_eq!(three_g.x, sum_2g_g.x);
        assert_eq!(three_g.y, sum_2g_g.y);
    }

    #[test]
    fn point_addition_is_associative() {
        let g = base_point();
        let pts = [
            g,
            scalar_mul(&[2, 0, 0, 0], &g),
            scalar_mul(&[7, 0, 0, 0], &g),
        ];
        for a in &pts {
            for b in &pts {
                for c in &pts {
                    let lhs = point_add(&point_add(a, b), c);
                    let rhs = point_add(a, &point_add(b, c));
                    assert_eq!(
                        lhs.infinity, rhs.infinity,
                        "(P+Q)+R 与 P+(Q+R) 的无穷远性应一致"
                    );
                    if !lhs.infinity {
                        assert_eq!(lhs.x, rhs.x, "结合律 x 不成立");
                        assert_eq!(lhs.y, rhs.y, "结合律 y 不成立");
                    }
                }
            }
        }
    }

    #[test]
    fn scalar_mul_identity_and_order() {
        let g = base_point();

        assert!(scalar_mul(&[0, 0, 0, 0], &g).infinity, "0·G 必须是无穷远点");
        assert_eq!(scalar_mul(&ONE_PLAIN, &g).x, g.x, "1·G 应等于 G");

        // 曲线阶：n·G == O。这条测试同时验证了 N 与标量乘两处
        assert!(scalar_mul(&N, &g).infinity, "n·G 必须是无穷远点");

        // (n-1)·G == -G
        let (n_minus_1, _) = sub_raw(&N, &[1, 0, 0, 0]);
        let nm1 = scalar_mul(&n_minus_1, &g);
        assert_eq!(nm1.x, g.x, "(n-1)·G 的 x 应与 G 相同");
        assert!(fe_is_zero(&fe_add(&nm1.y, &g.y)), "(n-1)·G 的 y 应为 -G.y");
    }

    // ---------------- 官方向量（不依赖 SM3） ----------------

    /// GB/T 32918.5 附录 A：由官方私钥 `d_A` 推导出官方公钥 `P_A`。
    ///
    /// 这是**不需要 SM3** 就能跑的官方向量测试，覆盖域运算、点运算、
    /// 标量乘、Montgomery 转换与字节序的完整链路。
    #[test]
    fn vector_keypair_gb32918_5_appendix_a() {
        let pk = pubkey_of(&PrivateKey(be32(VEC_A_D)));
        assert_eq!(hex::encode(&pk.0[1..33]), VEC_A_X, "P_A 的 x 坐标不符");
        assert_eq!(hex::encode(&pk.0[33..65]), VEC_A_Y, "P_A 的 y 坐标不符");
        assert_eq!(pk.0[0], 0x04, "必须是未压缩点前缀");
        assert!(validate_public_key(&pk), "推导出的公钥必须通过合法性校验");
    }

    // ---------------- 密钥生成与公钥校验 ----------------

    #[test]
    fn keygen_produces_valid_keys() {
        let mut rng = test_rng(0x1234_5678);
        for _ in 0..8 {
            let (sk, pk) = keygen(&mut rng);
            assert!(scalar_in_range(&fe_from_be(&sk.0)), "私钥必须落在 [1, n-2]");
            assert!(validate_public_key(&pk), "公钥必须在曲线上");
            assert_eq!(pubkey_of(&sk).0, pk.0, "公钥推导必须可复现");
        }
    }

    #[test]
    fn public_key_validation_rejects_bad_input() {
        let good = pk_from_xy(VEC_A_X, VEC_A_Y);
        assert!(validate_public_key(&good), "官方公钥应当合法");

        // 前缀不是 0x04
        let mut bad = good.clone();
        bad.0[0] = 0x05;
        assert!(!validate_public_key(&bad), "压缩点前缀必须拒绝");

        // y 被篡改（点离开曲线）
        let mut bad = good.clone();
        bad.0[64] ^= 1;
        assert!(!validate_public_key(&bad), "篡改 y 必须拒绝");

        // x 被篡改
        let mut bad = good.clone();
        bad.0[32] ^= 1;
        assert!(!validate_public_key(&bad), "篡改 x 必须拒绝");

        // x >= p：非法域元素编码
        let mut bad = good.clone();
        bad.0[1..33].copy_from_slice(&[0xFF; 32]);
        assert!(!validate_public_key(&bad), "x >= p 必须拒绝");

        // 全零（无穷远点的未压缩编码）必须拒绝
        assert!(
            !validate_public_key(&PublicKey([0u8; 65])),
            "全零编码必须拒绝"
        );
    }

    #[test]
    fn signature_scalar_range_validation() {
        let (n_minus_1, _) = sub_raw(&N, &[1, 0, 0, 0]);
        assert!(
            is_valid_signature_scalar(&fe_to_be(&n_minus_1)),
            "n-1 应当合法"
        );
        assert!(
            is_valid_signature_scalar(&be32(VEC_A_D)),
            "国标 d_A 应当合法"
        );
        assert!(!is_valid_signature_scalar(&[0u8; 32]), "0 必须拒绝");
        assert!(!is_valid_signature_scalar(&fe_to_be(&N)), "n 必须拒绝");
        assert!(
            !is_valid_signature_scalar(&[0xFF; 32]),
            "全 FF（>= n）必须拒绝"
        );
    }

    // ---------------- 冒烟（依赖 SM3，A 交付后即可跑） ----------------

    /// 冒烟：签名-验签往返（实现后即可跑，不依赖官方向量）
    #[test]
    fn sign_verify_roundtrip() {
        let mut rng = test_rng(0x42);
        let (sk, pk) = keygen(&mut rng);
        let sig = sign(&sk, b"telemetry heartbeat");
        assert!(verify(&pk, b"telemetry heartbeat", &sig));
        assert!(!verify(&pk, b"forged message", &sig), "换消息必须验签失败");
    }

    /// 冒烟：密钥协商双方得到相同会话密钥
    #[test]
    fn key_exchange_agrees() {
        let mut rng = test_rng(0x1337);
        let (sa, pa) = keygen(&mut rng);
        let (ea, epa) = keygen(&mut rng);
        let (sb, pb) = keygen(&mut rng);
        let (eb, epb) = keygen(&mut rng);

        // 注意：临时公钥必须直接取 keygen 的返回值。
        // 原骨架此处重新生成了一对新密钥对当占位，导致双方永远算不出同一密钥。
        let ka = key_exchange(&sa, &ea, &pb, &epb, true, 16).expect("发起方协商失败");
        let kb = key_exchange(&sb, &eb, &pa, &epa, false, 16).expect("响应方协商失败");
        assert_eq!(ka, kb, "双方必须协商出相同的会话密钥");
    }

    /// 冒烟：公钥加密-私钥解密往返；篡改密文必须失败
    #[test]
    fn encrypt_decrypt_roundtrip() {
        let mut rng = test_rng(0x99);
        let (sk, pk) = keygen(&mut rng);
        let ct = encrypt(&pk, b"session-key-material-16");
        assert_eq!(decrypt(&sk, &ct).unwrap(), b"session-key-material-16");
        let mut bad = ct.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(decrypt(&sk, &bad).is_none());
    }

    // ---------------- 官方向量与跨实现冻结向量 ----------------

    /// GB/T 32918.5 附录 A：数字签名示例。
    ///
    /// 期望的 `r`、`s` 是国标公布值；本实现由 `d_A`、`P_A`、`M`、默认 ID 与
    /// 附录给出的固定 `k` 独立算出后与之逐字节一致。ZA 也一并断言——
    /// 一旦 ZA 计算（ENTL / ID / 曲线参数拼接）写错，测试会直接指向原因。
    #[test]
    fn vector_sign() {
        let sk = PrivateKey(be32(VEC_A_D));
        let pk = pubkey_of(&sk);
        assert_eq!(pk, pk_from_xy(VEC_A_X, VEC_A_Y), "公钥应与附录 A 一致");

        assert_eq!(
            hex::encode(compute_za(&pk, DEFAULT_ID)),
            "b2e14c5c79c6df5b85f4fe7ed8db7a262b9da7e07ccb0ea9f4747b8ccda8a4f3",
            "ZA 计算与国标附录 A 不一致"
        );

        let k = be32("59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21");
        let sig = sign_with_k(&sk, b"message digest", &k).expect("签名不应失败");
        assert_eq!(
            hex::encode(&sig.0[..32]),
            "f5a03b0648d2c4630eeac513e1bb81a15944da3827d5b74143ac7eaceee720b3",
            "r 与 GB/T 32918.5 附录 A 公布值不符"
        );
        assert_eq!(
            hex::encode(&sig.0[32..]),
            "b1b6aa29df212fd8763182bc0d421ca1bb9038fd1f7f42d4840b69c485bbc1aa",
            "s 与 GB/T 32918.5 附录 A 公布值不符"
        );
        assert!(verify(&pk, b"message digest", &sig));
    }

    /// SM2 公钥加密的跨实现冻结向量（GB/T 32918.4）。
    ///
    /// 用与 Rust 完全独立的参考实现（BigInt 椭圆曲线 + 独立编写的 SM3）
    /// 算出 `C1 ‖ C3 ‖ C2` 的完整字节串，再与本实现逐字节比对。
    /// 往返测试查不出 KDF 与拼接顺序错误，这组向量能。
    #[test]
    fn vector_encrypt() {
        let sk = PrivateKey(be32(VEC_A_D));
        let pk = pk_from_xy(VEC_A_X, VEC_A_Y);
        let k = be32("4C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F");
        let ct = encrypt_with_k(&pk, b"encryption standard", &k).expect("加密不应失败");

        assert_eq!(
            hex::encode(&ct),
            "04\
             11c88ae04cec1ba554d03d5b5970333a83585826c2a985de5520d9e934389efb\
             84b52d344fb21aa8ea38a4940c8332692b8d4da2393549212eafdc0f11ca5c9c\
             a062c94925ac9efdf73e6fd0a413f1dfd199b933ee4688b8945112c4635eea42\
             faaf14ad854e5421139a12b66e229a4ae08668",
            "C1‖C3‖C2 与独立参考实现不一致"
        );
        assert_eq!(ct.len(), 65 + 32 + 19, "C1(65) ‖ C3(32) ‖ C2(19)");
        assert_eq!(decrypt(&sk, &ct).unwrap(), b"encryption standard");
    }

    /// SM2 密钥协商的跨实现冻结向量（GB/T 32918.3）。
    ///
    /// 关键覆盖点：`Z_A ‖ Z_B` 中**发起方恒在前**。若两侧都按「自己在前」拼接，
    /// 单看任一侧都自洽，只有双向联调才会暴露——本测试正是那个联调。
    #[test]
    fn vector_key_exchange() {
        let sk_a = PrivateKey(be32(VEC_A_D));
        let pk_a = pk_from_xy(VEC_A_X, VEC_A_Y);
        let sk_b = PrivateKey(be32(
            "6FCBA2EF9AE0AB902BC3BDE3FF915D44BA4CC78F88E2F8E7F8996D3B8CCEEDEE",
        ));
        let pk_b = pk_from_xy(
            "26F1F3EF122785D17D3870C2434650363FDF4B2F450E8ED1B60FDC1FC6F019AB",
            "D9198BDBEFA58476EC8225125B8CE3E10A100DC6976CC189D96DA6889EBCD37A",
        );
        assert_eq!(pubkey_of(&sk_b), pk_b, "B 方静态公钥应与参考实现一致");

        let eph_a = PrivateKey(be32(
            "83A2C9C8B96E5AF70BD480B472409A9A327257F1EBB73F5B0733549325D3D598",
        ));
        let eph_b = PrivateKey(be32(
            "AC6B8C1A5C7E6F5A8D7B4C3E2F1A0B9C8D7E6F5A4B3C2D1E0F9A8B7C6D5E4F3A",
        ));
        let pub_eph_a = pubkey_of(&eph_a);
        let pub_eph_b = pubkey_of(&eph_b);

        let ka = key_exchange(&sk_a, &eph_a, &pk_b, &pub_eph_b, true, 16).expect("发起方失败");
        let kb = key_exchange(&sk_b, &eph_b, &pk_a, &pub_eph_a, false, 16).expect("响应方失败");

        assert_eq!(
            hex::encode(&ka),
            "f7b7838ed6b67bc36141407a02957390",
            "会话密钥与独立参考实现不一致"
        );
        assert_eq!(ka, kb, "双方必须协商出相同会话密钥");
    }

    // ---------------- 负面用例 ----------------

    #[test]
    fn verify_rejects_forgery_and_degenerate_input() {
        let mut rng = test_rng(0xABBA);
        let (sk, pk) = keygen(&mut rng);
        let msg = b"telemetry heartbeat";
        let sig = sign(&sk, msg);
        assert!(verify(&pk, msg, &sig), "正常签名必须通过");

        let mut bad = sig;
        bad.0[0] ^= 1;
        assert!(!verify(&pk, msg, &bad), "篡改 r 必须拒绝");

        let mut bad = sig;
        bad.0[63] ^= 1;
        assert!(!verify(&pk, msg, &bad), "篡改 s 必须拒绝");

        assert!(!verify(&pk, b"forged message", &sig), "换消息必须拒绝");

        let (_, other_pk) = keygen(&mut rng);
        assert!(!verify(&other_pk, msg, &sig), "换公钥必须拒绝");

        // 退化输入：r = 0、s = 0、r >= n
        let mut bad = sig;
        bad.0[..32].fill(0);
        assert!(!verify(&pk, msg, &bad), "r = 0 必须拒绝");

        let mut bad = sig;
        bad.0[32..].fill(0);
        assert!(!verify(&pk, msg, &bad), "s = 0 必须拒绝");

        let mut bad = sig;
        bad.0[..32].fill(0xFF);
        assert!(!verify(&pk, msg, &bad), "r >= n 必须拒绝");

        // 公钥非法时必须返回 false 而不是 panic
        let mut bad_pk = pk.clone();
        bad_pk.0[0] = 0x05;
        assert!(!verify(&bad_pk, msg, &sig), "非法公钥必须拒绝");
    }

    #[test]
    fn sign_with_k_validates_k_and_is_deterministic() {
        let sk = PrivateKey(be32(VEC_A_D));
        let k = be32("59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21");
        let a = sign_with_k(&sk, b"message digest", &k).unwrap();
        let b = sign_with_k(&sk, b"message digest", &k).unwrap();
        assert_eq!(a, b, "同一 k 必须得到同一签名");

        assert!(
            sign_with_k(&sk, b"m", &[0u8; 32]).is_none(),
            "k = 0 必须失败"
        );
        assert!(
            sign_with_k(&sk, b"m", &[0xFF; 32]).is_none(),
            "k >= n 必须失败"
        );
    }

    #[test]
    fn sign_uses_fresh_k_each_time() {
        let mut rng = test_rng(0x5A17);
        let (sk, pk) = keygen(&mut rng);
        let a = sign(&sk, b"same message");
        let b = sign(&sk, b"same message");
        assert_ne!(a, b, "每次签名都必须使用新的 k");
        assert!(verify(&pk, b"same message", &a) && verify(&pk, b"same message", &b));
    }

    #[test]
    fn decrypt_rejects_tampered_ciphertext() {
        let mut rng = test_rng(0x5150);
        let (sk, pk) = keygen(&mut rng);
        let msg = b"session-key-material-16";
        let ct = encrypt(&pk, msg);
        assert_eq!(decrypt(&sk, &ct).unwrap(), msg);

        // C1 前缀 / C1 坐标 / C3 / C2 各自被篡改都必须拒绝
        for idx in [0usize, 1, 40, 64, 65, 80, 96, 100] {
            let mut bad = ct.clone();
            bad[idx] ^= 1;
            assert!(decrypt(&sk, &bad).is_none(), "篡改第 {idx} 字节必须拒绝");
        }
        assert!(decrypt(&sk, &ct[..ct.len() - 1]).is_none(), "截断必须拒绝");
        assert!(decrypt(&sk, &ct[..50]).is_none(), "长度不足必须拒绝");

        let (other_sk, _) = keygen(&mut rng);
        assert!(decrypt(&other_sk, &ct).is_none(), "换私钥必须拒绝");
    }

    #[test]
    fn encrypt_with_k_rejects_invalid_input() {
        let good = pk_from_xy(VEC_A_X, VEC_A_Y);
        let k = [1u8; 32];

        let mut bad = good.clone();
        bad.0[0] = 0x05;
        assert!(encrypt_with_k(&bad, b"m", &k).is_none(), "前缀错必须失败");

        let mut bad = good.clone();
        bad.0[64] ^= 1;
        assert!(
            encrypt_with_k(&bad, b"m", &k).is_none(),
            "点不在曲线上必须失败"
        );

        assert!(
            encrypt_with_k(&good, b"m", &[0u8; 32]).is_none(),
            "k = 0 必须失败"
        );
    }

    #[test]
    fn key_exchange_rejects_invalid_peer_key() {
        let mut rng = test_rng(0x07EA);
        let (sa, _pa) = keygen(&mut rng);
        let (ea, _) = keygen(&mut rng);
        let (_sb, pb) = keygen(&mut rng);
        let (_eb, epb) = keygen(&mut rng);

        let mut bad = epb.clone();
        bad.0[64] ^= 1;
        assert!(
            key_exchange(&sa, &ea, &pb, &bad, true, 16).is_none(),
            "对端临时公钥不在曲线上必须失败"
        );

        let mut bad = pb.clone();
        bad.0[0] = 0x05;
        assert!(
            key_exchange(&sa, &ea, &bad, &epb, true, 16).is_none(),
            "对端静态公钥前缀错误必须失败"
        );

        assert!(key_exchange(&sa, &ea, &pb, &epb, true, 16).is_some());
    }

    // ---------------- KDF 与协商预处理 ----------------

    #[test]
    fn kdf_is_streaming_and_domain_separated() {
        let z = b"shared-secret";
        let k16 = kdf(z, 16).unwrap();
        let k32 = kdf(z, 32).unwrap();
        let k48 = kdf(z, 48).unwrap();
        assert_eq!(k16.len(), 16);
        assert_eq!(k16, k32[..16], "短输出的前缀必须与长输出一致");
        assert_eq!(k32, k48[..32], "跨块拼接必须与前一块一致");
        assert_ne!(
            k32,
            kdf(b"other-secret", 32).unwrap(),
            "不同输入必须得到不同密钥"
        );
        assert!(kdf(z, 0).unwrap().is_empty());
    }

    #[test]
    fn x_bar_matches_spec() {
        // x̄ = 2^127 + (x mod 2^127)；全 1 输入应得 2^128 - 1
        assert_eq!(x_bar(&fe_from_be(&[0xFF; 32])), [u64::MAX, u64::MAX, 0, 0]);

        // 只有低 127 位参与：最高字节置位应被完全丢弃
        let mut hi = [0u8; 32];
        hi[0] = 0xFF;
        assert_eq!(x_bar(&fe_from_be(&hi)), [0, 0x8000_0000_0000_0000, 0, 0]);
    }
}
