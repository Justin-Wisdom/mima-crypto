//! 常量时间（位切片）SM4。
//!
//! 背景：`crypt_block` 的 `tau` 用 `SBOX[b as usize]` 做**秘密索引查表**，
//! S 盒访问的缓存行随密钥/明文变化，存在缓存时序侧信道。
//!
//! 本模块用**位切片（bitslicing）**消除该泄漏面：把 [`LANES`] 个分组并行
//! 铺开，每个 32 位字的第 i 个比特存成一个 `u64` 切片（第 i 位 = 各组该比特），
//! 于是：
//!   - 字与字异或 = 切片逐位异或；
//!   - 循环左移 = 切片下标重排（编译期常量，无分支）；
//!   - S 盒 = 逐组布尔电路，全部由 XOR / AND 构成，无查表。
//!
//! 因此执行序列与内存访问模式**只依赖公开常量**，与密钥、明文无关。
//! ANF（Reed–Muller）布尔式在编译期因式分解并共享子式；运行期执行
//! 固定的公开布尔电路。吞吐仍低于查表版；常量时间批量 API 按需启用。

use super::{Sm4Key, BLOCK_LEN};
use core::ops::{BitAnd, BitXor};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 并行分组数（64 位车道一个分组）。
pub const LANES: usize = 64;
// The SWAR matrix stores one 64-bit row per lane.
const _: () = assert!(LANES == 64);

// ---------------------------------------------------------------------------
// S 盒的代数正规形（ANF）：由 SBOX 表经 Möbius 变换自动生成并逐项校验。
// 输入比特 i = 字节的第 i 位（LSB 为 0）；输出比特 = 所列单项式的异或。
// ---------------------------------------------------------------------------
const ANF_0: [u8; 134] = [
    0x02, 0x03, 0x05, 0x0a, 0x0b, 0x10, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x1a, 0x1d, 0x1e, 0x22,
    0x23, 0x24, 0x25, 0x26, 0x28, 0x29, 0x2a, 0x2c, 0x2d, 0x2f, 0x30, 0x31, 0x33, 0x34, 0x35, 0x36,
    0x37, 0x39, 0x3a, 0x3c, 0x3d, 0x3f, 0x40, 0x42, 0x45, 0x4b, 0x4c, 0x4d, 0x4f, 0x51, 0x52, 0x55,
    0x56, 0x57, 0x58, 0x5b, 0x5d, 0x5e, 0x60, 0x62, 0x66, 0x6a, 0x6c, 0x6f, 0x72, 0x73, 0x76, 0x77,
    0x78, 0x7a, 0x7b, 0x7c, 0x7d, 0x7f, 0x81, 0x82, 0x85, 0x87, 0x88, 0x89, 0x8e, 0x8f, 0x90, 0x91,
    0x92, 0x93, 0x96, 0x97, 0x98, 0x99, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa3, 0xa8, 0xab, 0xac, 0xad,
    0xaf, 0xb0, 0xb1, 0xb8, 0xba, 0xbc, 0xbd, 0xc1, 0xc2, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xcc, 0xd0,
    0xd1, 0xd2, 0xd3, 0xd5, 0xd6, 0xd7, 0xd9, 0xdc, 0xdd, 0xdf, 0xe5, 0xe9, 0xea, 0xee, 0xf1, 0xf2,
    0xf3, 0xf4, 0xf6, 0xfa, 0xfd, 0xfe,
];
const ANF_1: [u8; 130] = [
    0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0b, 0x0f, 0x11, 0x12, 0x14, 0x15, 0x1c, 0x1f,
    0x20, 0x22, 0x23, 0x24, 0x25, 0x26, 0x28, 0x29, 0x2b, 0x2c, 0x2f, 0x31, 0x32, 0x34, 0x38, 0x3b,
    0x3d, 0x3e, 0x3f, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x4a, 0x4b, 0x4e, 0x4f, 0x50, 0x52, 0x53,
    0x54, 0x56, 0x57, 0x59, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x6a,
    0x6c, 0x6d, 0x6f, 0x71, 0x75, 0x76, 0x7c, 0x7e, 0x7f, 0x81, 0x82, 0x86, 0x89, 0x8b, 0x8d, 0x90,
    0x92, 0x93, 0x94, 0x9a, 0x9b, 0x9e, 0xa1, 0xa4, 0xa5, 0xa7, 0xa8, 0xad, 0xae, 0xaf, 0xb0, 0xb2,
    0xb4, 0xb7, 0xbb, 0xbd, 0xbe, 0xbf, 0xc0, 0xc4, 0xc6, 0xc9, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd4,
    0xd6, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xe1, 0xe3, 0xe6, 0xe7, 0xea, 0xed, 0xef, 0xf2, 0xf4,
    0xf9, 0xfe,
];
const ANF_2: [u8; 128] = [
    0x00, 0x01, 0x02, 0x06, 0x07, 0x09, 0x0a, 0x0b, 0x0c, 0x10, 0x12, 0x17, 0x19, 0x1a, 0x1b, 0x1c,
    0x24, 0x28, 0x29, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x35, 0x36, 0x37, 0x39, 0x3a, 0x3c, 0x3d, 0x41,
    0x42, 0x44, 0x48, 0x49, 0x4c, 0x4f, 0x52, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c,
    0x64, 0x66, 0x67, 0x6a, 0x6b, 0x6c, 0x6e, 0x6f, 0x71, 0x73, 0x78, 0x79, 0x7d, 0x7e, 0x7f, 0x80,
    0x82, 0x83, 0x86, 0x89, 0x8a, 0x8c, 0x8d, 0x8e, 0x90, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9c, 0xa0,
    0xa1, 0xa2, 0xa5, 0xa6, 0xa7, 0xa9, 0xaa, 0xac, 0xae, 0xb0, 0xb1, 0xb4, 0xb5, 0xb6, 0xb8, 0xb9,
    0xbd, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc6, 0xca, 0xcc, 0xd0, 0xd1, 0xd4, 0xd5, 0xd7, 0xda, 0xdb,
    0xdc, 0xe3, 0xe5, 0xe8, 0xea, 0xed, 0xef, 0xf0, 0xf1, 0xf5, 0xf6, 0xf8, 0xfa, 0xfc, 0xfd, 0xfe,
];
const ANF_3: [u8; 123] = [
    0x02, 0x04, 0x05, 0x06, 0x0a, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x14, 0x1b, 0x20, 0x21, 0x23,
    0x25, 0x26, 0x28, 0x29, 0x2a, 0x2d, 0x2f, 0x32, 0x33, 0x34, 0x36, 0x37, 0x38, 0x3a, 0x3b, 0x3c,
    0x3e, 0x3f, 0x42, 0x43, 0x44, 0x45, 0x46, 0x49, 0x4e, 0x51, 0x53, 0x59, 0x5b, 0x5d, 0x5e, 0x63,
    0x64, 0x65, 0x66, 0x69, 0x6a, 0x6b, 0x6c, 0x6f, 0x71, 0x73, 0x75, 0x78, 0x79, 0x7a, 0x7b, 0x7d,
    0x7e, 0x80, 0x82, 0x83, 0x85, 0x88, 0x8a, 0x8e, 0x8f, 0x93, 0x94, 0x9d, 0xa0, 0xa2, 0xa7, 0xa8,
    0xa9, 0xad, 0xaf, 0xb1, 0xb2, 0xb3, 0xb4, 0xb6, 0xb7, 0xba, 0xbb, 0xbc, 0xbf, 0xc2, 0xc3, 0xc5,
    0xc7, 0xca, 0xcb, 0xcc, 0xcd, 0xd0, 0xd1, 0xd3, 0xd4, 0xd8, 0xda, 0xdf, 0xe1, 0xe4, 0xe5, 0xe7,
    0xe9, 0xeb, 0xed, 0xee, 0xef, 0xf4, 0xf5, 0xf7, 0xfa, 0xfb, 0xfc,
];
const ANF_4: [u8; 126] = [
    0x00, 0x02, 0x03, 0x04, 0x07, 0x0a, 0x0d, 0x0f, 0x10, 0x13, 0x14, 0x15, 0x16, 0x1a, 0x1b, 0x21,
    0x22, 0x24, 0x27, 0x29, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x32, 0x34, 0x37, 0x39, 0x3b, 0x3d, 0x3e,
    0x40, 0x42, 0x49, 0x4c, 0x4e, 0x4f, 0x50, 0x53, 0x54, 0x56, 0x58, 0x5a, 0x5b, 0x5d, 0x60, 0x63,
    0x64, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x72, 0x78, 0x7a, 0x7c, 0x7e, 0x80, 0x81, 0x82, 0x83, 0x84,
    0x85, 0x86, 0x87, 0x8c, 0x8f, 0x90, 0x91, 0x92, 0x96, 0x97, 0x99, 0x9b, 0x9c, 0x9d, 0xa0, 0xa5,
    0xa7, 0xa8, 0xa9, 0xab, 0xac, 0xad, 0xb1, 0xb2, 0xb4, 0xb5, 0xb7, 0xb9, 0xc0, 0xc2, 0xc4, 0xc6,
    0xc8, 0xca, 0xcb, 0xcc, 0xce, 0xd0, 0xd3, 0xd4, 0xd6, 0xd9, 0xdc, 0xdd, 0xde, 0xe4, 0xe5, 0xe8,
    0xe9, 0xea, 0xeb, 0xed, 0xf0, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xfa, 0xfb, 0xfc, 0xfe,
];
const ANF_5: [u8; 124] = [
    0x02, 0x05, 0x07, 0x09, 0x0a, 0x0b, 0x0c, 0x0f, 0x10, 0x13, 0x15, 0x1a, 0x1d, 0x1e, 0x22, 0x23,
    0x28, 0x2b, 0x2c, 0x2d, 0x2e, 0x32, 0x33, 0x34, 0x37, 0x39, 0x3a, 0x3d, 0x3f, 0x44, 0x45, 0x49,
    0x4a, 0x4c, 0x4d, 0x4f, 0x54, 0x55, 0x5a, 0x5d, 0x5e, 0x5f, 0x61, 0x66, 0x69, 0x6b, 0x6c, 0x6d,
    0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7f, 0x80, 0x84,
    0x85, 0x87, 0x89, 0x8e, 0x8f, 0x90, 0x96, 0x99, 0x9a, 0x9b, 0x9e, 0xa0, 0xa1, 0xa2, 0xa4, 0xa6,
    0xa7, 0xa8, 0xaa, 0xaf, 0xb1, 0xb2, 0xb4, 0xb6, 0xb7, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xc0,
    0xc3, 0xc4, 0xc6, 0xc9, 0xca, 0xcc, 0xcf, 0xd3, 0xd4, 0xd6, 0xd8, 0xd9, 0xdb, 0xdf, 0xe0, 0xe1,
    0xe2, 0xe3, 0xe8, 0xeb, 0xed, 0xef, 0xf0, 0xf5, 0xf7, 0xf9, 0xfc, 0xfe,
];
const ANF_6: [u8; 139] = [
    0x00, 0x01, 0x03, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0e, 0x0f, 0x10, 0x13, 0x16, 0x18, 0x19, 0x1b,
    0x1c, 0x1d, 0x20, 0x22, 0x25, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x33, 0x36, 0x39,
    0x3b, 0x3c, 0x42, 0x43, 0x46, 0x47, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x50, 0x51, 0x53, 0x55,
    0x57, 0x59, 0x5a, 0x5b, 0x5e, 0x5f, 0x61, 0x63, 0x64, 0x69, 0x6a, 0x6c, 0x6e, 0x70, 0x73, 0x75,
    0x78, 0x79, 0x7a, 0x7c, 0x7d, 0x7e, 0x82, 0x83, 0x86, 0x87, 0x89, 0x8b, 0x8c, 0x8e, 0x90, 0x92,
    0x93, 0x94, 0x96, 0x97, 0x98, 0x9d, 0x9e, 0xa2, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
    0xaf, 0xb0, 0xb1, 0xb2, 0xb4, 0xb6, 0xb7, 0xb9, 0xbb, 0xbd, 0xbf, 0xc0, 0xc1, 0xc3, 0xc6, 0xc7,
    0xc8, 0xcb, 0xcd, 0xce, 0xd0, 0xd2, 0xd4, 0xd6, 0xd7, 0xd9, 0xda, 0xdc, 0xe0, 0xe3, 0xe4, 0xe5,
    0xe6, 0xe7, 0xe8, 0xeb, 0xec, 0xf4, 0xf5, 0xf7, 0xf8, 0xf9, 0xfe,
];
const ANF_7: [u8; 124] = [
    0x00, 0x06, 0x07, 0x08, 0x09, 0x0e, 0x10, 0x12, 0x13, 0x15, 0x1c, 0x1d, 0x1e, 0x21, 0x22, 0x25,
    0x2a, 0x2c, 0x2d, 0x30, 0x31, 0x32, 0x35, 0x37, 0x38, 0x39, 0x3b, 0x3c, 0x3e, 0x40, 0x42, 0x44,
    0x45, 0x46, 0x47, 0x4b, 0x4c, 0x4e, 0x50, 0x52, 0x53, 0x54, 0x59, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    0x61, 0x64, 0x66, 0x68, 0x69, 0x6a, 0x6b, 0x6d, 0x6e, 0x6f, 0x73, 0x74, 0x75, 0x76, 0x79, 0x7a,
    0x7d, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8c, 0x90, 0x94, 0x95, 0x9b, 0x9e, 0xa0, 0xa6, 0xa8,
    0xaa, 0xae, 0xb3, 0xb5, 0xb8, 0xba, 0xbb, 0xbd, 0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc8,
    0xcb, 0xd3, 0xd4, 0xd6, 0xd7, 0xd8, 0xda, 0xdb, 0xdd, 0xde, 0xdf, 0xe0, 0xe2, 0xe3, 0xe7, 0xe9,
    0xeb, 0xec, 0xee, 0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf9, 0xfe,
];

const ANF: [&[u8]; 8] = [
    &ANF_0, &ANF_1, &ANF_2, &ANF_3, &ANF_4, &ANF_5, &ANF_6, &ANF_7,
];

/// 一个字 = 32 个切片（切片 i = 该字第 i 位，LSB 为 0）。
type Word = [u64; 32];

// Factor each ANF as low XOR (x[var] AND high), sharing identical subexpressions
// across all eight output bits. The circuit is constructed at compile time;
// every runtime index below comes from this public, immutable circuit.
#[derive(Clone, Copy)]
struct Gate {
    low: u16,
    high: u16,
    variable: u8,
}

struct Circuit {
    gates: [Gate; 2048],
    len: usize,
    outputs: [u16; 8],
}

const fn factor(coefficients: &[bool; 256], offset: usize, size: usize, circuit: &mut Circuit) -> u16 {
    if size == 1 {
        return coefficients[offset] as u16;
    }
    let half = size / 2;
    let low = factor(coefficients, offset, half, circuit);
    let high = factor(coefficients, offset + half, half, circuit);
    if high == 0 {
        return low;
    }
    let variable = half.trailing_zeros() as u8;
    if low == 0 && high == 1 {
        return variable as u16 + 2;
    }
    let mut i = 0;
    while i < circuit.len {
        let gate = circuit.gates[i];
        if gate.low == low && gate.high == high && gate.variable == variable {
            return (i + 10) as u16;
        }
        i += 1;
    }
    assert!(circuit.len < 2048);
    let result = (circuit.len + 10) as u16;
    circuit.gates[circuit.len] = Gate { low, high, variable };
    circuit.len += 1;
    result
}

const CIRCUIT: Circuit = {
    let mut circuit = Circuit {
        gates: [Gate { low: 0, high: 0, variable: 0 }; 2048],
        len: 0,
        outputs: [0; 8],
    };
    let mut bit = 0;
    while bit < 8 {
        let mut coefficients = [false; 256];
        let mut term = 0;
        while term < ANF[bit].len() {
            coefficients[ANF[bit][term] as usize] = true;
            term += 1;
        }
        circuit.outputs[bit] = factor(&coefficients, 0, 256, &mut circuit);
        bit += 1;
    }
    circuit
};

// Trim unused capacity from the runtime constant table.
const GATES: [Gate; CIRCUIT.len] = {
    let mut gates = [Gate { low: 0, high: 0, variable: 0 }; CIRCUIT.len];
    let mut i = 0;
    while i < CIRCUIT.len {
        gates[i] = CIRCUIT.gates[i];
        i += 1;
    }
    gates
};

#[inline(always)]
fn eval_gate<const INDEX: usize, T>(x: &[T; 8], values: &mut [T; CIRCUIT.len + 10])
where
    T: Copy + BitXor<Output = T> + BitAnd<Output = T>,
{
    // INDEX and the gate operands are compile-time constants. The public tail
    // guard disappears in optimized builds, including the padded final chunk.
    if INDEX < CIRCUIT.len {
        let gate = GATES[INDEX];
        values[INDEX + 10] = values[gate.low as usize]
            ^ (x[gate.variable as usize] & values[gate.high as usize]);
    }
}

const _: () = assert!(CIRCUIT.len <= 512);

/// 位切片 S 盒：8 个输入切片 → 8 个输出切片，全部异或/与，无查表、无分支。
#[inline(always)]
fn sbox_generic<T>(x: &[T; 8], zero: T, one: T) -> [T; 8]
where
    T: Copy + BitXor<Output = T> + BitAnd<Output = T>,
{
    let mut values = [zero; CIRCUIT.len + 10];
    values[1] = one;
    values[2..10].copy_from_slice(x);
    macro_rules! gates16 {
        ($base:expr) => {
            eval_gate::<{ $base }, T>(x, &mut values);
            eval_gate::<{ $base + 1 }, T>(x, &mut values);
            eval_gate::<{ $base + 2 }, T>(x, &mut values);
            eval_gate::<{ $base + 3 }, T>(x, &mut values);
            eval_gate::<{ $base + 4 }, T>(x, &mut values);
            eval_gate::<{ $base + 5 }, T>(x, &mut values);
            eval_gate::<{ $base + 6 }, T>(x, &mut values);
            eval_gate::<{ $base + 7 }, T>(x, &mut values);
            eval_gate::<{ $base + 8 }, T>(x, &mut values);
            eval_gate::<{ $base + 9 }, T>(x, &mut values);
            eval_gate::<{ $base + 10 }, T>(x, &mut values);
            eval_gate::<{ $base + 11 }, T>(x, &mut values);
            eval_gate::<{ $base + 12 }, T>(x, &mut values);
            eval_gate::<{ $base + 13 }, T>(x, &mut values);
            eval_gate::<{ $base + 14 }, T>(x, &mut values);
            eval_gate::<{ $base + 15 }, T>(x, &mut values);
        };
    }
    gates16!(0); gates16!(16); gates16!(32); gates16!(48);
    gates16!(64); gates16!(80); gates16!(96); gates16!(112);
    gates16!(128); gates16!(144); gates16!(160); gates16!(176);
    gates16!(192); gates16!(208); gates16!(224); gates16!(240);
    gates16!(256); gates16!(272); gates16!(288); gates16!(304);
    gates16!(320); gates16!(336); gates16!(352); gates16!(368);
    gates16!(384); gates16!(400); gates16!(416); gates16!(432);
    gates16!(448); gates16!(464); gates16!(480); gates16!(496);
    let mut out = [zero; 8];
    for i in 0..8 {
        out[i] = values[CIRCUIT.outputs[i] as usize];
    }
    out
}

#[inline]
fn sbox(x: &[u64; 8]) -> [u64; 8] {
    sbox_generic(x, 0, u64::MAX)
}

/// Four independent bytes in a u32 share the same Boolean circuit. Each
/// plane uses bit positions 0,8,16,24; the Boolean constant one is their mask.
#[inline]
fn tau_scalar(value: u32) -> u32 {
    const MASK: u32 = 0x0101_0101;
    let mut planes = [0u32; 8];
    for bit in 0..8 {
        planes[bit] = (value >> bit) & MASK;
    }
    let transformed = sbox_generic(&planes, 0, MASK);
    let mut result = 0;
    for bit in 0..8 {
        result |= transformed[bit] << bit;
    }
    result
}

#[cfg(test)]
fn sbox_circuit_reference(x: &[u64; 8]) -> [u64; 8] {
    let mut values = [0u64; CIRCUIT.len + 10];
    values[1] = u64::MAX;
    values[2..10].copy_from_slice(x);
    for (i, gate) in GATES.iter().enumerate() {
        values[i + 10] = values[gate.low as usize]
            ^ (x[gate.variable as usize] & values[gate.high as usize]);
    }
    let mut out = [0; 8];
    for i in 0..8 {
        out[i] = values[CIRCUIT.outputs[i] as usize];
    }
    out
}

#[cfg(test)]
fn sbox_anf_reference(x: &[u64; 8]) -> [u64; 8] {
    // 所有单项式 m[mask] = AND_{i ∈ mask} x[i]；m[0] = 1（空积）。
    let mut m = [0u64; 256];
    m[0] = u64::MAX;
    let mut mask = 1usize;
    while mask < 256 {
        let low = mask & mask.wrapping_neg();
        let bit = low.trailing_zeros() as usize;
        m[mask] = m[mask ^ low] & x[bit];
        mask += 1;
    }
    let mut out = [0u64; 8];
    for (j, terms) in ANF.iter().enumerate() {
        let mut acc = 0u64;
        for &t in terms.iter() {
            acc ^= m[t as usize];
        }
        out[j] = acc;
    }
    out
}

/// `tau`：对一个 32 位字（大端）的 4 个字节各做一次 S 盒。
/// 字节 k 占切片 `[24-8k, 31-8k]`，其中低切片是字节的低位。
#[inline]
fn tau(w: &Word) -> Word {
    let mut out = [0u64; 32];
    for byte in 0..4 {
        let base = 24 - 8 * byte;
        let mut inp = [0u64; 8];
        for i in 0..8 {
            inp[i] = w[base + i];
        }
        let r = sbox(&inp);
        for i in 0..8 {
            out[base + i] = r[i];
        }
    }
    out
}

/// 循环左移一个位切片字：`rotl32` 的第 i 位 = 原第 `(i - r) mod 32` 位。
#[inline]
fn rotl(w: &Word, r: usize) -> Word {
    let mut out = [0u64; 32];
    for i in 0..32 {
        out[i] = w[(i + 32 - r) % 32];
    }
    out
}

/// 把公开标量 `v` 异或进一个位切片字（按位展成全 0/全 1 掩码，无分支）。
#[inline]
fn xor_u32(w: &mut Word, v: u32) {
    for bit in 0..32 {
        let m = 0u64.wrapping_sub(((v >> bit) & 1) as u64);
        w[bit] ^= m;
    }
}

/// 线性层：`L(T) = T ⊕ rotl(T,2) ⊕ rotl(T,10) ⊕ rotl(T,18) ⊕ rotl(T,24)`。
#[inline]
fn l_layer(t: &Word) -> Word {
    let a = rotl(t, 2);
    let b = rotl(t, 10);
    let c = rotl(t, 18);
    let d = rotl(t, 24);
    let mut out = [0u64; 32];
    for i in 0..32 {
        out[i] = t[i] ^ a[i] ^ b[i] ^ c[i] ^ d[i];
    }
    out
}

/// 轮函数输入合成 `X[i+1] ⊕ X[i+2] ⊕ X[i+3]`。
#[inline]
fn xor3(a: &Word, b: &Word, c: &Word) -> Word {
    let mut out = [0u64; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i] ^ c[i];
    }
    out
}

const FK: [u32; 4] = [0xa3b1_bac6, 0x56aa_3350, 0x677d_9197, 0xb270_22dc];
const CK: [u32; 32] = [
    0x0007_0e15, 0x1c23_2a31, 0x383f_464d, 0x545b_6269, 0x7077_7e85, 0x8c93_9aa1, 0xa8af_b6bd,
    0xc4cb_d2d9, 0xe0e7_eef5, 0xfc03_0a11, 0x181f_262d, 0x343b_4249, 0x5057_5e65, 0x6c73_7a81,
    0x888f_969d, 0xa4ab_b2b9, 0xc0c7_ced5, 0xdce3_eaf1, 0xf8ff_060d, 0x141b_2229, 0x3037_3e45,
    0x4c53_5a61, 0x686f_767d, 0x848b_9299, 0xa0a7_aeb5, 0xbcc3_cad1, 0xd8df_e6ed, 0xf4fb_0209,
    0x1017_1e25, 0x2c33_3a41, 0x484f_565d, 0x646b_7279,
];

/// 常量时间密钥扩展：一个 u32 的四字节并行布尔 S 盒，无秘密索引查表。
fn round_keys(key: &Sm4Key) -> [u32; 32] {
    let mut k = [0u32; 4];
    for i in 0..4 {
        let w = u32::from_be_bytes(key.0[i * 4..i * 4 + 4].try_into().expect("word")) ^ FK[i];
        k[i] = w;
    }
    let mut rk = [0u32; 32];
    for i in 0..32 {
        let slot = i & 3;
        let t = tau_scalar(k[(i + 1) & 3] ^ k[(i + 2) & 3] ^ k[(i + 3) & 3] ^ CK[i]);
        k[slot] ^= t ^ t.rotate_left(13) ^ t.rotate_left(23);
        rk[i] = k[slot];
    }
    k.zeroize();
    rk
}

/// Swap fixed-size bit fields between publicly selected row pairs.
#[inline(always)]
fn transpose_stage<const SHIFT: usize, const MASK: u64>(rows: &mut [u64; LANES]) {
    for base in (0..LANES).step_by(2 * SHIFT) {
        for offset in 0..SHIFT {
            let left = base + offset;
            let right = left + SHIFT;
            let swap = ((rows[left] >> SHIFT) ^ rows[right]) & MASK;
            rows[left] ^= swap << SHIFT;
            rows[right] ^= swap;
        }
    }
}

/// LSB-oriented 64x64 transpose: out[column].bit(row) = in[row].bit(column).
/// Six public butterfly stages, with no data-dependent access or branching.
#[inline]
fn transpose64(rows: &mut [u64; LANES]) {
    transpose_stage::<32, 0x0000_0000_ffff_ffff>(rows);
    transpose_stage::<16, 0x0000_ffff_0000_ffff>(rows);
    transpose_stage::<8, 0x00ff_00ff_00ff_00ff>(rows);
    transpose_stage::<4, 0x0f0f_0f0f_0f0f_0f0f>(rows);
    transpose_stage::<2, 0x3333_3333_3333_3333>(rows);
    transpose_stage::<1, 0x5555_5555_5555_5555>(rows);
}

/// 对恰好 [`LANES`] 个分组做位切片加/解密。方向是公开参数。
fn run(rk: &[u32; 32], blocks: &mut [[u8; BLOCK_LEN]; LANES], decrypt: bool) {
    let mut x = [[0u64; 32]; 4];
    let mut rows = [0u64; LANES];
    // All 64 rows are overwritten before each transpose. Upper 32 input bits
    // are zero, so only the first 32 transposed columns form a word.
    for word in 0..4 {
        for (row, block) in rows.iter_mut().zip(blocks.iter()) {
            *row = u32::from_be_bytes(block[word * 4..word * 4 + 4].try_into().expect("word")) as u64;
        }
        transpose64(&mut rows);
        x[word].copy_from_slice(&rows[..32]);
    }
    for i in 0..32 {
        let slot = i & 3;
        let mut w = xor3(&x[(i + 1) & 3], &x[(i + 2) & 3], &x[(i + 3) & 3]);
        xor_u32(&mut w, rk[if decrypt { 31 - i } else { i }]);
        let t = tau(&w);
        let l = l_layer(&t);
        for b in 0..32 {
            x[slot][b] ^= l[b];
        }
    }
    // A transpose is its own inverse; restore X35..X32 big-endian words.
    for word in 0..4 {
        rows[..32].copy_from_slice(&x[3 - word]);
        rows[32..].fill(0);
        transpose64(&mut rows);
        for (row, block) in rows.iter().zip(blocks.iter_mut()) {
            block[word * 4..word * 4 + 4].copy_from_slice(&(*row as u32).to_be_bytes());
        }
    }
    rows.zeroize();
    x.zeroize();
}

/// Packed-byte scalar CT path for very short public block counts.
fn crypt_small(rk: &[u32; 32], blocks: &mut [[u8; BLOCK_LEN]], decrypt: bool) {
    for block in blocks {
        let mut x = [0u32; 4];
        for word in 0..4 {
            x[word] = u32::from_be_bytes(block[word * 4..word * 4 + 4].try_into().expect("word"));
        }
        for round in 0..32 {
            let t = tau_scalar(x[(round + 1) & 3] ^ x[(round + 2) & 3] ^ x[(round + 3) & 3]
                ^ rk[if decrypt { 31 - round } else { round }]);
            x[round & 3] ^= t ^ t.rotate_left(2) ^ t.rotate_left(10) ^ t.rotate_left(18) ^ t.rotate_left(24);
        }
        for word in 0..4 {
            block[word * 4..word * 4 + 4].copy_from_slice(&x[3 - word].to_be_bytes());
        }
        x.zeroize();
    }
}

fn crypt_prepared(rk: &[u32; 32], blocks: &mut [[u8; BLOCK_LEN]], decrypt: bool) {
    for chunk in blocks.chunks_mut(LANES) {
        let n = chunk.len();
        if n <= 3 {
            crypt_small(rk, chunk, decrypt);
        } else if n == LANES {
            run(rk, chunk.try_into().expect("len == LANES"), decrypt);
        } else {
            // 末尾不足一组：复制首车道补齐，算完只取回前 n 个。
            // 车道之间彼此独立，重复车道不影响真实结果；分组数公开，不引入秘密相关分支。
            let mut tmp = [[0u8; BLOCK_LEN]; LANES];
            tmp[..n].copy_from_slice(chunk);
            let first = tmp[0];
            for slot in tmp.iter_mut().skip(n) {
                *slot = first;
            }
            run(rk, &mut tmp, decrypt);
            chunk.copy_from_slice(&tmp[..n]);
            tmp.zeroize();
        }
    }
}

/// Reusable constant-time SM4 key schedule (128 bytes, no allocation).
/// Creation uses the same secret-index-free S-box as batch encryption.
/// The owned round keys are zeroized on drop; no implicit global secret cache.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Sm4CtKey {
    round_keys: [u32; 32],
}

impl Sm4CtKey {
    /// Expand a borrowed raw key into an independently owned schedule.
    pub fn new(key: &Sm4Key) -> Self {
        Self { round_keys: round_keys(key) }
    }

    /// Constant-time single-block encryption using the packed-byte circuit.
    pub fn encrypt_block(&self, input: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut output = *input;
        crypt_small(&self.round_keys, core::slice::from_mut(&mut output), false);
        output
    }

    /// Constant-time single-block decryption using the same owned schedule.
    pub fn decrypt_block(&self, input: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut output = *input;
        crypt_small(&self.round_keys, core::slice::from_mut(&mut output), true);
        output
    }

    /// Encrypt in place, reusing the schedule; the block count is public.
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_LEN]]) {
        if blocks.len() <= 3 {
            crypt_small(&self.round_keys, blocks, false);
        } else {
            crypt_prepared(&self.round_keys, blocks, false);
        }
    }

    /// Decrypt in place without copying/reversing the owned schedule.
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_LEN]]) {
        if blocks.len() <= 3 {
            crypt_small(&self.round_keys, blocks, true);
        } else {
            crypt_prepared(&self.round_keys, blocks, true);
        }
    }
}

/// 常量时间 SM4 批量加密；等价于 [`super::encrypt_blocks`] 的输出。
pub fn encrypt_blocks(key: &Sm4Key, blocks: &mut [[u8; BLOCK_LEN]]) {
    if blocks.is_empty() { return; }
    Sm4CtKey::new(key).encrypt_blocks(blocks);
}

/// 常量时间 SM4 批量解密。
pub fn decrypt_blocks(key: &Sm4Key, blocks: &mut [[u8; BLOCK_LEN]]) {
    if blocks.is_empty() { return; }
    Sm4CtKey::new(key).decrypt_blocks(blocks);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decrypt_block, encrypt_blocks_reference};

    #[test]
    fn scalar_and_bulk_ct_paths_agree() {
        let mut random = rng(0x5343_414c_4152_4354);
        for _ in 0..16 {
            let mut bytes = [0; 16];
            random(&mut bytes);
            let key = Sm4Key(bytes);
            let prepared = Sm4CtKey::new(&key);
            let mut plain = [[0; BLOCK_LEN]; LANES];
            for block in &mut plain { random(block); }
            let mut expected = plain;
            encrypt_blocks_reference(&key, &mut expected);
            let mut scalar = plain;
            crypt_small(&prepared.round_keys, &mut scalar, false);
            let mut bulk = plain;
            run(&prepared.round_keys, &mut bulk, false);
            assert_eq!(scalar, expected);
            assert_eq!(bulk, expected);
            for lane in 0..LANES {
                assert_eq!(prepared.encrypt_block(&plain[lane]), expected[lane]);
                assert_eq!(prepared.decrypt_block(&expected[lane]), plain[lane]);
            }
            crypt_small(&prepared.round_keys, &mut scalar, true);
            run(&prepared.round_keys, &mut bulk, true);
            assert_eq!(scalar, plain);
            assert_eq!(bulk, plain);
        }
    }

    #[test]
    fn transpose_matches_all_basis_positions_and_reference() {
        for row in 0..LANES {
            for bit in 0..LANES {
                let mut matrix = [0; LANES];
                matrix[row] = 1 << bit;
                let mut expected = [0; LANES];
                expected[bit] = 1 << row;
                transpose64(&mut matrix);
                assert_eq!(matrix, expected, "row={row}, bit={bit}");
            }
        }
        let mut random = rng(0x5452_414e_5350_4f53);
        for _ in 0..64 {
            let mut matrix = [0; LANES];
            for row in &mut matrix {
                let mut bytes = [0; 8];
                random(&mut bytes);
                *row = u64::from_le_bytes(bytes);
            }
            let original = matrix;
            let mut expected = [0; LANES];
            for row in 0..LANES {
                for bit in 0..LANES {
                    expected[bit] |= ((original[row] >> bit) & 1) << row;
                }
            }
            transpose64(&mut matrix);
            assert_eq!(matrix, expected);
            transpose64(&mut matrix);
            assert_eq!(matrix, original);
        }
    }

    #[test]
    fn packed_byte_sbox_matches_reference() {
        for byte in 0u16..256 {
            let b = byte as u8;
            let word = u32::from_be_bytes([b, b ^ 0x55, b.rotate_left(1), !b]);
            assert_eq!(tau_scalar(word), crate::tau(word));
        }
        let mut random = rng(0x5041_434b_4544);
        for _ in 0..4096 {
            let mut bytes = [0; 4];
            random(&mut bytes);
            let word = u32::from_be_bytes(bytes);
            assert_eq!(tau_scalar(word), crate::tau(word));
        }
    }

    #[test]
    fn prepared_key_random_keys_reuse_and_boundaries() {
        assert_eq!(core::mem::size_of::<Sm4CtKey>(), 128);
        let mut random = rng(0x5052_4550_4152_4544);
        for _ in 0..16 {
            let mut bytes = [0; 16];
            random(&mut bytes);
            let key = Sm4Key(bytes);
            let prepared = Sm4CtKey::new(&key);
            assert_eq!(prepared.round_keys, crate::round_keys(&key).0);
            for count in [0, 1, 2, 3, 4, 8, 63, 64, 65, 66, 67, 68, 127, 128, 129, 130, 131, 132, 200] {
                let mut plaintext = vec![[0; BLOCK_LEN]; count];
                for block in &mut plaintext { random(block); }
                let mut expected = plaintext.clone();
                encrypt_blocks_reference(&key, &mut expected);
                // Reuse the same immutable context repeatedly, both directions.
                for _ in 0..2 {
                    let mut actual = plaintext.clone();
                    prepared.encrypt_blocks(&mut actual);
                    assert_eq!(actual, expected);
                    prepared.decrypt_blocks(&mut actual);
                    assert_eq!(actual, plaintext);
                }
            }
        }
    }

    #[test]
    fn prepared_key_explicit_zeroize_clears_schedule() {
        let mut prepared = Sm4CtKey::new(&gb_key());
        assert!(prepared.round_keys.iter().any(|word| *word != 0));
        prepared.zeroize();
        assert_eq!(prepared.round_keys, [0; 32]);
    }

    #[test]
    fn factored_circuit_matches_anf_mixed_lanes() {
        for (i, gate) in GATES.iter().enumerate() {
            assert!((gate.low as usize) < i + 10);
            assert!((gate.high as usize) < i + 10);
            assert!(gate.variable < 8);
        }
        let mut random = rng(0x414e_465f_4441_47);
        for _ in 0..256 {
            let mut input = [0; 8];
            for plane in &mut input {
                let mut bytes = [0; 8];
                random(&mut bytes);
                *plane = u64::from_le_bytes(bytes);
            }
            assert_eq!(sbox(&input), sbox_anf_reference(&input));
            assert_eq!(sbox(&input), sbox_circuit_reference(&input));
        }
        eprintln!("SM4 factored gates={}, scratch_bytes={}", GATES.len(), (GATES.len() + 10) * 8);
    }

    fn rng(mut seed: u64) -> impl FnMut(&mut [u8]) {
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (seed >> 33) as u8;
            }
        }
    }

    fn gb_key() -> Sm4Key {
        Sm4Key(
            hex::decode("0123456789abcdeffedcba9876543210")
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn sbox_matches_table() {
        // 逐字节验证位切片 S 盒与查表版一致：把 8 个输入比特展成 8 个切片。
        for x in 0u32..256 {
            let mut inp = [0u64; 8];
            for i in 0..8 {
                inp[i] = 0u64.wrapping_sub(((x >> i) & 1) as u64);
            }
            let out = sbox(&inp);
            let mut y = 0u32;
            for i in 0..8 {
                y |= ((out[i] & 1) as u32) << i;
            }
            assert_eq!(y, crate::SBOX[x as usize] as u32, "sbox({x:#04x})");
        }
    }

    #[test]
    fn single_block_matches_reference() {
        let key = gb_key();
        let mut got = [hex::decode("0123456789abcdeffedcba9876543210").unwrap()
            .try_into()
            .unwrap()];
        encrypt_blocks(&key, &mut got);
        assert_eq!(
            hex::encode(got[0]),
            "681edf34d206965e86b3e94f536e4246"
        );
    }

    #[test]
    fn batch_matches_reference_all_lengths() {
        let key = gb_key();
        let mut r = rng(0x5124_2026);
        // 覆盖 0 余数、1..63、正好 64、64+余数等多种分组边界。
        for &n in &[1usize, 2, 31, 63, 64, 65, 127, 128, 129, 130, 200] {
            let mut plain = vec![[0u8; BLOCK_LEN]; n];
            for blk in plain.iter_mut() {
                r(blk);
            }
            let mut expect = plain.clone();
            encrypt_blocks_reference(&key, &mut expect);

            let mut got = plain.clone();
            encrypt_blocks(&key, &mut got);
            assert_eq!(got, expect, "encrypt n={n}");

            let mut back = got.clone();
            decrypt_blocks(&key, &mut back);
            assert_eq!(back, plain, "decrypt n={n}");
        }
    }

    #[test]
    fn decrypt_matches_reference() {
        let key = gb_key();
        let mut r = rng(0xC0FF_EE01);
        let mut blocks = vec![[0u8; BLOCK_LEN]; 70];
        for blk in blocks.iter_mut() {
            r(blk);
        }
        // 与单块 API 逐块对照
        let expected: Vec<[u8; BLOCK_LEN]> =
            blocks.iter().map(|b| decrypt_block(&key, b)).collect();
        let mut got = blocks.clone();
        decrypt_blocks(&key, &mut got);
        assert_eq!(got, expected);
        // 解密能还原参考加密的结果
        let mut cipher = blocks.clone();
        encrypt_blocks_reference(&key, &mut cipher);
        let mut back = cipher.clone();
        decrypt_blocks(&key, &mut back);
        assert_eq!(back, blocks);
    }
}
