//! SM4 block cipher (GB/T 32907-2016) with OFB and GCM modes.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

mod bitslice;

/// 常量时间（位切片）SM4 批量解密。
pub use bitslice::decrypt_blocks as decrypt_blocks_constant_time;
/// 常量时间（位切片）SM4 批量加密，抗缓存时序（无秘密索引查表）。
pub use bitslice::encrypt_blocks as encrypt_blocks_constant_time;
/// 可复用且析构时清零的常量时间 SM4 轮密钥。
pub use bitslice::Sm4CtKey;

pub const BLOCK_LEN: usize = 16;
pub const KEY_LEN: usize = 16;
pub const GCM_TAG_LEN: usize = 16;

const SBOX: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];
const FK: [u32; 4] = [0xa3b1_bac6, 0x56aa_3350, 0x677d_9197, 0xb270_22dc];
const CK: [u32; 32] = [
    0x0007_0e15,
    0x1c23_2a31,
    0x383f_464d,
    0x545b_6269,
    0x7077_7e85,
    0x8c93_9aa1,
    0xa8af_b6bd,
    0xc4cb_d2d9,
    0xe0e7_eef5,
    0xfc03_0a11,
    0x181f_262d,
    0x343b_4249,
    0x5057_5e65,
    0x6c73_7a81,
    0x888f_969d,
    0xa4ab_b2b9,
    0xc0c7_ced5,
    0xdce3_eaf1,
    0xf8ff_060d,
    0x141b_2229,
    0x3037_3e45,
    0x4c53_5a61,
    0x686f_767d,
    0x848b_9299,
    0xa0a7_aeb5,
    0xbcc3_cad1,
    0xd8df_e6ed,
    0xf4fb_0209,
    0x1017_1e25,
    0x2c33_3a41,
    0x484f_565d,
    0x646b_7279,
];

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Sm4Key(pub [u8; KEY_LEN]);

#[derive(Zeroize, ZeroizeOnDrop)]
struct RoundKeys([u32; 32]);

fn tau(x: u32) -> u32 {
    let b = x.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

fn round_keys(key: &Sm4Key) -> RoundKeys {
    let mut k = [0u32; 36];
    for i in 0..4 {
        k[i] = u32::from_be_bytes(key.0[i * 4..i * 4 + 4].try_into().expect("word")) ^ FK[i];
    }
    let mut rk = [0u32; 32];
    for i in 0..32 {
        let b = tau(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i]);
        let t = b ^ b.rotate_left(13) ^ b.rotate_left(23);
        k[i + 4] = k[i] ^ t;
        rk[i] = k[i + 4];
    }
    RoundKeys(rk)
}

fn crypt_block(rk: &[u32; 32], input: &[u8; 16], decrypt: bool) -> [u8; 16] {
    let mut x = [0u32; 36];
    for i in 0..4 {
        x[i] = u32::from_be_bytes(input[i * 4..i * 4 + 4].try_into().expect("word"));
    }
    for i in 0..32 {
        let key = if decrypt { rk[31 - i] } else { rk[i] };
        let b = tau(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ key);
        let t = b ^ b.rotate_left(2) ^ b.rotate_left(10) ^ b.rotate_left(18) ^ b.rotate_left(24);
        x[i + 4] = x[i] ^ t;
    }
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&x[35 - i].to_be_bytes());
    }
    x.zeroize();
    out
}

/// Portable single-block reference implementation. The S-box uses secret-indexed lookups.
pub fn encrypt_block(key: &Sm4Key, input: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    let rk = round_keys(key);
    crypt_block(&rk.0, input, false)
}

pub fn decrypt_block(key: &Sm4Key, input: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    let rk = round_keys(key);
    crypt_block(&rk.0, input, true)
}

/// Encrypts independent blocks with the portable implementation and one key schedule.
pub fn encrypt_blocks_reference(key: &Sm4Key, blocks: &mut [[u8; BLOCK_LEN]]) {
    let rk = round_keys(key);
    for block in blocks {
        *block = crypt_block(&rk.0, block, false);
    }
}

pub fn encrypt_blocks(key: &Sm4Key, blocks: &mut [[u8; BLOCK_LEN]]) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            unsafe { encrypt_blocks_avx2(key, blocks) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { encrypt_blocks_neon(key, blocks) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    for block in blocks {
        *block = encrypt_block(key, block);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn encrypt_blocks_avx2(key: &Sm4Key, blocks: &mut [[u8; BLOCK_LEN]]) {
    use std::arch::x86_64::*;
    let rk = round_keys(key);
    let (groups, remainder) = blocks.as_chunks_mut::<8>();
    for group in groups {
        let mut x = [[0u32; 8]; 4];
        for (lane, block) in group.iter().enumerate() {
            for word in 0..4 {
                x[word][lane] =
                    u32::from_be_bytes(block[word * 4..word * 4 + 4].try_into().unwrap());
            }
        }
        for i in 0..32 {
            let a = _mm256_loadu_si256(x[i % 4].as_ptr() as *const __m256i);
            let b = _mm256_loadu_si256(x[(i + 1) % 4].as_ptr() as *const __m256i);
            let c = _mm256_loadu_si256(x[(i + 2) % 4].as_ptr() as *const __m256i);
            let d = _mm256_loadu_si256(x[(i + 3) % 4].as_ptr() as *const __m256i);
            let t = _mm256_xor_si256(b, _mm256_xor_si256(c, d));
            let mut lanes = [0u32; 8];
            _mm256_storeu_si256(lanes.as_mut_ptr() as *mut __m256i, t);
            let transformed = lanes.map(|v| tau(v ^ rk.0[i]));
            let v = _mm256_loadu_si256(transformed.as_ptr() as *const __m256i);
            let rol = |v: __m256i, n: i32| {
                _mm256_or_si256(
                    _mm256_sllv_epi32(v, _mm256_set1_epi32(n)),
                    _mm256_srlv_epi32(v, _mm256_set1_epi32(32 - n)),
                )
            };
            let l = _mm256_xor_si256(
                _mm256_xor_si256(rol(v, 2), rol(v, 10)),
                _mm256_xor_si256(rol(v, 18), rol(v, 24)),
            );
            _mm256_storeu_si256(
                x[i % 4].as_mut_ptr() as *mut __m256i,
                _mm256_xor_si256(a, _mm256_xor_si256(v, l)),
            );
        }
        for (lane, block) in group.iter_mut().enumerate() {
            for word in 0..4 {
                block[word * 4..word * 4 + 4]
                    .copy_from_slice(&x[(35 - word) % 4][lane].to_be_bytes());
            }
        }
    }
    for block in remainder {
        *block = crypt_block(&rk.0, block, false);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn encrypt_blocks_neon(key: &Sm4Key, blocks: &mut [[u8; BLOCK_LEN]]) {
    use std::arch::aarch64::*;
    let rk = round_keys(key);
    let (groups, remainder) = blocks.as_chunks_mut::<4>();
    for group in groups {
        let mut x = [[0u32; 4]; 4];
        for (lane, block) in group.iter().enumerate() {
            for word in 0..4 {
                x[word][lane] =
                    u32::from_be_bytes(block[word * 4..word * 4 + 4].try_into().unwrap());
            }
        }
        for i in 0..32 {
            let a = vld1q_u32(x[i % 4].as_ptr());
            let b = vld1q_u32(x[(i + 1) % 4].as_ptr());
            let c = vld1q_u32(x[(i + 2) % 4].as_ptr());
            let d = vld1q_u32(x[(i + 3) % 4].as_ptr());
            let t = veorq_u32(b, veorq_u32(c, d));
            let mut lanes = [0u32; 4];
            vst1q_u32(lanes.as_mut_ptr(), t);
            let transformed = lanes.map(|v| tau(v ^ rk.0[i]));
            let v = vld1q_u32(transformed.as_ptr());
            let rol = |v: uint32x4_t, n: i32| {
                vorrq_u32(
                    vshlq_u32(v, vdupq_n_s32(n)),
                    vshlq_u32(v, vdupq_n_s32(n - 32)),
                )
            };
            let l = veorq_u32(
                veorq_u32(rol(v, 2), rol(v, 10)),
                veorq_u32(rol(v, 18), rol(v, 24)),
            );
            vst1q_u32(x[i % 4].as_mut_ptr(), veorq_u32(a, veorq_u32(v, l)));
        }
        for (lane, block) in group.iter_mut().enumerate() {
            for word in 0..4 {
                block[word * 4..word * 4 + 4]
                    .copy_from_slice(&x[(35 - word) % 4][lane].to_be_bytes());
            }
        }
    }
    for block in remainder {
        *block = crypt_block(&rk.0, block, false);
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Ofb {
    key: Sm4Key,
    feedback: [u8; 16],
    stream: Vec<u8>,
    read_pos: usize,
}

impl Ofb {
    pub fn new(key: Sm4Key, iv: [u8; BLOCK_LEN]) -> Self {
        Self {
            key,
            feedback: iv,
            stream: Vec::new(),
            read_pos: 0,
        }
    }

    pub fn prefetch_stream(&mut self, n: usize) {
        while self.stream.len().saturating_sub(self.read_pos) < n {
            self.feedback = encrypt_block(&self.key, &self.feedback);
            self.stream.extend_from_slice(&self.feedback);
        }
    }

    pub fn apply(&mut self, buf: &mut [u8]) {
        self.prefetch_stream(buf.len());
        let len = buf.len();
        for (b, k) in buf
            .iter_mut()
            .zip(&self.stream[self.read_pos..self.read_pos + len])
        {
            *b ^= *k;
        }
        self.read_pos += len;
        if self.read_pos >= BLOCK_LEN * 8 {
            self.stream.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Gcm {
    round_keys: RoundKeys,
    h: [u8; 16],
}

impl Gcm {
    pub fn new(key: Sm4Key) -> Self {
        let zero = [0u8; 16];
        // Expand once per session. RoundKeys and H are cleared on drop;
        // the consumed raw key is cleared when this constructor returns.
        let round_keys = round_keys(&key);
        let h = crypt_block(&round_keys.0, &zero, false);
        Self { round_keys, h }
    }

    /// GCM 认证标签：`T = GHASH_H(A, C) ⊕ E(K, J0)`。
    ///
    /// ⚠️ `E(K, J0)` **必须随 IV 变化**（`J0 = IV ‖ 0^31 ‖ 1`）。
    /// 早先的实现把它预先算成与 IV 无关的常量 `E(K, 0^96 ‖ 1)`，
    /// 导致标签不再覆盖 IV：攻击者篡改 IV 就能可控地改变 CTR 密钥流、
    /// 翻转明文，而标签校验照样通过——AEAD 的完整性保证完全失效。
    /// 回归用例见 `tests::gcm_tag_covers_iv`。
    fn tag(&self, j0: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; GCM_TAG_LEN] {
        let mut s = ghash(&self.h, aad, ciphertext);
        xor_block(&mut s, &crypt_block(&self.round_keys.0, j0, false));
        s
    }

    pub fn seal(
        &self,
        iv: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, [u8; GCM_TAG_LEN]) {
        let j0 = j0(iv);
        let ciphertext = self.ctr(&j0, plaintext);
        let tag = self.tag(&j0, aad, &ciphertext);
        (ciphertext, tag)
    }

    pub fn open(
        &self,
        iv: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; GCM_TAG_LEN],
    ) -> Option<Vec<u8>> {
        let j0 = j0(iv);
        let expected = self.tag(&j0, aad, ciphertext);
        if !bool::from(expected.ct_eq(tag)) {
            return None;
        }
        Some(self.ctr(&j0, ciphertext))
    }

    fn ctr(&self, j0: &[u8; 16], input: &[u8]) -> Vec<u8> {
        let mut counter = *j0;
        let mut out = Vec::with_capacity(input.len());
        for chunk in input.chunks(16) {
            inc32(&mut counter);
            let stream = crypt_block(&self.round_keys.0, &counter, false);
            out.extend(chunk.iter().zip(stream).map(|(a, b)| a ^ b));
        }
        out
    }
}

fn j0(iv: &[u8; 12]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..12].copy_from_slice(iv);
    out[15] = 1;
    out
}

fn inc32(counter: &mut [u8; 16]) {
    let n = u32::from_be_bytes(counter[12..].try_into().unwrap()).wrapping_add(1);
    counter[12..].copy_from_slice(&n.to_be_bytes());
}

fn xor_block(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    for data in [aad, ciphertext] {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            xor_block(&mut y, &block);
            y = gf_mul(&y, h);
        }
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).wrapping_mul(8).to_be_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).wrapping_mul(8).to_be_bytes());
    xor_block(&mut y, &lengths);
    gf_mul(&y, h)
}

fn gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    // GCM's big-endian bit order and reduction polynomial are unchanged.
    // Fixed rounds and masks avoid secret-indexed tables or branches.
    let x = u128::from_be_bytes(*x);
    let mut v = u128::from_be_bytes(*y);
    let mut z = 0u128;
    for bit in 0..128 {
        z ^= v & 0u128.wrapping_sub((x >> (127 - bit)) & 1);
        let mask = 0u128.wrapping_sub(v & 1);
        v = (v >> 1) ^ ((0xe1u128 << 120) & mask);
    }
    z.to_be_bytes()
}

#[cfg(test)]
fn gf_mul_reference(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for bit in 0..128 {
        let mask = 0u8.wrapping_sub((x[bit / 8] >> (7 - (bit % 8))) & 1);
        for i in 0..16 {
            z[i] ^= v[i] & mask;
        }
        let lsb = v[15] & 1;
        for i in (0..16).rev() {
            v[i] = (v[i] >> 1) | if i > 0 { (v[i - 1] & 1) << 7 } else { 0 };
        }
        v[0] ^= 0xe1 & 0u8.wrapping_sub(lsb);
    }
    z
}

#[cfg(test)]
mod tests {
    use super::*;

    // Retain the original bytewise GHASH and per-block key expansion as
    // an independent wire-compatibility reference for the optimized GCM.
    fn legacy_seal(
        key: &Sm4Key,
        h: &[u8; 16],
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
    ) -> (Vec<u8>, [u8; 16]) {
        let j = j0(iv);
        let mut counter = j;
        let mut out = Vec::with_capacity(input.len());
        for chunk in input.chunks(16) {
            inc32(&mut counter);
            let stream = encrypt_block(key, &counter);
            out.extend(chunk.iter().zip(stream).map(|(a, b)| a ^ b));
        }
        let mut tag = [0u8; 16];
        for data in [aad, &out[..]] {
            for chunk in data.chunks(16) {
                let mut block = [0u8; 16];
                block[..chunk.len()].copy_from_slice(chunk);
                xor_block(&mut tag, &block);
                tag = gf_mul_reference(&tag, h);
            }
        }
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&(aad.len() as u64).wrapping_mul(8).to_be_bytes());
        lengths[8..].copy_from_slice(&(out.len() as u64).wrapping_mul(8).to_be_bytes());
        xor_block(&mut tag, &lengths);
        tag = gf_mul_reference(&tag, h);
        xor_block(&mut tag, &encrypt_block(key, &j));
        (out, tag)
    }

    #[test]
    fn gcm_matches_legacy_wire_format_and_reuses_session() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut fill = |buf: &mut [u8]| {
            for byte in buf {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = seed as u8;
            }
        };
        for _ in 0..8 {
            let mut bytes = [0u8; 16];
            fill(&mut bytes);
            let key = Sm4Key(bytes);
            let gcm = Gcm::new(Sm4Key(bytes));
            for len in [0, 1, 15, 16, 17, 44, 45, 64, 128, 255, 1024] {
                let mut input = vec![0u8; len];
                fill(&mut input);
                for alen in [0, 8, 16, 17, 33] {
                    let mut aad = vec![0u8; alen];
                    let mut iv = [0u8; 12];
                    fill(&mut aad);
                    fill(&mut iv);
                    let expected = legacy_seal(&key, &gcm.h, &iv, &aad, &input);
                    assert_eq!(gcm.seal(&iv, &aad, &input), expected);
                    assert_eq!(
                        gcm.open(&iv, &aad, &expected.0, &expected.1),
                        Some(input.clone())
                    );
                    let mut bad_tag = expected.1;
                    bad_tag[15] ^= 1;
                    assert!(gcm.open(&iv, &aad, &expected.0, &bad_tag).is_none());
                }
            }
        }
    }

    #[test]
    fn ghash_wide_matches_bytewise_reference() {
        let mut seed = 0xabcdefu64;
        let mut next = || {
            let mut out = [0u8; 16];
            for byte in &mut out {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = seed as u8;
            }
            out
        };
        for bit in 0..128 {
            let mut x = [0u8; 16];
            x[bit / 8] = 1 << (bit % 8);
            let y = next();
            assert_eq!(gf_mul(&x, &y), gf_mul_reference(&x, &y));
        }
        for _ in 0..1024 {
            let (x, y) = (next(), next());
            assert_eq!(gf_mul(&x, &y), gf_mul_reference(&x, &y));
        }
    }

    #[test]
    fn gcm_zeroize_clears_prepared_key_and_hash_subkey() {
        let mut gcm = Gcm::new(gb_key());
        assert!(gcm.round_keys.0.iter().any(|&word| word != 0));
        gcm.zeroize();
        assert_eq!(gcm.round_keys.0, [0; 32]);
        assert_eq!(gcm.h, [0; 16]);
    }

    #[test]
    #[ignore = "paired legacy/production GCM seal benchmark"]
    fn gcm_paired_timing_probe() {
        use std::{hint::black_box, time::Instant};
        let key = gb_key();
        let gcm = Gcm::new(gb_key());
        let iv = [0x19; 12];
        let aad = [0u8; 8];
        for len in [44, 128, 1024] {
            let input = vec![0x55; len];
            let run = |legacy: bool| {
                let start = Instant::now();
                for _ in 0..4096 {
                    black_box(if legacy {
                        legacy_seal(
                            black_box(&key),
                            black_box(&gcm.h),
                            black_box(&iv),
                            black_box(&aad),
                            black_box(&input),
                        )
                    } else {
                        gcm.seal(black_box(&iv), black_box(&aad), black_box(&input))
                    });
                }
                start.elapsed().as_nanos() as f64 / 4096.0
            };
            run(true);
            run(false);
            for pair in 0..6 {
                let order = if pair % 2 == 0 {
                    [true, false, false, true]
                } else {
                    [false, true, true, false]
                };
                let mut totals = [0.0; 2];
                for legacy in order {
                    totals[usize::from(legacy)] += run(legacy) / 2.0;
                }
                println!(
                    "gcm len={len} pair={pair} legacy_ns={:.1} optimized_ns={:.1} ratio={:.6}",
                    totals[1],
                    totals[0],
                    totals[0] / totals[1]
                );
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
    fn gb_plain() -> [u8; 16] {
        hex::decode("0123456789abcdeffedcba9876543210")
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn vector_single_block() {
        assert_eq!(
            hex::encode(encrypt_block(&gb_key(), &gb_plain())),
            "681edf34d206965e86b3e94f536e4246"
        );
    }

    #[test]
    fn vector_million_rounds() {
        let key = gb_key();
        let mut buf = gb_plain();
        let rk = round_keys(&key);
        for _ in 0..1_000_000 {
            buf = crypt_block(&rk.0, &buf, false);
        }
        assert_eq!(hex::encode(buf), "595298c7c6fd271f0402f804c33d3f66");
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = gb_key();
        let pt = gb_plain();
        assert_eq!(decrypt_block(&key, &encrypt_block(&key, &pt)), pt);
    }

    #[test]
    fn batch_matches_single_blocks() {
        let key = gb_key();
        let mut blocks: Vec<[u8; 16]> = (0..17u8).map(|n| [n; 16]).collect();
        let expected: Vec<_> = blocks
            .iter()
            .map(|block| encrypt_block(&key, block))
            .collect();
        encrypt_blocks(&key, &mut blocks);
        assert_eq!(blocks, expected);
    }

    #[test]
    fn ofb_roundtrip() {
        let mut data = b"low-altitude telemetry frame...".to_vec();
        let orig = data.clone();
        let mut enc = Ofb::new(gb_key(), [7u8; 16]);
        enc.prefetch_stream(5);
        enc.apply(&mut data[..3]);
        enc.apply(&mut data[3..]);
        assert_ne!(data, orig);
        let mut dec = Ofb::new(gb_key(), [7u8; 16]);
        dec.apply(&mut data);
        assert_eq!(data, orig);
    }

    #[test]
    fn gcm_roundtrip_and_tamper_reject() {
        let gcm = Gcm::new(gb_key());
        let iv = [3u8; 12];
        let aad = b"mavlink-header";
        let pt = b"arm/disarm command";
        let (ct, tag) = gcm.seal(&iv, aad, pt);
        assert_eq!(gcm.open(&iv, aad, &ct, &tag).unwrap(), pt);
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        assert!(
            gcm.open(&iv, aad, &bad_ct, &tag).is_none(),
            "篡改密文必须拒绝"
        );

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(
            gcm.open(&iv, aad, &ct, &bad_tag).is_none(),
            "篡改标签必须拒绝"
        );

        assert!(
            gcm.open(&iv, b"other-header", &ct, &tag).is_none(),
            "篡改 AAD 必须拒绝"
        );
    }

    #[test]
    fn ghash_nist_known_answer() {
        let h: [u8; 16] = hex::decode("66e94bd4ef8a2c3b884cfa59ca342b2e")
            .unwrap()
            .try_into()
            .unwrap();
        let ciphertext: [u8; 16] = hex::decode("0388dace60b6a392f328c2b971b2fe78")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(ghash(&h, b"", &ciphertext)),
            "f38cbb1ad69223dcc3457ae5b6b0f885"
        );
    }

    /// 回归用例：认证标签必须覆盖 IV。
    ///
    /// 曾经的实现把 `E(K, J0)` 预先算成与 IV 无关的常量，于是同一份密文配任何
    /// IV 都能通过校验——攻击者据此篡改 IV，就能可控地翻转 CTR 密钥流、
    /// 改变明文而不被检测，等于 AEAD 的完整性保证失效。
    #[test]
    fn gcm_tag_covers_iv() {
        let gcm = Gcm::new(gb_key());
        let iv = [3u8; 12];
        let aad = b"mavlink-header";
        let pt = b"arm/disarm command";
        let (ct, tag) = gcm.seal(&iv, aad, pt);
        assert_eq!(gcm.open(&iv, aad, &ct, &tag).unwrap(), pt);

        // 只改 IV，密文与标签原样送进去，必须拒绝
        let mut other_iv = iv;
        other_iv[0] ^= 1;
        assert!(
            gcm.open(&other_iv, aad, &ct, &tag).is_none(),
            "篡改 IV 首字节必须拒绝"
        );

        other_iv = iv;
        other_iv[11] ^= 1;
        assert!(
            gcm.open(&other_iv, aad, &ct, &tag).is_none(),
            "篡改 IV 末字节必须拒绝"
        );
    }
}
