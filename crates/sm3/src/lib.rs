//! SM3 cryptographic hash (GB/T 32905-2016).

pub const DIGEST_LEN: usize = 32;

const IV: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

pub fn digest(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sm3::new();
    h.update(data);
    h.finalize()
}

pub struct Sm3 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Default for Sm3 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sm3 {
    pub fn new() -> Self {
        Self {
            state: IV,
            buffer: [0; 64],
            buffered: 0,
            length: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        if self.buffered != 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                compress(&mut self.state, &self.buffer);
                self.buffered = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("fixed-size block");
            compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let bit_length = self.length.wrapping_mul(8);
        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > 56 {
            self.buffer[self.buffered..].fill(0);
            compress(&mut self.state, &self.buffer);
            self.buffer = [0; 64];
        } else {
            self.buffer[self.buffered..56].fill(0);
        }
        self.buffer[56..64].copy_from_slice(&bit_length.to_be_bytes());
        compress(&mut self.state, &self.buffer);

        let mut out = [0u8; DIGEST_LEN];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[inline]
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

#[inline]
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

macro_rules! compression_impl {
    ($name:ident, $grouped:expr, $early:expr, $ahead:expr, $full:expr, $attribute:meta) => {
#[ $attribute ]
fn $name(state: &mut [u32; 8], block: &[u8; 64]) {
    // Production keeps a 16-word ring; tests can compare a full schedule.
    let mut w = [0u32; if $full { 68 } else { 16 }];
    macro_rules! word_index {
        ($j:expr) => { if $full { $j } else { $j & 15 } };
    }
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    // Constant indices allow bounds-check elimination and constant rotations.
    macro_rules! expand {
        ($j:expr) => {
            w[word_index!($j)] = p1(w[word_index!($j - 16)] ^ w[word_index!($j - 9)] ^ w[word_index!($j - 3)].rotate_left(15))
                ^ w[word_index!($j - 13)].rotate_left(7) ^ w[word_index!($j - 6)];
        };
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    macro_rules! round {
        ($j:expr) => {{
            let (ff, gg, tj) = if $j < 16 {
                (a ^ b ^ c, e ^ f ^ g, 0x79cc_4519u32)
            } else {
                // Algebraically equivalent majority/choice, fewer operations.
                (if $early { (b & c) | ((b | c) & a) } else { (a & b) | ((a | b) & c) },
                    g ^ (e & (f ^ g)), 0x7a87_9d8au32)
            };
            let ar = a.rotate_left(12);
            let ss1 = ar.wrapping_add(e).wrapping_add(tj.rotate_left($j as u32)).rotate_left(7);
            let tt1 = if $early {
                ff.wrapping_add(d).wrapping_add(w[word_index!($j)] ^ w[word_index!($j + 4)]).wrapping_add(ss1 ^ ar)
            } else {
                ff.wrapping_add(d).wrapping_add(ss1 ^ ar).wrapping_add(w[word_index!($j)] ^ w[word_index!($j + 4)])
            };
            let tt2 = if $early {
                gg.wrapping_add(h).wrapping_add(w[word_index!($j)]).wrapping_add(ss1)
            } else {
                gg.wrapping_add(h).wrapping_add(ss1).wrapping_add(w[word_index!($j)])
            };
            d = c; c = b.rotate_left(9); b = a; a = tt1;
            h = g; g = f.rotate_left(19); f = e; e = p0(tt2);
        }};
    }
    macro_rules! rounds4 {
        ($j:expr) => { round!($j); round!($j + 1); round!($j + 2); round!($j + 3); };
    }
    // Expand just ahead of use; expose schedule/round instruction parallelism.
    macro_rules! scheduled4 {
        ($j:expr) => {
            if $grouped {
                expand!($j + 4); expand!($j + 5);
                expand!($j + 6); expand!($j + 7);
                rounds4!($j);
            } else {
                expand!($j + 4); round!($j);
                expand!($j + 5); round!($j + 1);
                expand!($j + 6); round!($j + 2);
                expand!($j + 7); round!($j + 3);
            }
        };
    }
    macro_rules! ahead4 {
        ($j:expr) => {
            expand!($j + 5); round!($j);
            expand!($j + 6); round!($j + 1);
            expand!($j + 7); round!($j + 2);
            expand!($j + 8); round!($j + 3);
        };
    }
    if $full {
        macro_rules! expand4 {
            ($j:expr) => { expand!($j); expand!($j + 1); expand!($j + 2); expand!($j + 3); };
        }
        expand4!(16); expand4!(20); expand4!(24); expand4!(28);
        expand4!(32); expand4!(36); expand4!(40); expand4!(44);
        expand4!(48); expand4!(52); expand4!(56); expand4!(60); expand4!(64);
        rounds4!(0); rounds4!(4); rounds4!(8); rounds4!(12);
        rounds4!(16); rounds4!(20); rounds4!(24); rounds4!(28);
        rounds4!(32); rounds4!(36); rounds4!(40); rounds4!(44);
        rounds4!(48); rounds4!(52); rounds4!(56); rounds4!(60);
    } else if $ahead {
        rounds4!(0); rounds4!(4);
        round!(8); round!(9); round!(10);
        expand!(16); round!(11);
        ahead4!(12); ahead4!(16); ahead4!(20); ahead4!(24); ahead4!(28);
        ahead4!(32); ahead4!(36); ahead4!(40); ahead4!(44);
        ahead4!(48); ahead4!(52); ahead4!(56);
        expand!(65); round!(60);
        expand!(66); round!(61);
        expand!(67); round!(62); round!(63);
    } else {
        rounds4!(0); rounds4!(4); rounds4!(8);
        scheduled4!(12); scheduled4!(16); scheduled4!(20); scheduled4!(24); scheduled4!(28);
        scheduled4!(32); scheduled4!(36); scheduled4!(40); scheduled4!(44);
        scheduled4!(48); scheduled4!(52); scheduled4!(56); scheduled4!(60);
    }
    for (dst, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *dst ^= value;
    }
}
    };
}

compression_impl!(compress, false, false, false, false, inline(never));
#[cfg(test)]
compression_impl!(compress_grouped, true, false, false, false, inline(never));
#[cfg(test)]
compression_impl!(compress_early, false, true, false, false, inline(never));
#[cfg(test)]
compression_impl!(compress_ahead, false, true, true, false, inline(never));
#[cfg(test)]
compression_impl!(compress_full, false, true, false, true, inline(never));
#[cfg(test)]
compression_impl!(compress_inline, false, false, false, false, inline(always));

#[cfg(test)]
fn compress_blocks_inline(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    for block in blocks {
        compress_inline(state, block);
    }
}

#[cfg(test)]
fn compress_reference(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 68];
    let mut w1 = [0u32; 64];
    let (words, _) = block.as_chunks::<4>();
    for (i, chunk) in words.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for j in 16..68 {
        w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
            ^ w[j - 13].rotate_left(7)
            ^ w[j - 6];
    }
    for j in 0..64 {
        w1[j] = w[j] ^ w[j + 4];
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for j in 0..64 {
        let (ff, gg, tj) = if j < 16 {
            (a ^ b ^ c, e ^ f ^ g, 0x79cc_4519u32)
        } else {
            (
                (a & b) | (a & c) | (b & c),
                (e & f) | (!e & g),
                0x7a87_9d8au32,
            )
        };
        let ss1 = a
            .rotate_left(12)
            .wrapping_add(e)
            .wrapping_add(tj.rotate_left(j as u32))
            .rotate_left(7);
        let ss2 = ss1 ^ a.rotate_left(12);
        let tt1 = ff.wrapping_add(d).wrapping_add(ss2).wrapping_add(w1[j]);
        let tt2 = gg.wrapping_add(h).wrapping_add(ss1).wrapping_add(w[j]);
        d = c;
        c = b.rotate_left(9);
        b = a;
        a = tt1;
        h = g;
        g = f.rotate_left(19);
        f = e;
        e = p0(tt2);
    }
    for (dst, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *dst ^= value;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrolled_compression_matches_reference() {
        let mut seed = 0x534d_335f_5445_5354u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 32) as u32
        };
        for _ in 0..1000 {
            let mut state = [0u32; 8];
            for word in &mut state { *word = next(); }
            let mut block = [0u8; 64];
            for chunk in block.chunks_mut(4) { chunk.copy_from_slice(&next().to_be_bytes()); }
            let mut expected = state;
            let mut batch = state;
            let mut batch_expected = state;
            compress_blocks_inline(&mut batch, &[block; 3]);
            for _ in 0..3 { compress_reference(&mut batch_expected, &block); }
            assert_eq!(batch, batch_expected);
            let mut grouped = state;
            let mut early = state;
            let mut ahead = state;
            let mut full = state;
            compress(&mut state, &block);
            compress_grouped(&mut grouped, &block);
            compress_early(&mut early, &block);
            compress_ahead(&mut ahead, &block);
            compress_full(&mut full, &block);
            compress_reference(&mut expected, &block);
            assert_eq!(state, expected);
            assert_eq!(grouped, expected);
            assert_eq!(early, expected);
            assert_eq!(ahead, expected);
            assert_eq!(full, expected);
        }
    }

    #[test]
    #[ignore = "paired schedule timing probe; --ignored --nocapture"]
    fn schedule_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let block = [0x5au8; 64];
        let run = |grouped: bool| {
            let start = Instant::now();
            let mut state = black_box(IV);
            if grouped {
                for _ in 0..262144 { compress_grouped(black_box(&mut state), black_box(&block)); }
            } else {
                for _ in 0..262144 { compress(black_box(&mut state), black_box(&block)); }
            }
            black_box(state);
            start.elapsed().as_nanos()
        };
        run(false);
        run(true);
        for pair in 0..16 {
            let (grouped, interleaved) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let interleaved = run(false);
                (run(true), interleaved)
            };
            println!("pair={pair} grouped_ns={grouped} interleaved_ns={interleaved} ratio={:.6}",
                grouped as f64 / interleaved as f64);
        }
    }

    #[test]
    #[ignore = "paired dependency timing probe; --ignored --nocapture"]
    fn early_add_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let block = [0x5au8; 64];
        let run = |early: bool| {
            let start = Instant::now();
            let mut state = black_box(IV);
            if early {
                for _ in 0..262144 { compress_early(black_box(&mut state), black_box(&block)); }
            } else {
                for _ in 0..262144 { compress(black_box(&mut state), black_box(&block)); }
            }
            black_box(state);
            start.elapsed().as_nanos()
        };
        run(false);
        run(true);
        for pair in 0..16 {
            let (early, reference) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let reference = run(false);
                (run(true), reference)
            };
            println!("pair={pair} early_ns={early} reference_ns={reference} ratio={:.6}",
                early as f64 / reference as f64);
        }
    }

    #[test]
    #[ignore = "paired lookahead timing probe; --ignored --nocapture"]
    fn lookahead_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let block = [0x5au8; 64];
        let run = |ahead: bool| {
            let start = Instant::now();
            let mut state = black_box(IV);
            if ahead {
                for _ in 0..262144 { compress_ahead(black_box(&mut state), black_box(&block)); }
            } else {
                for _ in 0..262144 { compress(black_box(&mut state), black_box(&block)); }
            }
            black_box(state);
            start.elapsed().as_nanos()
        };
        run(false);
        run(true);
        for pair in 0..16 {
            let (ahead, reference) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let reference = run(false);
                (run(true), reference)
            };
            println!("pair={pair} ahead_ns={ahead} reference_ns={reference} ratio={:.6}",
                ahead as f64 / reference as f64);
        }
    }

    #[test]
    #[ignore = "paired full schedule timing probe; --ignored --nocapture"]
    fn full_schedule_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let block = [0x5au8; 64];
        let run = |full: bool| {
            let start = Instant::now();
            let mut state = black_box(IV);
            if full {
                for _ in 0..262144 { compress_full(black_box(&mut state), black_box(&block)); }
            } else {
                for _ in 0..262144 { compress(black_box(&mut state), black_box(&block)); }
            }
            black_box(state);
            start.elapsed().as_nanos()
        };
        run(false);
        run(true);
        for pair in 0..16 {
            let (full, reference) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let reference = run(false);
                (run(true), reference)
            };
            println!("pair={pair} full_ns={full} reference_ns={reference} ratio={:.6}",
                full as f64 / reference as f64);
        }
    }

    #[test]
    #[ignore = "paired bulk inline timing probe; --ignored --nocapture"]
    fn bulk_inline_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let blocks = vec![[0x5au8; 64]; 1024];
        let run = |bulk: bool| {
            let start = Instant::now();
            let mut state = black_box(IV);
            if bulk {
                for _ in 0..256 { compress_blocks_inline(black_box(&mut state), black_box(&blocks)); }
            } else {
                for _ in 0..256 {
                    let state = black_box(&mut state);
                    for block in black_box(&blocks) { compress(state, block); }
                }
            }
            black_box(state);
            start.elapsed().as_nanos()
        };
        run(false);
        run(true);
        for pair in 0..16 {
            let (bulk, reference) = if pair % 2 == 0 {
                (run(true), run(false))
            } else {
                let reference = run(false);
                (run(true), reference)
            };
            println!("pair={pair} bulk_ns={bulk} reference_ns={reference} ratio={:.6}",
                bulk as f64 / reference as f64);
        }
    }

    #[test]
    fn vector_abc() {
        assert_eq!(
            hex::encode(digest(b"abc")),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn vector_abcd16() {
        let msg = b"abcd".repeat(16);
        assert_eq!(
            hex::encode(digest(&msg)),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        let msg: Vec<u8> = (0..1000u32).flat_map(|i| i.to_le_bytes()).collect();
        let mut h = Sm3::new();
        for chunk in msg.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), digest(&msg));
    }

    #[test]
    fn padding_boundaries_match() {
        for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129] {
            let msg = vec![0x5a; len];
            let mut h = Sm3::new();
            for byte in msg.chunks(1) {
                h.update(byte);
            }
            assert_eq!(h.finalize(), digest(&msg), "length {len}");
        }
    }
}
