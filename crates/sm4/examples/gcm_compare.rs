//! Same-process, allocation-inclusive GCM comparison with a header-checked GmSSL ABI.
//! Set GMSSL_DLL and run with --features gmssl-bench --release.
use libloading::Library;
use sm4::{Gcm, Sm4Key};
use std::{hint::black_box, time::Instant};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[repr(C)]
#[derive(Zeroize, ZeroizeOnDrop)]
struct CKey([u32; 32]);
type SetKey = unsafe extern "C" fn(*mut CKey, *const u8);
type Encrypt = unsafe extern "C" fn(*const CKey, *const u8, usize, *const u8, usize, *const u8, usize, *mut u8, usize, *mut u8) -> i32;
type Decrypt = unsafe extern "C" fn(*const CKey, *const u8, usize, *const u8, usize, *const u8, usize, *const u8, usize, *mut u8) -> i32;

struct Api { _lib: Library, set_key: SetKey, encrypt: Encrypt, decrypt: Decrypt }
impl Api {
    fn load() -> Self {
        unsafe {
            let lib = Library::new(std::env::var("GMSSL_DLL").expect("GMSSL_DLL")).unwrap();
            let set_key = *lib.get(b"sm4_set_encrypt_key").unwrap();
            let encrypt = *lib.get(b"sm4_gcm_encrypt").unwrap();
            let decrypt = *lib.get(b"sm4_gcm_decrypt").unwrap();
            Self { _lib: lib, set_key, encrypt, decrypt }
        }
    }
    fn key(&self, bytes: &[u8; 16]) -> CKey {
        let mut key = CKey([0; 32]);
        unsafe { (self.set_key)(&mut key, bytes.as_ptr()) };
        key
    }
    fn seal(&self, key: &CKey, iv: &[u8; 12], aad: &[u8], input: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let mut out = vec![0; input.len()];
        let mut tag = [0; 16];
        let rc = unsafe { (self.encrypt)(key, iv.as_ptr(), iv.len(), aad.as_ptr(), aad.len(), input.as_ptr(), input.len(), out.as_mut_ptr(), tag.len(), tag.as_mut_ptr()) };
        assert_eq!(rc, 1);
        (out, tag)
    }
    fn open(&self, key: &CKey, iv: &[u8; 12], aad: &[u8], input: &[u8], tag: &[u8; 16]) -> Option<Vec<u8>> {
        let mut out = vec![0; input.len()];
        let rc = unsafe { (self.decrypt)(key, iv.as_ptr(), iv.len(), aad.as_ptr(), aad.len(), input.as_ptr(), input.len(), tag.as_ptr(), tag.len(), out.as_mut_ptr()) };
        (rc == 1).then_some(out)
    }
}

fn paired(name: &str, len: usize, count: usize, mut run: impl FnMut(bool, usize)) {
    let mut measure = |gmssl| {
        let start = Instant::now();
        for i in 0..count { run(gmssl, i); }
        start.elapsed().as_nanos() as f64 / count as f64
    };
    measure(false); measure(true);
    for pair in 0..8 {
        let order = if pair % 2 == 0 { [false, true, true, false] } else { [true, false, false, true] };
        let mut totals = [0.0; 2];
        let samples = order.map(|gmssl| { let ns = measure(gmssl); totals[usize::from(gmssl)] += ns / 2.0; ns });
        println!("operation={name} len={len} pair={pair} count={count} samples_ns={samples:?} rust_ns={:.3} gmssl_ns={:.3} rust_over_gmssl={:.6}", totals[0], totals[1], totals[0]/totals[1]);
    }
}

fn main() {
    let api = Api::load();
    let bytes = [0x42; 16];
    let gcm = Gcm::new(Sm4Key(bytes));
    let ckey = api.key(&bytes);
    let mut ivs = [[0x19; 12]; 64];
    for (i, iv) in ivs.iter_mut().enumerate() { iv[4..].copy_from_slice(&(i as u64).to_be_bytes()); }
    let aad = [0x28; 8];
    // Outside timing: identical ciphertext/tag, cross-decryption and rejection.
    for len in [0, 1, 15, 16, 17, 44, 45, 128, 1024] {
        let input = vec![0x55; len];
        let rust = gcm.seal(&ivs[0], &aad, &input);
        let c = api.seal(&ckey, &ivs[0], &aad, &input);
        assert_eq!(rust, c, "ciphertext/tag mismatch at {len}");
        assert_eq!(gcm.open(&ivs[0], &aad, &c.0, &c.1), Some(input.clone()));
        assert_eq!(api.open(&ckey, &ivs[0], &aad, &rust.0, &rust.1), Some(input));
        let mut bad = rust.1; bad[0] ^= 1;
        assert!(gcm.open(&ivs[0], &aad, &rust.0, &bad).is_none());
        assert!(api.open(&ckey, &ivs[0], &aad, &rust.0, &bad).is_none());
    }
    println!("interop=passed key=16 iv=12 aad=8 tag=16 allocation=included rng=excluded rust_H=prepared gmssl_H=per_call");
    paired("key_setup_drop", 0, 8192, |c, _| {
        if c { black_box(api.key(black_box(&bytes))); }
        else { black_box(Gcm::new(Sm4Key(black_box(bytes)))); }
    });
    for len in [44, 128, 1024] {
        let input = vec![0x55; len];
        let encrypted: Vec<_> = ivs.iter().map(|iv| gcm.seal(iv, &aad, &input)).collect();
        let count = if len == 1024 { 512 } else { 2048 };
        paired("seal_prepared", len, count, |c, i| {
            let iv = black_box(&ivs[i & 63]);
            black_box(if c { api.seal(black_box(&ckey), iv, black_box(&aad), black_box(&input)) }
                else { gcm.seal(iv, black_box(&aad), black_box(&input)) });
        });
        paired("open_prepared", len, count, |c, i| {
            let iv = black_box(&ivs[i & 63]);
            let (ct, tag) = black_box(&encrypted[i & 63]);
            black_box(if c { api.open(black_box(&ckey), iv, black_box(&aad), ct, tag) }
                else { gcm.open(iv, black_box(&aad), ct, tag) }).unwrap();
        });
        paired("seal_fresh_key", len, count, |c, i| {
            let iv = black_box(&ivs[i & 63]);
            black_box(if c { api.seal(&api.key(black_box(&bytes)), iv, black_box(&aad), black_box(&input)) }
                else { Gcm::new(Sm4Key(black_box(bytes))).seal(iv, black_box(&aad), black_box(&input)) });
        });
    }
}
