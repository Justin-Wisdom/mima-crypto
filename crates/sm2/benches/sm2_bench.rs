use criterion::{criterion_group, criterion_main, Criterion};
use sm2::{key_exchange, key_exchange_prepared, keygen, pubkey_of, sign, sign_with_pk, validate_public_key, verify, PreparedPrivateKey};

/// 确定性伪随机源。
///
/// 基准里刻意把 RNG 注入进来，避免把系统熵采集的开销算进密钥生成耗时。
fn bench_rng(mut seed: u64) -> impl FnMut(&mut [u8]) {
    move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (seed >> 33) as u8;
        }
    }
}

/// GmSSL（C 参考实现）FFI 对照。
///
/// 通过 `libloading` 在运行期加载 GmSSL 共享库，把它的 SM2 核心运算放进
/// **同一个 Criterion 进程**里测量，避免跨进程/跨负载带来的不可比性。
///
/// 结构布局取自 GmSSL 头文件（`sizeof(SM2_KEY)=128`、`sizeof(SM2_SIGNATURE)=64`），
/// 用 `gcc -I$HOME/GmSSL/include` 实测得到；这里用不透明的字节缓冲承载，
/// 只关心大小与对齐，不解释字段。
#[cfg(feature = "gmssl-bench")]
mod gmssl {
    use std::ffi::{c_char, c_void};
    use libloading::Library;

    /// `sizeof(SM2_KEY) == 128`，8 字节对齐（内部是 Z256 点 + Z256 标量）。
    #[repr(C, align(8))]
    #[allow(dead_code)]
    pub struct Sm2Key([u64; 16]);

    /// `sizeof(SM2_SIGNATURE) == 64`：r[32] || s[32]。
    #[repr(C)]
    #[allow(dead_code)]
    pub struct Sm2Sig {
        r: [u8; 32],
        s: [u8; 32],
    }

    type KeyGenerate = unsafe extern "C" fn(*mut Sm2Key) -> i32;
    type DoSign = unsafe extern "C" fn(*const Sm2Key, *const u8, *mut Sm2Sig) -> i32;
    type DoVerify = unsafe extern "C" fn(*const Sm2Key, *const u8, *const Sm2Sig) -> i32;
    type DoEcdh = unsafe extern "C" fn(*const Sm2Key, *const Sm2Key, *mut u8) -> i32;
    type SetPrivate = unsafe extern "C" fn(*mut Sm2Key, *const u64) -> i32;
    type ComputeZ = unsafe extern "C" fn(*mut u8, *const c_void, *const c_char, usize) -> i32;
    #[repr(C)]
    struct Sm3Ctx {
        digest: [u32; 8],
        nblocks: u64,
        block: [u8; 64],
        num: usize,
    }
    type Sm3Init = unsafe extern "C" fn(*mut Sm3Ctx);
    type Sm3Update = unsafe extern "C" fn(*mut Sm3Ctx, *const u8, usize);
    type Sm3Finish = unsafe extern "C" fn(*mut Sm3Ctx, *mut u8);
    type PointToOctets = unsafe extern "C" fn(*const c_void, *mut u8) -> i32;
    type PointOnCurve = unsafe extern "C" fn(*const c_void) -> i32;
    type FullExchange = unsafe extern "C" fn(
        i32, *const Sm2Key, *const c_char, usize,
        *const Sm2Key, *const c_char, usize, *const Sm2Key,
        *const u8, *mut u8, usize, *mut u8,
    ) -> i32;

    pub struct Api {
        _library: Library,
        key_generate: KeyGenerate,
        do_sign: DoSign,
        do_verify: DoVerify,
        do_ecdh: DoEcdh,
        set_private: SetPrivate,
        compute_z: ComputeZ,
        sm3_init: Sm3Init,
        sm3_update: Sm3Update,
        sm3_finish: Sm3Finish,
        point_to_octets: PointToOctets,
        point_on_curve: PointOnCurve,
        full_exchange: FullExchange,
    }

    impl Api {
        pub fn load() -> Self {
            let path = std::env::var("GMSSL_DLL").expect("set GMSSL_DLL to GmSSL shared library path");
            let library = unsafe { Library::new(path) }.expect("load GmSSL library");
            unsafe {
                let key_generate = *library
                    .get::<KeyGenerate>(b"sm2_key_generate")
                    .expect("sm2_key_generate export");
                let do_sign = *library
                    .get::<DoSign>(b"sm2_do_sign")
                    .expect("sm2_do_sign export");
                let do_verify = *library
                    .get::<DoVerify>(b"sm2_do_verify")
                    .expect("sm2_do_verify export");
                let do_ecdh = *library
                    .get::<DoEcdh>(b"sm2_do_ecdh")
                    .expect("sm2_do_ecdh export");
                let set_private = *library.get::<SetPrivate>(b"sm2_key_set_private_key").expect("sm2_key_set_private_key export");
                let compute_z = *library.get::<ComputeZ>(b"sm2_compute_z").expect("sm2_compute_z export");
                let sm3_init = *library.get::<Sm3Init>(b"sm3_init").expect("sm3_init export");
                let sm3_update = *library.get::<Sm3Update>(b"sm3_update").expect("sm3_update export");
                let sm3_finish = *library.get::<Sm3Finish>(b"sm3_finish").expect("sm3_finish export");
                let point_to_octets = *library.get::<PointToOctets>(b"sm2_z256_point_to_uncompressed_octets").expect("point export");
                let point_on_curve = *library.get::<PointOnCurve>(b"sm2_z256_point_is_on_curve").expect("point validation export");
                let full_exchange = *library.get::<FullExchange>(b"sm2_key_exchange").expect("full SM2 key exchange export");
                Self {
                    _library: library,
                    key_generate,
                    do_sign,
                    do_verify,
                    do_ecdh,
                    set_private,
                    compute_z,
                    sm3_init,
                    sm3_update,
                    sm3_finish,
                    point_to_octets,
                    point_on_curve,
                    full_exchange,
                }
            }
        }

        pub fn keygen(&self) -> Sm2Key {
            let mut key = std::mem::MaybeUninit::<Sm2Key>::uninit();
            let rc = unsafe { (self.key_generate)(key.as_mut_ptr()) };
            assert_eq!(rc, 1, "sm2_key_generate failed");
            unsafe { key.assume_init() }
        }

        pub fn import_private(&self, sk: &sm2::PrivateKey) -> Sm2Key {
            let mut words = [0u64; 4];
            for (i, word) in words.iter_mut().enumerate() {
                let offset = (3 - i) * 8;
                *word = u64::from_be_bytes(sk.0[offset..offset + 8].try_into().unwrap());
            }
            let mut key = std::mem::MaybeUninit::<Sm2Key>::uninit();
            let rc = unsafe { (self.set_private)(key.as_mut_ptr(), words.as_ptr()) };
            assert_eq!(rc, 1, "GmSSL key import failed");
            unsafe { key.assume_init() }
        }

        pub fn public_key(&self, key: &Sm2Key) -> sm2::PublicKey {
            let mut bytes = [0u8; 65];
            // Header-verified SM2_KEY.public_key is the first field, at offset 0.
            let rc = unsafe { (self.point_to_octets)((key as *const Sm2Key).cast(), bytes.as_mut_ptr()) };
            assert_eq!(rc, 1, "GmSSL public point export failed");
            sm2::PublicKey(bytes)
        }

        pub fn message_digest32(&self, key: &Sm2Key, msg: &[u8; 32]) -> [u8; 32] {
            let mut za = [0u8; 32];
            let rc = unsafe {
                (self.compute_z)(za.as_mut_ptr(), (key as *const Sm2Key).cast(),
                    sm2::DEFAULT_ID.as_ptr().cast(), sm2::DEFAULT_ID.len())
            };
            assert_eq!(rc, 1, "GmSSL ZA failed");
            let mut digest = [0u8; 32];
            let mut ctx = std::mem::MaybeUninit::<Sm3Ctx>::uninit();
            unsafe {
                (self.sm3_init)(ctx.as_mut_ptr());
                (self.sm3_update)(ctx.as_mut_ptr(), za.as_ptr(), za.len());
                (self.sm3_update)(ctx.as_mut_ptr(), msg.as_ptr(), msg.len());
                (self.sm3_finish)(ctx.as_mut_ptr(), digest.as_mut_ptr());
            }
            digest
        }

        pub fn sign_message32(&self, key: &Sm2Key, msg: &[u8; 32]) -> Sm2Sig {
            self.sign(key, &self.message_digest32(key, msg))
        }

        pub fn verify_message32(&self, key: &Sm2Key, msg: &[u8; 32], sig: &Sm2Sig) -> bool {
            if unsafe { (self.point_on_curve)((key as *const Sm2Key).cast()) } != 1 {
                return false;
            }
            self.verify(key, &self.message_digest32(key, msg), sig)
        }

        pub fn signature_to_rust(sig: &Sm2Sig) -> sm2::Signature {
            let mut bytes = [0u8; 64];
            bytes[..32].copy_from_slice(&sig.r);
            bytes[32..].copy_from_slice(&sig.s);
            sm2::Signature(bytes)
        }

        pub fn signature_from_rust(sig: &sm2::Signature) -> Sm2Sig {
            Sm2Sig { r: sig.0[..32].try_into().unwrap(), s: sig.0[32..].try_into().unwrap() }
        }

        pub fn exchange32(&self, our_static: &Sm2Key, our_ephemeral: &Sm2Key,
            peer_static: &Sm2Key, peer_ephemeral: &sm2::PublicKey, initiator: bool) -> [u8; 32] {
            let mut output = [0u8; 32];
            let id = sm2::DEFAULT_ID;
            let rc = unsafe {
                (self.full_exchange)(initiator as i32, our_static, id.as_ptr().cast(), id.len(),
                    peer_static, id.as_ptr().cast(), id.len(), our_ephemeral,
                    peer_ephemeral.0.as_ptr(), std::ptr::null_mut(), output.len(), output.as_mut_ptr())
            };
            assert_eq!(rc, 1, "GmSSL full SM2 key exchange failed");
            output
        }

        /// GmSSL 的 `sm2_do_sign` 接收**已算好的 32 字节摘要**，
        /// 与「纯 EC 签名」对齐（不含 Z 计算与消息哈希）。
        pub fn sign(&self, key: &Sm2Key, dgst: &[u8; 32]) -> Sm2Sig {
            let mut sig = std::mem::MaybeUninit::<Sm2Sig>::uninit();
            let rc = unsafe { (self.do_sign)(key, dgst.as_ptr(), sig.as_mut_ptr()) };
            assert_eq!(rc, 1, "sm2_do_sign failed");
            unsafe { sig.assume_init() }
        }

        pub fn verify(&self, key: &Sm2Key, dgst: &[u8; 32], sig: &Sm2Sig) -> bool {
            unsafe { (self.do_verify)(key, dgst.as_ptr(), sig) == 1 }
        }

        /// 裸 ECDH（不含 KDF），与我们的 `key_exchange` 的标量乘部分对齐。
        pub fn ecdh(&self, a: &Sm2Key, b: &Sm2Key) -> [u8; 32] {
            let mut out = [0u8; 32];
            let rc = unsafe { (self.do_ecdh)(a, b, out.as_mut_ptr()) };
            assert_eq!(rc, 1, "sm2_do_ecdh failed");
            out
        }
    }
}

/// SM2 基准：密钥层 + 签名 / 验签 / 密钥协商。
///
/// `sign` / `verify` / `key_exchange` 是赛题「主要运算开销」的核心指标；
/// 按 B5 的要求应各跑两组——「常数时间改造前」与「改造后」，作为报告里
/// KS 检验与盒须图的数据来源。
///
/// `sm2/sign_with_pk` 与 `sm2/sign` 对照：后者内部多算一次 `pubkey_of`
/// （`[d]G`），差值即为被省下的那次冗余标量乘。
///
/// 启用 `--features gmssl-bench` 且设置 `GMSSL_DLL` 时，会在同一进程内追加
/// `sm2/gmssl-*` 组，与 GmSSL（C）逐项对照。注意 GmSSL 的 `sm2_do_sign`
/// 吃的是**摘要**，而我们的 `sign` 吃的是**消息**并计算公钥、ZA 与消息摘要。
/// `sign_with_pk` 虽缓存公钥，仍计算 ZA 与消息摘要；这些开销不能忽略。
/// 现有组保留为历史指标，不能当作等价接口的速度比；完整协商也不等于裸 ECDH。
///
/// 注意：根 `Cargo.toml` 的 release profile 开了 `lto = true` +
/// `codegen-units = 1`，所以 `cargo bench` 首次构建很慢，但这是最终报告
/// 数据应当采用的 profile（不要用 dev profile 的数字写报告）。
///
/// 运行：`cargo bench -p sm2`，HTML 报告在 `target/criterion/`。
fn sm2_bench(c: &mut Criterion) {
    let mut rng = bench_rng(0xA1_36);
    let (sk, pk) = keygen(&mut rng);
    let (_sk_b, pk_b) = keygen(&mut rng);

    // 固定 32 字节消息；签名/验签的耗时与消息长度同阶，固定即可复现。
    let msg = [0x5Au8; 32];
    let sig = sign(&sk, &msg);
    let prepared = PreparedPrivateKey::new(&sk).unwrap();

    c.bench_function("sm2/prepare_private_key", |b| b.iter(|| PreparedPrivateKey::new(&sk).unwrap()));
    c.bench_function("sm2/sign_prepared", |b| b.iter(|| prepared.sign(&msg)));

    c.bench_function("sm2/keygen", |b| {
        let mut rng = bench_rng(0xB0_01);
        b.iter(|| keygen(&mut rng));
    });

    c.bench_function("sm2/keygen_system_rng", |b| {
        let mut rng = sm2::fill_random;
        b.iter(|| keygen(&mut rng));
    });

    c.bench_function("sm2/pubkey_of", |b| b.iter(|| pubkey_of(&sk)));

    c.bench_function("sm2/validate_public_key", |b| {
        b.iter(|| validate_public_key(&pk))
    });

    c.bench_function("sm2/sign", |b| b.iter(|| sign(&sk, &msg)));

    c.bench_function("sm2/sign_with_pk", |b| b.iter(|| sign_with_pk(&sk, &pk, &msg)));

    c.bench_function("sm2/verify", |b| b.iter(|| verify(&pk, &msg, &sig)));

    // 静态-静态协商（与 link1_handshake 同一条密钥协商路径）。
    c.bench_function("sm2/key_exchange", |b| {
        b.iter(|| key_exchange(&sk, &sk, &pk_b, &pk_b, true, 32).expect("协商失败"))
    });

    #[cfg(feature = "gmssl-bench")]
    {
        let gmssl = gmssl::Api::load();
        let shared_key = gmssl.import_private(&sk);
        assert_eq!(gmssl.public_key(&shared_key), pk, "GmSSL/Rust key mismatch");
        let shared_sig = gmssl.sign_message32(&shared_key, &msg);
        assert!(verify(&pk, &msg, &gmssl::Api::signature_to_rust(&shared_sig)), "GmSSL message signature rejected by Rust");
        let rust_sig = gmssl::Api::signature_from_rust(&sig);
        assert!(gmssl.verify_message32(&shared_key, &msg, &rust_sig), "Rust message signature rejected by GmSSL");
        let mut wrong_msg = msg;
        wrong_msg[0] ^= 1;
        assert!(!gmssl.verify_message32(&shared_key, &wrong_msg, &rust_sig));
        assert!(!verify(&pk, &wrong_msg, &gmssl::Api::signature_to_rust(&shared_sig)));
        c.bench_function("sm2/gmssl-sign-message32", |b| b.iter(|| gmssl.sign_message32(&shared_key, &msg)));
        c.bench_function("sm2/gmssl-verify-message32", |b| b.iter(|| gmssl.verify_message32(&shared_key, &msg, &shared_sig)));
        let peer_key = gmssl.import_private(&_sk_b);
        let (ephemeral_a, ephemeral_pk_a) = keygen(&mut rng);
        let (ephemeral_b, ephemeral_pk_b) = keygen(&mut rng);
        let g_ephemeral_a = gmssl.import_private(&ephemeral_a);
        let g_ephemeral_b = gmssl.import_private(&ephemeral_b);
        let prepared_a = PreparedPrivateKey::new(&sk).unwrap();
        let prepared_b = PreparedPrivateKey::new(&_sk_b).unwrap();
        let prepared_ea = PreparedPrivateKey::new(&ephemeral_a).unwrap();
        let prepared_eb = PreparedPrivateKey::new(&ephemeral_b).unwrap();
        println!("PreparedPrivateKey bytes={}", std::mem::size_of::<PreparedPrivateKey<'_>>());
        assert_eq!(gmssl.public_key(&peer_key), pk_b);
        assert_eq!(gmssl.public_key(&g_ephemeral_a), ephemeral_pk_a);
        assert_eq!(gmssl.public_key(&g_ephemeral_b), ephemeral_pk_b);
        let rust_shared = key_exchange(&sk, &ephemeral_a, &pk_b, &ephemeral_pk_b, true, 32).unwrap();
        assert_eq!(rust_shared, key_exchange(&_sk_b, &ephemeral_b, &pk, &ephemeral_pk_a, false, 32).unwrap());
        assert_eq!(Some(rust_shared.clone()), key_exchange_prepared(&prepared_a, &prepared_ea, &pk_b, &ephemeral_pk_b, true, 32));
        assert_eq!(Some(rust_shared.clone()), key_exchange_prepared(&prepared_b, &prepared_eb, &pk, &ephemeral_pk_a, false, 32));
        assert_eq!(rust_shared.as_slice(), gmssl.exchange32(&shared_key, &g_ephemeral_a, &peer_key, &ephemeral_pk_b, true));
        assert_eq!(rust_shared.as_slice(), gmssl.exchange32(&peer_key, &g_ephemeral_b, &shared_key, &ephemeral_pk_a, false));
        c.bench_function("sm2/key_exchange_full", |b| b.iter(||
            key_exchange(&sk, &ephemeral_a, &pk_b, &ephemeral_pk_b, true, 32).unwrap()));
        c.bench_function("sm2/key_exchange_full_prepared", |b| b.iter(||
            key_exchange_prepared(&prepared_a, &prepared_ea, &pk_b, &ephemeral_pk_b, true, 32).unwrap()));
        c.bench_function("sm2/gmssl-key_exchange_full", |b| b.iter(||
            gmssl.exchange32(&shared_key, &g_ephemeral_a, &peer_key, &ephemeral_pk_b, true)));
        // 这是预摘要核心运算组；Rust 组把同样的字节当消息再计算 ZA/摘要，口径不同。
        let dgst = [0x5Au8; 32];
        let gsk = gmssl.keygen();
        let gsk_b = gmssl.keygen();
        let gsig = gmssl.sign(&gsk, &dgst);
        assert!(
            gmssl.verify(&gsk, &dgst, &gsig),
            "GmSSL sign/verify 自检失败"
        );

        c.bench_function("sm2/gmssl-keygen", |b| b.iter(|| gmssl.keygen()));
        c.bench_function("sm2/gmssl-sign", |b| b.iter(|| gmssl.sign(&gsk, &dgst)));
        c.bench_function("sm2/gmssl-verify", |b| {
            b.iter(|| gmssl.verify(&gsk, &dgst, &gsig))
        });
        c.bench_function("sm2/gmssl-ecdh", |b| {
            b.iter(|| criterion::black_box(gmssl.ecdh(&gsk, &gsk_b)))
        });
    }
}

criterion_group!(benches, sm2_bench);
criterion_main!(benches);
