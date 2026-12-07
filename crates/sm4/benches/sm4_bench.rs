use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use sm4::{
    encrypt_block, encrypt_blocks, encrypt_blocks_constant_time, encrypt_blocks_reference, Sm4Key,
    Sm4CtKey, BLOCK_LEN,
};

#[cfg(feature = "gmssl-bench")]
mod gmssl {
    use libloading::Library;

    #[repr(C)]
    struct Sm4KeyC {
        round_keys: [u32; 32],
    }

    type SetKey = unsafe extern "C" fn(*mut Sm4KeyC, *const u8);
    type EncryptBlocks = unsafe extern "C" fn(*const Sm4KeyC, *const u8, usize, *mut u8);

    pub struct Api {
        _library: Library,
        key: Sm4KeyC,
        encrypt_blocks: EncryptBlocks,
    }

    impl Api {
        pub fn load() -> Self {
            let path = std::env::var("GMSSL_DLL").expect("set GMSSL_DLL to GmSSL DLL path");
            let library = unsafe { Library::new(path) }.expect("load GmSSL DLL");
            let set_key = unsafe {
                *library
                    .get::<SetKey>(b"sm4_set_encrypt_key")
                    .expect("sm4_set_encrypt_key export")
            };
            let encrypt_blocks = unsafe {
                *library
                    .get::<EncryptBlocks>(b"sm4_encrypt_blocks")
                    .expect("sm4_encrypt_blocks export")
            };
            let raw_key = [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
                0x32, 0x10,
            ];
            let mut key = Sm4KeyC {
                round_keys: [0; 32],
            };
            unsafe { set_key(&mut key, raw_key.as_ptr()) };
            Self {
                _library: library,
                key,
                encrypt_blocks,
            }
        }

        pub fn encrypt_blocks(&self, input: &[[u8; 16]], output: &mut [[u8; 16]]) {
            unsafe {
                (self.encrypt_blocks)(
                    &self.key,
                    input.as_ptr().cast(),
                    input.len(),
                    output.as_mut_ptr().cast(),
                )
            }
        }
    }
}

fn key() -> Sm4Key {
    Sm4Key(
        hex::decode("0123456789abcdeffedcba9876543210")
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

fn sm4_bench(c: &mut Criterion) {
    let key = key();
    #[cfg(feature = "gmssl-bench")]
    let gmssl = gmssl::Api::load();
    let block = [0x5au8; BLOCK_LEN];
    c.bench_function("sm4/reference_single_block", |b| {
        b.iter(|| black_box(encrypt_block(black_box(&key), black_box(&block))))
    });

    let input = vec![block; 4096];
    let mut expected = input.clone();
    encrypt_blocks_reference(&key, &mut expected);
    #[cfg(feature = "gmssl-bench")]
    {
        let mut gmssl_expected = vec![block; 4096];
        gmssl.encrypt_blocks(&input, &mut gmssl_expected);
        assert_eq!(
            gmssl_expected, expected,
            "GmSSL and Rust SM4 outputs differ"
        );
    }
    let mut group = c.benchmark_group("sm4/throughput");
    for count in [8usize, 64, 1024, 4096] {
        group.throughput(Throughput::Bytes((count * BLOCK_LEN) as u64));
        let input = vec![block; count];
        let mut reference = input.clone();
        group.bench_with_input(
            BenchmarkId::new("reference_batch", count),
            &input,
            |b, input| {
                b.iter(|| {
                    reference.copy_from_slice(black_box(input));
                    encrypt_blocks_reference(&key, &mut reference);
                    black_box(reference[0][0])
                })
            },
        );
        let mut optimized = input.clone();
        group.bench_with_input(
            BenchmarkId::new("optimized_batch", count),
            &input,
            |b, input| {
                b.iter(|| {
                    optimized.copy_from_slice(black_box(input));
                    encrypt_blocks(&key, &mut optimized);
                    black_box(optimized[0][0])
                })
            },
        );
        #[cfg(feature = "gmssl-bench")]
        {
            let mut output = input.clone();
            group.bench_with_input(
                BenchmarkId::new("gmssl_batch", count),
                &input,
                |b, input| {
                    b.iter(|| {
                        output.copy_from_slice(black_box(input));
                        gmssl.encrypt_blocks(input, &mut output);
                        black_box(output[0][0])
                    })
                },
            );
        }
    }
    group.finish();

    c.bench_function("sm4/ct-key-setup", |b| {
        // Constructor plus destruction (owned round-key zeroization included).
        b.iter(|| black_box(Sm4CtKey::new(black_box(&key))));
    });
    let prepared = Sm4CtKey::new(&key);
    let mut prepared_check = input.clone();
    prepared.encrypt_blocks(&mut prepared_check);
    assert_eq!(prepared_check, expected, "prepared CT output mismatch");
    let mut group = c.benchmark_group("sm4/ct-prepared");
    for count in [1usize, 2, 3, 4, 8, 64, 65, 67, 256, 1024] {
        group.throughput(Throughput::Bytes((count * BLOCK_LEN) as u64));
        let input = vec![block; count];
        let mut output = input.clone();
        group.bench_with_input(BenchmarkId::new("bitsliced_batch", count), &input, |b, input| {
            b.iter(|| {
                output.copy_from_slice(black_box(input));
                black_box(&prepared).encrypt_blocks(&mut output);
                black_box(output[0][0])
            })
        });
    }
    // Measure the scalar/bulk crossover using the public single-block API.
    for count in [4usize, 8] {
        group.throughput(Throughput::Bytes((count * BLOCK_LEN) as u64));
        let input = vec![block; count];
        let mut output = input.clone();
        group.bench_with_input(BenchmarkId::new("scalar_loop", count), &input, |b, input| {
            b.iter(|| {
                output.copy_from_slice(black_box(input));
                for block in &mut output {
                    *block = black_box(&prepared).encrypt_block(black_box(block));
                }
                black_box(output[0][0])
            })
        });
    }
    group.finish();

    // 常量时间（位切片）路径：与查表版对照，量化「抗缓存时序」的性能代价。
    {
        let probe = vec![block; 100];
        let mut got = probe.clone();
        encrypt_blocks_constant_time(&key, &mut got);
        let mut want = probe.clone();
        encrypt_blocks_reference(&key, &mut want);
        assert_eq!(got, want, "constant-time SM4 output mismatch");
    }
    let mut group = c.benchmark_group("sm4/ct");
    for count in [1usize, 2, 3, 4, 8, 64, 65, 67, 256, 1024] {
        group.throughput(Throughput::Bytes((count * BLOCK_LEN) as u64));
        let input = vec![block; count];
        let mut ct = input.clone();
        group.bench_with_input(BenchmarkId::new("bitsliced_batch", count), &input, |b, input| {
            b.iter(|| {
                ct.copy_from_slice(black_box(input));
                encrypt_blocks_constant_time(&key, &mut ct);
                black_box(ct[0][0])
            })
        });
    }
    group.finish();
}

criterion_group!(benches, sm4_bench);
criterion_main!(benches);
