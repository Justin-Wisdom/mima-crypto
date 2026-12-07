use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use sm3::digest;

#[cfg(feature = "gmssl-bench")]
mod gmssl {
    use libloading::Library;

    #[repr(C)]
    struct Sm3Ctx {
        digest: [u32; 8],
        nblocks: u64,
        block: [u8; 64],
        num: usize,
    }

    type Init = unsafe extern "C" fn(*mut Sm3Ctx);
    type Update = unsafe extern "C" fn(*mut Sm3Ctx, *const u8, usize);
    type Finish = unsafe extern "C" fn(*mut Sm3Ctx, *mut u8);

    pub struct Api {
        _library: Library,
        init: Init,
        update: Update,
        finish: Finish,
    }

    impl Api {
        pub fn load() -> Self {
            let path = std::env::var("GMSSL_DLL").expect("set GMSSL_DLL to GmSSL DLL path");
            let library = unsafe { Library::new(path) }.expect("load GmSSL DLL");
            let init = unsafe { *library.get::<Init>(b"sm3_init").expect("sm3_init export") };
            let update = unsafe {
                *library
                    .get::<Update>(b"sm3_update")
                    .expect("sm3_update export")
            };
            let finish = unsafe {
                *library
                    .get::<Finish>(b"sm3_finish")
                    .expect("sm3_finish export")
            };
            Self {
                _library: library,
                init,
                update,
                finish,
            }
        }

        pub fn digest(&self, message: &[u8]) -> [u8; 32] {
            let mut ctx = std::mem::MaybeUninit::<Sm3Ctx>::uninit();
            let mut out = [0u8; 32];
            unsafe {
                (self.init)(ctx.as_mut_ptr());
                (self.update)(ctx.as_mut_ptr(), message.as_ptr(), message.len());
                (self.finish)(ctx.as_mut_ptr(), out.as_mut_ptr());
            }
            out
        }
    }
}

fn sm3_bench(c: &mut Criterion) {
    #[cfg(feature = "gmssl-bench")]
    let gmssl = gmssl::Api::load();

    let mut group = c.benchmark_group("sm3/throughput");
    for size in [1024usize, 64 * 1024] {
        let message = vec![0xa5; size];
        #[cfg(feature = "gmssl-bench")]
        assert_eq!(digest(&message), gmssl.digest(&message), "SM3 Rust/GmSSL mismatch");
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::new("rust", size), &message, |b, msg| {
            b.iter(|| digest(black_box(msg)))
        });
        #[cfg(feature = "gmssl-bench")]
        group.bench_with_input(BenchmarkId::new("gmssl", size), &message, |b, msg| {
            b.iter(|| gmssl.digest(black_box(msg)))
        });
    }
    group.finish();
}

criterion_group!(benches, sm3_bench);
criterion_main!(benches);
