use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput};
use protocol::{link1_handshake, link1_open, link1_seal, Link1Session};
use sm2::{keygen, PrivateKey, PublicKey};

/// 确定性伪随机源（与 sm2 基准同款），避免系统熵开销混入。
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

fn keypair(seed: u64) -> (PrivateKey, PublicKey) {
    let mut rng = bench_rng(seed);
    keygen(&mut rng)
}

/// 与 protocol 单测 `session_pair` 等价的建链辅助：两侧各做一次握手。
fn session_pair(seed: u64) -> (Link1Session, Link1Session) {
    let (sk_a, pk_a) = keypair(seed);
    let (sk_b, pk_b) = keypair(seed ^ 0x5555);
    let mut rng_a = bench_rng(seed ^ 0xAAAA);
    let mut rng_b = bench_rng(seed ^ 0xFFFF);
    let sa = link1_handshake(&sk_a, &pk_b, &mut rng_a).expect("A 侧握手失败");
    let sb = link1_handshake(&sk_b, &pk_a, &mut rng_b).expect("B 侧握手失败");
    (sa, sb)
}

/// 链路①握手：SM2 双向认证 + 密钥协商 + 会话密钥派生 + 挑战签名。
/// 这是一次性开销，不应承受在逐包路径上——报告要给出它的数量级。
fn bench_handshake(c: &mut Criterion) {
    let (sk_a, _pk_a) = keypair(0xA1);
    let (_sk_b, pk_b) = keypair(0xB2);
    c.bench_function("link1/handshake", |b| {
        let mut rng = bench_rng(0xDEAD_BEEF);
        b.iter(|| link1_handshake(&sk_a, &pk_b, &mut rng))
    });
}

/// 链路①整包收发：报文尺寸对齐 MAVLink 常见帧长
/// （HEARTBEAT≈21B、ATTITUDE≈28B、大包 128 / 256B）。
fn bench_seal_open(c: &mut Criterion) {
    let (mut sa, mut sb) = session_pair(0x5EED);
    let sizes = [21usize, 28, 128, 256];

    let mut group = c.benchmark_group("link1/seal");
    for size in sizes {
        let payload = vec![0x5Au8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &payload, |b, payload| {
            b.iter(|| link1_seal(&mut sa, payload))
        });
    }
    group.finish();

    // open 会推进 recv_window 记序号：每次先 seal 一个新序号包（不计时），
    // 再对 routine（解密）计时，保证窗口始终接受、结果恒为 Some。
    let mut group = c.benchmark_group("link1/open");
    for size in sizes {
        let payload = vec![0x5Au8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &payload, |b, payload| {
            b.iter_batched(
                || link1_seal(&mut sa, payload),
                |packet| link1_open(&mut sb, &packet),
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, bench_handshake, bench_seal_open);
criterion_main!(benches);
