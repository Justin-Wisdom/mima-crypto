# Criterion benchmark results

All values are generated from Criterion `estimates.json` raw output. No performance values are hand-entered. Machine-readable source: `benchmarks/criterion-summary.csv` (carries a `platform` column).

## Platform A · x86_64 (dev host)

- Host: `Windows-10-10.0.26200-SP0`, CPU `Intel(R) Core(TM) Ultra 9 185H`
- Rust `1.98.1`, target `x86_64-pc-windows-msvc`; AVX2 enabled for the SM4 run
- GmSSL `3.3.0-dev.1183` (commit `24ae482`), Release + AVX2, loaded via FFI in the same Criterion process
- Raw source prefix: `target/criterion/...`

| Crate | Implementation | Unit | Median (ns) | Throughput (MiB/s) |
|---|---|---:|---:|---:|
| SM4 | gmssl_batch | 8 / 64 / 1024 / 4096 | 352.7 / 2618.6 / 42481.0 / 169117.2 | 346.1 / 372.9 / 367.8 / 369.6 |
| SM4 | optimized_batch (AVX2) | 8 / 64 / 1024 / 4096 | 759.1 / 4456.5 / 65696.2 / 261468.2 | 160.8 / 219.1 / 237.8 / 239.0 |
| SM4 | reference_batch | 8 / 64 / 1024 / 4096 | 2043.7 / 12236.3 / 189961.2 / 777448.8 | 59.7 / 79.8 / 82.3 / 80.4 |
| SM3 | gmssl | 1024 / 65536 | 4526.7 / 275316.2 | 215.7 / 227.0 |
| SM3 | rust | 1024 / 65536 | 3287.9 / 204235.0 | 297.0 / 306.0 |

- SM4 AVX2 vs portable: **2.69–2.97×**. GmSSL still fastest here (**1.55×** our AVX2).
- SM3: our Rust **beats** GmSSL (297 vs 216, 306 vs 227 MiB/s).

## Platform B · arm64 (Raspberry Pi 4B)

- Host: `Raspberry Pi 4 Model B Rev 1.5`, SoC `bcm2711`, CPU **Cortex-A72** (ARMv8.0-A), 4 cores, 4 GB
- CPU features `fp asimd evtstrm crc32 cpuid` — **NEON only; no ARMv8.2 SM4/SM3/AES crypto extensions**
- Rust `1.99.0`, target `aarch64-unknown-linux-gnu`, built and run natively; GmSSL `3.3.0-dev.1183` built natively on the Pi and loaded via the same FFI harness
- Governor locked to `performance`; `get_throttled=0x0` throughout (temp 36→52 °C); restored to `ondemand` after
- Raw sources: `benchmarks/arm-raw/`; console logs `benchmarks/arm-raw/arm_bench_run.txt` and `arm_gmssl_run.txt`

| Crate | Implementation | Unit | Median (ns) | Throughput (MiB/s) |
|---|---|---:|---:|---:|
| SM4 | gmssl_batch | 8 / 64 / 1024 / 4096 | 12226.9 / 97648.1 / 1563292.8 / 6252254.4 | 9.98 / 10.00 / 10.00 / 10.00 |
| SM4 | optimized_batch (NEON) | 8 / 64 / 1024 / 4096 | 3277.8 / 22297.9 / 349212.0 / 1395380.5 | 37.26 / 43.80 / 44.76 / 44.77 |
| SM4 | reference_batch | 8 / 64 / 1024 / 4096 | 5068.5 / 36688.6 / 579766.7 / 2316331.3 | 23.93 / 26.43 / 26.80 / 26.80 |
| SM3 | gmssl | 1024 / 65536 | 7912.4 / 472400.6 | 123.42 / 132.30 |
| SM3 | rust | 1024 / 65536 | 17500.1 / 1054460.4 | 55.98 / 59.48 |

### ARM findings (the interesting reversal)

| Comparison | Result | Who wins |
|---|---|---|
| SM4: our NEON vs our portable | 44.77 vs 26.80 MiB/s → **1.67×** | our NEON |
| **SM4: our NEON vs GmSSL** | 44.77 vs 10.00 MiB/s → **≈4.5×** | **us** |
| SM3: GmSSL vs our Rust | 132.3 vs 59.5 MiB/s → **≈2.2×** | GmSSL |

Why: GmSSL's fast SM4 path (`sm4_avx2`, and `vsm4` crypto-extension code) needs AVX2 or ARMv8.2 SM4 instructions. Cortex-A72 has neither, so GmSSL falls back to its **scalar** SM4 → ~10 MiB/s. Our NEON multi-block path needs only baseline NEON, so it runs full speed and **beats GmSSL on this board**. Conversely, GmSSL ships an optimized aarch64 SM3 while our SM3 is a scalar reference, so GmSSL wins SM3 on ARM (and loses it on x86).

## Scope and limitations

- The Rust optimized path vectorizes the round linear transform but performs S-box substitutions per lane; it is **not** a constant-time bitslice implementation. Do not call it cache-timing safe.
- Both platforms now compare against the **same** GmSSL version (`3.3.0-dev.1183`) via the same Criterion FFI harness.
- The SM4 `gmssl_batch` median for arm64 is derived from the recorded run; see `benchmarks/arm-raw/arm_gmssl_run.txt` for the exact Criterion console output.

## Reproduction

x86_64 (Windows host):

```
GMSSL_DLL=<libgmssl.dll> RUSTFLAGS="-C target-feature=+avx2" \
  cargo bench -p sm4 --features gmssl-bench --bench sm4_bench -- --sample-size 30 --warm-up-time 1 --measurement-time 2
GMSSL_DLL=<libgmssl.dll> cargo bench -p sm3 --features gmssl-bench --bench sm3_bench
python benchmarks/summarize.py
```

arm64 (on the Raspberry Pi 4B, native):

```
bash benchmarks/bench_arm.sh                 # Rust only, freq-locked
bash benchmarks/bench_arm_gmssl.sh           # Rust + GmSSL via FFI, freq-locked
# pull arm-raw/ estimates back, then:
python benchmarks/summarize_arm.py
```
