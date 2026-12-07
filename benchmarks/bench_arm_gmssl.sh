#!/usr/bin/env bash
# ARM benchmark run on Raspberry Pi 4B, comparing Rust (NEON) against GmSSL.
# Requires GmSSL built natively at $HOME/GmSSL (libgmssl.so) and the sm4/sm3
# crates' `gmssl-bench` feature. Locks CPU frequency, runs Criterion, restores.
set -uo pipefail
source "$HOME/.cargo/env"
cd "$HOME/a1-36"

export GMSSL_DLL="$HOME/GmSSL/build/bin/libgmssl.so"
export LD_LIBRARY_PATH="$HOME/GmSSL/build/bin:${LD_LIBRARY_PATH:-}"
echo "GMSSL_DLL=$GMSSL_DLL"
if [ ! -e "$GMSSL_DLL" ]; then echo "GmSSL not found at $GMSSL_DLL"; exit 1; fi

echo "=== platform ==="
tr -d '\0' < /sys/firmware/devicetree/base/model; echo
grep -m1 '^Features' /proc/cpuinfo
rustc -V

echo "=== lock frequency (performance) ==="
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_governor
echo "throttled=$(vcgencmd get_throttled) temp=$(vcgencmd measure_temp)"

echo "=== SM4: Rust reference/optimized + GmSSL (same Criterion process) ==="
cargo bench -p sm4 --features gmssl-bench --bench sm4_bench -- --sample-size 20 --warm-up-time 1 --measurement-time 2
echo "SM4_EXIT=$?"

echo "=== SM3: Rust + GmSSL (same Criterion process) ==="
cargo bench -p sm3 --features gmssl-bench --bench sm3_bench -- --sample-size 20 --warm-up-time 1 --measurement-time 2
echo "SM3_EXIT=$?"

echo "throttled=$(vcgencmd get_throttled) temp=$(vcgencmd measure_temp)"
echo "=== restore frequency (ondemand) ==="
echo ondemand | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_governor
echo "ARM_GMSSL_DONE"
