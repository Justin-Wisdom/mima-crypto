#!/usr/bin/env bash
# ARM benchmark run on Raspberry Pi 4B (Cortex-A72, NEON path).
# Locks CPU frequency for reproducibility, runs Criterion, restores governor.
set -uo pipefail
source "$HOME/.cargo/env"
cd "$HOME/a1-36"

echo "=== platform ==="
tr -d '\0' < /sys/firmware/devicetree/base/model; echo
grep -m1 '^Features' /proc/cpuinfo
rustc -V

echo "=== lock frequency (performance) ==="
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_governor
echo "throttled=$(vcgencmd get_throttled) temp=$(vcgencmd measure_temp)"

echo "=== SM4 criterion (NEON optimized vs portable reference) ==="
cargo bench -p sm4 --bench sm4_bench -- --sample-size 20 --warm-up-time 1 --measurement-time 2
echo "SM4_EXIT=$?"

echo "=== SM3 criterion ==="
cargo bench -p sm3 --bench sm3_bench -- --sample-size 20 --warm-up-time 1 --measurement-time 2
echo "SM3_EXIT=$?"

echo "throttled=$(vcgencmd get_throttled) temp=$(vcgencmd measure_temp)"
echo "=== restore frequency (ondemand) ==="
echo ondemand | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_governor
echo "ARM_BENCH_DONE"
