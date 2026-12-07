#!/usr/bin/env bash
# End-to-end demo: real PX4 SITL -> terminal (SM4-GCM encrypt) -> gcs (decrypt).
#
# Verified on: WSL2 Ubuntu 22.04, PX4-Autopilot v1.15.0, headless "none" simulator.
#
# Prerequisites (one-time):
#   - PX4 built:  ~/PX4-Autopilot/build/px4_sitl_default/bin/px4
#   - Rust in WSL, and terminal/gcs built as *Linux* binaries:
#       cd <repo> && cargo build -p terminal -p gcs
#     NOTE: use Linux binaries inside WSL. A Windows .exe cannot receive SITL's
#     localhost UDP because WSL2 uses a NAT network.
#
# Run from inside WSL:  bash tools/sitl_e2e.sh
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

PX4DIR="${PX4DIR:-$HOME/PX4-Autopilot}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${BIN:-$REPO/target/debug}"
COUNT="${COUNT:-150}"
WORK="${WORK:-/tmp/a136_e2e}"
rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK"

echo "[1/5] keys"
# 密钥直接生成在 $WORK，避免污染仓库根目录（旧版先写 REPO 再 cp 会留下 hex 残留）
( cd "$WORK" && cargo run -q --manifest-path "$REPO/Cargo.toml" -p sm2 --example genkeys -- device >/dev/null 2>&1; cargo run -q --manifest-path "$REPO/Cargo.toml" -p sm2 --example genkeys -- gcs >/dev/null 2>&1 )
# 兼容旧残留：若 WORK 生成失败才回退拷 REPO（并提示清理）
if [[ ! -f "$WORK/device_sk.hex" && -f "$REPO/device_sk.hex" ]]; then
  cp "$REPO"/device_sk.hex "$REPO"/device_pk.hex "$REPO"/gcs_sk.hex "$REPO"/gcs_pk.hex "$WORK"/
  echo "  WARN: 使用仓库根旧密钥残留，建议删除 $REPO/*_sk.hex $REPO/*_pk.hex"
fi

echo "[2/5] start SITL"
pkill -f "bin/px4" 2>/dev/null; sleep 2
( cd "$PX4DIR/build/px4_sitl_default" && ./bin/px4 -d -s etc/init.d-posix/rcS -w . > "$WORK/px4.log" 2>&1 & echo $! > "$WORK/px4.pid" )
sleep 22
echo "  px4 pid=$(cat "$WORK/px4.pid")"

echo "[3/5] start gcs (decrypt listener)"
"$BIN/gcs" listen --sk gcs_sk.hex --peer-pk device_pk.hex --addr 0.0.0.0:9600 --auth 0.0.0.0:9601 --count 0 > "$WORK/gcs.log" 2>&1 &
GCSPID=$!; sleep 2

echo "[4/5] start terminal (SITL --encrypt--> gcs)"
"$BIN/terminal" --sk device_sk.hex --peer-pk gcs_pk.hex \
  --sitl udpin:0.0.0.0:14550 --to 127.0.0.1:9600 --auth 127.0.0.1:9601 --count "$COUNT" > "$WORK/term.log" 2>&1 &
TERMPID=$!

echo "[5/5] waiting for $COUNT messages"
for _ in $(seq 1 40); do sleep 3; grep -q "达到 --count" "$WORK/term.log" 2>/dev/null && break; done

echo "----- terminal -----"; cat "$WORK/term.log"
echo "----- gcs -----"; cat "$WORK/gcs.log"
echo "----- metrics -----"
echo "forwarded : $(grep -oE '已加密转发 [0-9]+' "$WORK/term.log" | tail -1)"
echo "rejected  : $(grep -c '非法报文被拒绝' "$WORK/gcs.log")"
echo "logs in   : $WORK"

kill $TERMPID $GCSPID 2>/dev/null; pkill -f "bin/px4" 2>/dev/null
echo "E2E_DONE"
