#!/usr/bin/env bash
# Wrapper: start PX4 SITL, then run webviz (with --mavlink) in the foreground.
# Managed by the a136-dashboard systemd unit so it survives across sessions.
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

PX4DIR="${PX4DIR:-$HOME/PX4-Autopilot}"
REPO="${REPO:-/mnt/d/code/mima/a1-36-drone-crypto/push-worktree}"
PORT="${PORT:-8899}"
AIRFRAME="${AIRFRAME:-10040}"          # sihsim_quadx (has sensors)
WITH_LINK="${WITH_LINK:-0}"

echo "[dashboard] repo=$REPO port=$PORT airframe=$AIRFRAME with_link=$WITH_LINK"

# --- start SITL ---
pkill -f "bin/px4" 2>/dev/null || true
sleep 2
( cd "$PX4DIR/build/px4_sitl_default" && \
  env SYS_AUTOSTART="$AIRFRAME" ./bin/px4 -d -s etc/init.d-posix/rcS -w . \
  > /tmp/px4_dash.log 2>&1 ) &
PX4_PID=$!
echo "[dashboard] SITL pid=$PX4_PID; waiting 22s"
sleep 22
grep -aiE "Simulator|Startup script|Preflight" /tmp/px4_dash.log | tail -3 || true

# --- optional encrypted link (feeds the six-act panels) ---
if [ "$WITH_LINK" = "1" ]; then
  echo "[dashboard] starting encrypted link (gcs + terminal)"
  : > "$REPO/webviz/demo.log"
  ( cd "$REPO" && cargo run -q -p sm2 --example genkeys -- device >/dev/null 2>&1; \
    cargo run -q -p sm2 --example genkeys -- gcs >/dev/null 2>&1 )
  ( cd "$REPO" && ./target/debug/gcs listen --sk gcs_sk.hex --peer-pk device_pk.hex \
      --addr 0.0.0.0:9600 --auth 0.0.0.0:9601 --count 0 >> webviz/demo.log 2>&1 ) &
  sleep 2
  ( cd "$REPO" && ./target/debug/terminal --sk device_sk.hex --peer-pk gcs_pk.hex \
      --sitl udpin:0.0.0.0:14550 --to 127.0.0.1:9600 --auth 127.0.0.1:9601 --count 0 >> webviz/demo.log 2>&1 ) &
fi

cleanup(){ echo "[dashboard] stopping"; pkill -f "bin/px4" 2>/dev/null || true; \
           pkill -f "target/debug/gcs" 2>/dev/null || true; \
           pkill -f "target/debug/terminal" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

# --- run webviz in the foreground (systemd tracks this) ---
cd "$REPO/webviz"
exec python3 server.py --port "$PORT" --log "$REPO/webviz/demo.log" \
     --mavlink "udpin:0.0.0.0:14550"
