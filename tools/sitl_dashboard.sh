#!/usr/bin/env bash
# One-shot: start PX4 SITL (with a sensor-equipped airframe) + the webviz
# dashboard (with --mavlink telemetry/control), optionally alongside the
# project's encrypted link (terminal + gcs) whose logs feed the six-act panels.
#
# Run inside WSL:  bash tools/sitl_dashboard.sh [--with-link] [--port 8899]
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

PX4DIR="${PX4DIR:-$HOME/PX4-Autopilot}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PORT=8899
WITH_LINK=0
# Airframe with full simulated sensors so the vehicle can actually arm/fly.
# 10040 = sihsim_quadx (SIH, no Gazebo needed). Fall back to `none` if unset.
AIRFRAME="${AIRFRAME:-10040}"
for a in "$@"; do
  case "$a" in
    --with-link) WITH_LINK=1;;
    --port) shift;;
    --port=*) PORT="${a#--port=}";;
    [0-9]*) PORT="$a";;
  esac
done

echo "[1/3] start SITL (airframe=$AIRFRAME)"
pkill -f "bin/px4" 2>/dev/null; sleep 2
( cd "$PX4DIR/build/px4_sitl_default" && env SYS_AUTOSTART="$AIRFRAME" \
    ./bin/px4 -d -s etc/init.d-posix/rcS -w . > /tmp/px4_dash.log 2>&1 & )
sleep 22
echo "    px4 log tail:"; grep -aiE "Simulator|Startup|Preflight" /tmp/px4_dash.log | tail -3

if [ "$WITH_LINK" = "1" ]; then
  echo "[2/3] encrypted link: gcs + terminal (logs -> webviz/demo.log)"
  : > "$REPO/webviz/demo.log"
  ( cd "$REPO" && cargo run -q -p sm2 --example genkeys -- device >/dev/null 2>&1; cargo run -q -p sm2 --example genkeys -- gcs >/dev/null 2>&1 )
  ( cd "$REPO" && ./target/debug/gcs listen --sk gcs_sk.hex --peer-pk device_pk.hex \
      --addr 0.0.0.0:9600 --auth 0.0.0.0:9601 --count 0 >> webviz/demo.log 2>&1 & )
  sleep 2
  ( cd "$REPO" && ./target/debug/terminal --sk device_sk.hex --peer-pk gcs_pk.hex \
      --sitl udpin:0.0.0.0:14550 --to 127.0.0.1:9600 --auth 127.0.0.1:9601 --count 0 >> webviz/demo.log 2>&1 & )
else
  echo "[2/3] (skip encrypted link; pass --with-link to include it)"
fi

echo "[3/3] start webviz on :$PORT with --mavlink"
( cd "$REPO/webviz" && python3 server.py --port "$PORT" \
    --log "$REPO/webviz/demo.log" --mavlink "udpin:0.0.0.0:14550" > /tmp/webviz_dash.log 2>&1 & )
sleep 4
echo "    webviz log:"; tail -4 /tmp/webviz_dash.log
echo
echo "打开浏览器: http://127.0.0.1:$PORT"
echo "停止: pkill -f 'webviz/server.py'; pkill -f 'bin/px4'; pkill -f 'target/debug/(gcs|terminal)'"
