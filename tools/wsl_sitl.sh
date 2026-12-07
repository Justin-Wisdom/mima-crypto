#!/usr/bin/env bash
# WSL side of the drone twin: PX4 SITL + bidirectional MAVLink relay.
# The dashboard itself runs on WINDOWS (tools\win_drone.ps1) so the browser
# uses a stable localhost:8899 instead of the flaky WSL2 localhost relay.
#
# Run from Windows:  wsl -d Ubuntu-22.04 -- bash <repo>/tools/wsl_sitl.sh start
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PX4DIR="${PX4DIR:-$HOME/PX4-Autopilot}"
AIRFRAME="${AIRFRAME:-10040}"
PI="${PI:-127.0.0.1:14550}"

case "${1:-start}" in
  stop)
    pkill -f 'bin/px4 ' 2>/dev/null
    pkill -f 'wsl_relay' 2>/dev/null
    echo "wsl sitl stopped"
    ;;
  start)
    pkill -f 'bin/px4 ' 2>/dev/null
    pkill -f 'wsl_relay' 2>/dev/null
    pkill -f 'mav_router' 2>/dev/null
    pkill -f 'port 8899' 2>/dev/null
    sleep 1
    echo "[1/2] SITL (airframe $AIRFRAME)"
    ( cd "$PX4DIR/build/px4_sitl_default" \
      && SYS_AUTOSTART="$AIRFRAME" nohup ./bin/px4 -d -s etc/init.d-posix/rcS -w . > /tmp/a136_sitl.log 2>&1 & )
    sleep 3
    WIN="$(ip route show default | awk '{print $3}')"
    echo "[2/2] relay 14550 -> Windows $WIN:14550 + Pi $PI (1/10)"
    ( cd "$REPO" && nohup python3 tools/wsl_relay.py --listen 0.0.0.0:14550 \
      --win "$WIN:14550" --pi "$PI" --every 10 > /tmp/a136_relay.log 2>&1 & )
    sleep 2
    echo "relay up. Now start the Windows dashboard: tools\\win_drone.ps1"
    ;;
esac
