#!/usr/bin/env bash
# Pi-side recurring uplink: fresh payload every INTERVAL via terminal uplink.
# Keeps the ground-station cloud/user panels live during long demos.
# Usage: bash ~/a1-36/tools/pi_uplink_loop.sh [cloud_addr] [interval_sec]
set -uo pipefail
CLOUD="${1:-127.0.0.1:9700}"
INTERVAL="${2:-180}"
cd ~/a1-36
i=0
while true; do
  i=$((i + 1))
  F="/tmp/pi-cam-loop-$i.bin"
  python3 -c "import os; open('$F','wb').write(os.urandom(50000))"
  ./target/debug/terminal uplink --sk device_sk.hex --user-pk user_pk.hex \
    --file "$F" --cloud "$CLOUD" 2>&1
  rm -f "$F"
  sleep "$INTERVAL"
done
