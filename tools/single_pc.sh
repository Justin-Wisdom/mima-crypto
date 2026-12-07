#!/usr/bin/env bash
# A1-36 单机一键演示（WSL/Linux；与 tools/single_pc.ps1 同拓扑，读 tools/topo.env）。
# 用法： bash tools/single_pc.sh [count]
# 以后拆多机：只改 topo.env 的 IP，本脚本各段拆到对应机器执行即可
#   （机器A: terminal+遥测源 / 机器B: gcs+看板 / 机器C: attacker / 任意: cloud）。
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
set -a; source "$REPO/tools/topo.env"; set +a
COUNT="${1:-$COUNT}"
LOGDIR="$REPO/webviz/logs"
TAIL_ARGS="$LOGDIR/cloud.log,$LOGDIR/gcs.log,$LOGDIR/terminal.log,$LOGDIR/attacker.log,$LOGDIR/uplink.log"

echo "== [0/6] 清理 =="
pkill -f 'target/debug/(gcs|terminal|cloud)' 2>/dev/null
pkill -f 'tools/attacker.py' 2>/dev/null
pkill -f 'webviz/server.py' 2>/dev/null
sleep 1

echo "== [1/6] 编译 =="
cargo build -p terminal -p gcs -p cloud -p sm2 2>&1 | tail -2

echo "== [2/6] 密钥/载荷 =="
(cd "$REPO" && [ -f device_sk.hex ] || {
  cargo run -q -p sm2 --example genkeys -- device
  cargo run -q -p sm2 --example genkeys -- gcs
  cargo run -q -p sm2 --example genkeys -- user
})
[ -f "$REPO/flight-cam.bin" ] || head -c 200000 /dev/urandom > "$REPO/flight-cam.bin"
mkdir -p "$LOGDIR"; rm -f "$LOGDIR"/*.log; : > "$LOGDIR/uplink.log"

echo "== [3/6] 起服务 =="
"$REPO/target/debug/cloud" server --addr "$CLOUD_ADDR" --dir "$REPO/cloud-data" --device-pk "$REPO/device_pk.hex" >>"$LOGDIR/cloud.log" 2>&1 &
sleep 1
"$REPO/target/debug/gcs" listen --sk "$REPO/gcs_sk.hex" --peer-pk "$REPO/device_pk.hex" \
  --addr "$GCS_ADDR" --auth "$GCS_AUTH" --selftest-attacks --count "$COUNT" >>"$LOGDIR/gcs.log" 2>&1 &
sleep 1
python3 "$REPO/tools/attacker.py" --listen "$ATTACKER_LISTEN" --target "$GCS_ADDR" --attack-after "$ATTACK_AFTER" >>"$LOGDIR/attacker.log" 2>&1 &
sleep 1
python3 "$REPO/webviz/server.py" --port "$WEB_PORT" --log "$TAIL_ARGS" >>"$LOGDIR/web.log" 2>&1 &
sleep 1
"$REPO/target/debug/terminal" --sk "$REPO/device_sk.hex" --peer-pk "$REPO/gcs_pk.hex" \
  --sitl "udpin:$DRONE_SIM_HOST:$DRONE_SIM_PORT" --to "$ATTACKER_LISTEN" --auth "$GCS_AUTH" --count "$COUNT" >>"$LOGDIR/terminal.log" 2>&1 &
sleep 2

echo "== [4/6] 遥测源 =="
python3 "$REPO/tools/send_mavlink.py" "$COUNT" "$DRONE_SIM_HOST" "$DRONE_SIM_PORT"
sleep 3

echo "== [5/6] 上云+回放 =="
UPLOG="$LOGDIR/uplink.log"
"$REPO/target/debug/terminal" uplink --sk "$REPO/device_sk.hex" --user-pk "$REPO/user_pk.hex" \
  --file "$REPO/flight-cam.bin" --cloud "$CLOUD_ADDR" 2>&1 | tee -a "$UPLOG"
"$REPO/target/debug/cloud" user --addr "$CLOUD_ADDR" list 2>&1 | tee -a "$UPLOG"
"$REPO/target/debug/cloud" user --addr "$CLOUD_ADDR" fetch 000001 \
  --sk "$REPO/user_sk.hex" --device-pk "$REPO/device_pk.hex" -o "$REPO/out-single.bin" 2>&1 | tee -a "$UPLOG"
cmp "$REPO/flight-cam.bin" "$REPO/out-single.bin" && echo "回放逐字节一致"

echo "== [6/6] 结果 =="
echo "看板：  http://127.0.0.1:$WEB_PORT"
grep -ahE "双向身份|攻击自测全部|达到 --count|重放攻击已发送|篡改攻击已发送|伪造攻击已发送|非法报文被拒绝|云平台响应|已写出" "$LOGDIR"/*.log | tail -20
echo "停止：  bash tools/stop_single_pc.sh"
