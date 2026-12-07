#!/bin/bash
# A1-36 无人机端 terminal 一键重启（由基站侧远程调用）
cd /home/pi/a1-36 || exit 1
pkill -f "release/terminal"
sleep 1
nohup ./target/release/terminal --sk device_sk.hex --peer-pk gcs_pk.hex \
  --sitl udpin:0.0.0.0:14550 \
  --to 127.0.0.1:9600 --auth 127.0.0.1:9601 \
  --count 0 >> terminal.log 2>&1 < /dev/null &
sleep 2
echo "--- terminal 状态 ---"
pgrep -af "release/terminal" | grep -v pgrep || echo "未启动"
tail -2 terminal.log
