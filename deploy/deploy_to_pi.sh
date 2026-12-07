#!/usr/bin/env bash
# 在开发机（WSL）上运行：交叉编译并把终端程序部署到树莓派
# 用法: bash deploy/deploy_to_pi.sh pi@<树莓派IP>
set -euo pipefail

PI=${1:?用法: bash deploy/deploy_to_pi.sh pi@<树莓派IP>}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TARGET=aarch64-unknown-linux-gnu

echo "== 1/3 交叉编译 ARM64 终端程序 =="
export PATH="$HOME/.cargo/bin:$PATH"
cd "$ROOT"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release --target $TARGET -p terminal

echo "== 2/3 上传二进制与密钥 =="
ssh "$PI" 'mkdir -p ~/a1-36'
scp "$ROOT/target/$TARGET/release/terminal" "$PI":~/a1-36/
scp "$ROOT"/device_sk.hex "$ROOT"/device_pk.hex "$ROOT"/gcs_pk.hex "$PI":~/a1-36/ 2>/dev/null || \
  echo "（密钥文件不在仓库根目录，请先运行: cargo run -p sm2 --example genkeys -- device / gcs）"

echo "== 3/3 完成 =="
echo "SSH 到树莓派后运行:  cd ~/a1-36 && ./terminal --sk device_sk.hex --peer-pk gcs_pk.hex \\"
echo "    --sitl udpin:0.0.0.0:14550 --to <地面站IP>:9600 --auth <地面站IP>:9601"
