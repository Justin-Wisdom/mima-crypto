#!/usr/bin/env python3
"""A1-36 活攻击者（在路径上的 UDP 转发 + 注入）。

定位：演示拓扑里的"攻击者电脑"。平时把 terminal 发往 GCS 的加密包原样转发，
攒够包后自动注入三发：重放（原样重发）/ 篡改（改 1 字节）/ 伪造（随机字节），
GCS 应全部拒绝（看板计数 rej+3，日志出现"非法报文被拒绝"）。

为什么用转发而不是抓包：单机演示没有端口镜像，raw socket 在 Windows 要管理员
权限还不稳定。转发即"在路径上"，和以后多机时攻击者串在链路中间完全等价：
  terminal --to <attacker_listen> ； attacker --target <gcs_addr>。

用法：
    python tools/attacker.py --listen 127.0.0.1:9610 --target 127.0.0.1:9600
    python tools/attacker.py --listen 127.0.0.1:9610 --target 127.0.0.1:9600 \
        --attack-after 15 --attack replay,tamper,forge
    python tools/attacker.py --listen ... --target ... --attack none   # 纯转发

日志（进 demo.log 供看板解析）：
    [attacker] 监听 127.0.0.1:9610 -> 转发 127.0.0.1:9600 开始
    [attacker] 已转发 10 条（最新 57 字节）
    [attacker] 重放攻击已发送（57 字节）
    [attacker] 篡改攻击已发送（57 字节）
    [attacker] 伪造攻击已发送（57 字节）

只用标准库，无第三方依赖。
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import time

try:
    if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def parse_addr(s: str) -> tuple[str, int]:
    host, _, port = s.rpartition(":")
    return host, int(port)


def main() -> None:
    ap = argparse.ArgumentParser(description="A1-36 live attacker (forward + inject)")
    ap.add_argument("--listen", default="127.0.0.1:9610")
    ap.add_argument("--target", default="127.0.0.1:9600")
    ap.add_argument("--attack", default="all",
                    help="replay,tamper,forge 的子集（逗号分隔），all=三发，none=纯转发")
    ap.add_argument("--attack-after", type=int, default=15,
                    help="转发够多少条后注入（默认 15）")
    ap.add_argument("--forward-log-every", type=int, default=10)
    args = ap.parse_args()

    listen = parse_addr(args.listen)
    target = parse_addr(args.target)
    want = args.attack.lower()
    if want == "all":
        kinds = ["replay", "tamper", "forge"]
    elif want == "none":
        kinds = []
    else:
        kinds = [k.strip() for k in want.split(",") if k.strip()]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(listen)
    sock.settimeout(0.5)
    print(f"[attacker] 监听 {args.listen} -> 转发 {args.target} 开始", flush=True)

    n = 0
    last: bytes = b""
    attacked = False
    while True:
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        # 正常转发（攻击者平时不阻断，只旁观+计数）
        sock.sendto(data, target)
        n += 1
        last = data
        if n == 1 or n % args.forward_log_every == 0:
            print(f"[attacker] 已转发 {n} 条（最新 {len(data)} 字节）", flush=True)
        # 攒够包后注入一次
        if kinds and not attacked and n >= args.attack_after and last:
            attacked = True
            time.sleep(0.3)
            if "replay" in kinds:
                sock.sendto(last, target)
                print(f"[attacker] 重放攻击已发送（{len(last)} 字节）", flush=True)
                time.sleep(0.3)
            if "tamper" in kinds:
                bad = bytearray(last)
                bad[len(bad) // 2] ^= 1
                sock.sendto(bytes(bad), target)
                print(f"[attacker] 篡改攻击已发送（{len(bad)} 字节）", flush=True)
                time.sleep(0.3)
            if "forge" in kinds:
                forge = os.urandom(len(last))
                sock.sendto(forge, target)
                print(f"[attacker] 伪造攻击已发送（{len(forge)} 字节）", flush=True)


if __name__ == "__main__":
    main()
