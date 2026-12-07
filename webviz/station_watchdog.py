#!/usr/bin/env python3
"""A1-36 基站看护 · 断流自动恢复

故障特征（已多次实测复现）：树莓派 terminal 转发计数正常增长，但长时间存活的
UDP 流被中间路由器老化，加密遥测包到不了基站——从树莓派侧看一切正常，只有基站
侧能检测到。本脚本轮询看板 /api/mode：
  - 连续 STALE_N 次 live=false → SSH 到树莓派重启 terminal（新源端口=新流，恢复传输）
  - 冷却窗口内限次，避免网络真断时疯狂重试
  - 全程写日志到 webviz/logs/watchdog.log

用法：
    python webviz/station_watchdog.py                # 前台运行（Ctrl+C 停止）
    python webviz/station_watchdog.py --once         # 单次检查并打印状态（不重启）
"""
from __future__ import annotations

import argparse
import io
import json
import subprocess
import sys
import time
import urllib.request
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOGS = HERE / "logs"


def log(msg: str) -> None:
    line = time.strftime("[%H:%M:%S] ") + msg
    print(line, flush=True)
    try:
        LOGS.mkdir(exist_ok=True)
        with (LOGS / "watchdog.log").open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def is_live(web: str) -> bool | None:
    """查询看板链路模式；None = 看板不可达。"""
    try:
        with urllib.request.urlopen(f"http://{web}/api/mode", timeout=5) as r:
            return bool(json.load(r).get("live"))
    except OSError:
        return None


def restart_drone_terminal(host: str, user: str, password: str) -> bool:
    """SSH 到树莓派执行重启脚本；返回是否成功。"""
    try:
        import paramiko
    except ImportError:
        log("缺少 paramiko，无法远程重启（pip install paramiko）")
        return False
    try:
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(host, username=user, password=password, timeout=10,
                  look_for_keys=False, allow_agent=False)
        _, so, se = c.exec_command("bash a1-36/restart_terminal.sh", timeout=30)
        out = so.read().decode(errors="replace")
        c.close()
        ok = "release/terminal" in out and "未启动" not in out
        log("远端重启完成：" + ("成功" if ok else "输出异常") + " | " + out.strip().splitlines()[-1][:80])
        return ok
    except Exception as e:  # noqa: BLE001
        log(f"远程重启失败（无人机可能不在线）：{e}")
        return False


def relaunch_station(port: int) -> bool:
    """看板不可达（整栈被杀/崩溃）时，重新拉起完整基站栈（gcs+webviz，分离进程）。"""
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        with (LOGS / "station-autorestart.log").open("a", encoding="utf-8") as f:
            f.write(f"\n===== 看护重拉基站 {stamp} =====\n")
            flags = 0x00000008 | 0x00000200 if sys.platform == "win32" else 0  # DETACHED|NEW_GROUP
            subprocess.Popen(
                [sys.executable, "-u", str(HERE / "station_demo.py"), "--port", str(port)],
                stdout=f, stderr=subprocess.STDOUT, cwd=str(HERE.parent),
                creationflags=flags, close_fds=True)
        return True
    except OSError as e:
        log(f"重拉基站失败: {e}")
        return False


def main() -> None:
    ap = argparse.ArgumentParser(description="A1-36 基站断流看护")
    ap.add_argument("--web", default="127.0.0.1:8898", help="看板地址")
    ap.add_argument("--drone", default="127.0.0.1", help="树莓派地址")
    ap.add_argument("--user", default="pi")
    ap.add_argument("--password", default="raspberry")
    ap.add_argument("--interval", type=int, default=30, help="检查间隔（秒）")
    ap.add_argument("--stale", type=int, default=6, help="连续多少次不新鲜后重启（×interval）")
    ap.add_argument("--cooldown", type=int, default=600, help="重启冷却窗口（秒）")
    ap.add_argument("--max-per-window", type=int, default=3, help="冷却窗口内最多重启次数")
    ap.add_argument("--once", action="store_true", help="单次检查后退出")
    ap.add_argument("--web-stale", type=int, default=4,
                    help="看板连续不可达多少次后重拉整栈（×interval，默认 4=约 2 分钟）")
    ap.add_argument("--web-cooldown", type=int, default=900,
                    help="重拉整栈的冷却窗口（秒，默认 900）")
    args = ap.parse_args()

    try:
        web_port = int(args.web.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        web_port = 8898

    log(f"看护启动：web={args.web} drone={args.drone} "
        f"（断流 {args.stale}×{args.interval}s 重启 terminal；"
        f"看板失联 {args.web_stale}×{args.interval}s 重拉整栈，冷却 {args.web_cooldown}s）")
    fails: deque[int] = deque()
    restarts: deque[float] = deque()
    web_restarts: deque[float] = deque()
    miss = 0
    web_miss = 0
    while True:
        live = is_live(args.web)
        if args.once:
            log("单次检查：" + {True: "实时链路", False: "断流/待命", None: "看板不可达"}[live])
            return
        if live is None:
            miss = 0
            web_miss += 1
            log(f"看板不可达（{web_miss}/{args.web_stale}）")
            if web_miss >= args.web_stale:
                now = time.time()
                while web_restarts and now - web_restarts[0] > args.web_cooldown:
                    web_restarts.popleft()
                if web_restarts:
                    log(f"冷却窗口内已重拉过 {len(web_restarts)} 次，暂缓（请人工检查端口占用/进程冲突）")
                    web_miss = 0
                else:
                    log("重拉完整基站栈（gcs+webviz）…")
                    if relaunch_station(web_port):
                        web_restarts.append(now)
                        time.sleep(8)  # 等 gcs/webviz 起来
                        restart_drone_terminal(args.drone, args.user, args.password)
                        miss = 0
                    web_miss = 0
        elif live:
            if miss >= args.stale:
                log("链路已恢复")
            miss = 0
        else:
            miss += 1
            if miss >= args.stale:
                now = time.time()
                while restarts and now - restarts[0] > args.cooldown:
                    restarts.popleft()
                if len(restarts) >= args.max_per_window:
                    log(f"断流持续但冷却窗口内已重启 {len(restarts)} 次，暂缓（检查无人机网络）")
                    miss = 0
                else:
                    log(f"断流 {miss * args.interval}s，重启树莓派 terminal…")
                    if restart_drone_terminal(args.drone, args.user, args.password):
                        restarts.append(now)
                    miss = 0
        time.sleep(args.interval)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    main()
