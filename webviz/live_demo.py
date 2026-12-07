#!/usr/bin/env python3
"""A1-36 一键活演示 · 完整加密闭环（无需 SITL / 树莓派 / WSL）

拉起四个进程，组成真实的双向控制链路：

    ┌────┐ MAVLink 明文 ┌──────────┐ link1 加密(UDP 9600) ┌─────┐ 解密日志 ┌────────┐
    │vfc │ ──────────→ │ terminal │ ───────────────────→ │ gcs │ ───────→ │ webviz │
    │飞控│ ←────────── │  树莓派  │ ←─────────────────── │基站 │ ←─C2按钮─ │ 看板   │
    └────┘ 命令注入    └──────────┘  link1 加密(UDP 9602) └─────┘  14550   └────────┘

- vfc（webviz/vfc.py）：虚拟四旋翼，替代 PX4 SITL —— 收到加密下发的命令
  （解锁/起飞/降落/返航/模式/急停/定点）后按简单模型飞行，遥测 + COMMAND_ACK
  经链路①加密回传，看板 HUD/轨迹/回执全部实时刷新。
- gcs / terminal：仓库 Rust 二进制（target/release），不改动密码协议。
- webviz：server.py --index gcs.html，C2 按钮经 --c2 指向 gcs --qgc-in。

用法：
    python webviz/live_demo.py                 # 默认 http://127.0.0.1:8898
    python webviz/live_demo.py --port 8898 --reclaim   # 端口被占时强制回收

Ctrl+C 结束全部子进程。若端口被残留 gcs/terminal/看板占用，先按提示处理
（或加 --reclaim 自动清掉占用者）。
"""
from __future__ import annotations

import argparse
import atexit
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
LOGS = HERE / "logs"

# 本地闭环端口表（与 README 一致；均回环，不对外）
GCS_ADDR = "127.0.0.1:9600"       # gcs 遥测解密监听（terminal --to）
GCS_AUTH = "127.0.0.1:9601"       # gcs SM2 双向认证（TCP）
TERM_SITL = "127.0.0.1:14560"     # terminal 收飞控遥测（vfc 发往这里）
TERM_CMD = "127.0.0.1:9602"       # terminal 收加密命令（gcs 下发）
GCS_QGCIN = "127.0.0.1:14550"     # gcs 收 QGC/看板命令（webviz --c2）

NEED_PORTS = [
    ("UDP", 9600, "gcs 遥测"),
    ("TCP", 9601, "gcs 认证"),
    ("UDP", 9602, "terminal 命令"),
    ("UDP", 14550, "gcs QGC 命令入"),
    ("UDP", 14560, "terminal SITL 遥测入"),
]


def _bind_test(proto: str, port: int) -> int | None:
    """返回占用端口的 PID（未占用返回 None）。"""
    fam = socket.AF_INET
    typ = socket.SOCK_STREAM if proto == "TCP" else socket.SOCK_DGRAM
    s = socket.socket(fam, typ)
    try:
        s.bind(("127.0.0.1", port))
        return None
    except OSError:
        out = subprocess.run(
            ["netstat", "-ano", "-p", proto],
            capture_output=True, text=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and f"127.0.0.1:{port}" in parts[1] or \
               (len(parts) >= 5 and f"0.0.0.0:{port}" in parts[1]):
                if parts[3] == "LISTENING" or proto == "UDP":
                    try:
                        return int(parts[4])
                    except ValueError:
                        return None
        return -1  # 被占用但 PID 未知
    finally:
        s.close()


def preflight(reclaim: bool, web_port: int) -> bool:
    blockers = []
    for proto, port, what in NEED_PORTS + [("TCP", web_port, "webviz 看板")]:
        pid = _bind_test(proto, port)
        if pid is not None:
            blockers.append((proto, port, what, pid))
    if not blockers:
        return True
    print("[live] 以下端口被占用：")
    for proto, port, what, pid in blockers:
        print(f"       {proto} {port:>5}  {what}  (PID {pid if pid > 0 else '?'})")
    if not reclaim:
        print("[live] 关掉占用进程后重试，或用 --reclaim 自动回收。")
        return False
    for proto, port, what, pid in blockers:
        if pid and pid > 0:
            r = subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                               capture_output=True, text=True)
            print(f"[live] 已回收 {proto} {port}（{what}，PID {pid}）：{r.returncode == 0}")
    time.sleep(1.0)
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description="A1-36 一键活演示（完整加密闭环）")
    ap.add_argument("--port", type=int, default=8898, help="看板端口（默认 8898）")
    ap.add_argument("--bin-dir", default=str(REPO / "target" / "release"),
                    help="gcs/terminal 二进制目录（默认 target/release）")
    ap.add_argument("--reclaim", action="store_true",
                    help="端口被残留进程占用时自动回收")
    args = ap.parse_args()

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    gcs_bin = Path(args.bin_dir) / ("gcs.exe" if sys.platform == "win32" else "gcs")
    term_bin = Path(args.bin_dir) / ("terminal.exe" if sys.platform == "win32" else "terminal")
    for b, hint in [(gcs_bin, "cargo build --release -p gcs"),
                    (term_bin, "cargo build --release -p terminal")]:
        if not b.exists():
            print(f"[live] 缺少二进制 {b}，请先构建：{hint}")
            sys.exit(1)

    if not preflight(args.reclaim, args.port):
        sys.exit(1)

    LOGS.mkdir(exist_ok=True)
    live_gcs = LOGS / "live-gcs.log"
    live_term = LOGS / "live-terminal.log"
    live_vfc = LOGS / "live-vfc.log"
    for f in (live_gcs, live_term, live_vfc):
        f.write_bytes(b"")

    procs: list[tuple[str, subprocess.Popen]] = []
    files = []

    def spawn(name, cmd, log):
        f = log.open("wb")
        files.append(f)
        p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT,
                             cwd=str(REPO))
        procs.append((name, p))
        print(f"[live] 启动 {name:<9} PID {p.pid:>6}  →  {log.relative_to(REPO)}")

    def cleanup():
        for name, p in reversed(procs):
            if p.poll() is None:
                try:
                    p.terminate()
                    print(f"[live] 已停止 {name} (PID {p.pid})")
                except OSError:
                    pass
        for f in files:
            f.close()

    atexit.register(cleanup)

    print("[live] A1-36 一键活演示 · 完整加密闭环（vfc 虚拟飞控 ↔ link1 SM4-GCM ↔ 基站看板）")
    spawn("gcs", [str(gcs_bin), "listen",
                  "--sk", "gcs_sk.hex", "--peer-pk", "device_pk.hex",
                  "--addr", GCS_ADDR, "--auth", GCS_AUTH,
                  "--qgc-in", f"udpin:{GCS_QGCIN}",
                  "--selftest-attacks", "--count", "0"], live_gcs)
    time.sleep(0.6)
    spawn("terminal", [str(term_bin),
                       "--sk", "device_sk.hex", "--peer-pk", "gcs_pk.hex",
                       "--sitl", f"udpin:{TERM_SITL}",
                       "--to", GCS_ADDR, "--auth", GCS_AUTH,
                       "--cmd", TERM_CMD], live_term)
    time.sleep(0.6)
    spawn("vfc", [sys.executable, "-u", str(HERE / "vfc.py"),
                  "--to", TERM_SITL], live_vfc)
    time.sleep(0.5)
    spawn("webviz", [sys.executable, "-u", str(HERE / "server.py"),
                     "--port", str(args.port), "--index", "gcs.html",
                     "--log", f"{live_gcs},{live_term},{live_vfc}",
                     "--c2", GCS_QGCIN],
          LOGS / "live-webviz.log")

    # 健康检查：任何子进程早退则打印其日志尾部并中止
    time.sleep(2.5)
    for name, p in procs:
        if p.poll() is not None:
            print(f"\n[live] ✖ {name} 已退出（code {p.returncode}），日志尾部：")
            log = {"gcs": live_gcs, "terminal": live_term,
                   "vfc": live_vfc, "webviz": LOGS / "live-webviz.log"}[name]
            try:
                tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-8:]
                for line in tail:
                    print("      " + line[:120])
            except OSError:
                pass
            cleanup()
            sys.exit(1)

    print()
    print(f"[live] ✔ 看板:   http://127.0.0.1:{args.port}/   （页面顶部应显示 ● 实时链路）")
    print(f"[live] ✔ 控制面: 飞行控制·C2 加密通道（解锁/起飞/降落/模式/急停）")
    print(f"[live] ✔ 定点:   「链路全景 → 飞行轨迹」点击地图即加密下发 DO_REPOSITION")
    print(f"[live] 日志:     webviz/logs/live-*.log   Ctrl+C 结束全部进程")
    print()
    # 只盯核心三件（gcs/terminal/webviz）；vfc 退出只提示不拆台，方便单独重启
    try:
        while True:
            time.sleep(1)
            for name, p in procs:
                if p.poll() is not None:
                    if name == "vfc":
                        print(f"[live] ⚠ vfc 退出（code {p.returncode}）——"
                              f"可用 `python webviz/vfc.py --to {TERM_SITL}` 单独重启")
                        procs = [(n, q) for n, q in procs if q is not p]
                        continue
                    raise KeyboardInterrupt
    except KeyboardInterrupt:
        if any(p.poll() is None for _, p in procs):
            print("\n[live] 收到退出信号，清理子进程…")
        else:
            print("\n[live] 核心进程退出，结束演示。")
    finally:
        cleanup()


if __name__ == "__main__":
    main()
