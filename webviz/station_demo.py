#!/usr/bin/env python3
"""A1-36 基站值守模式 · 本机只跑地面站，飞行器由远端（队友树莓派）接入

    队友树莓派 127.0.0.1（uav-terminal.local）          本机（基站）
    ┌──────────────────┐   link1 加密遥测 UDP 9600   ┌─────┐ 解密日志 ┌────────┐
    │ 模拟飞控(SITL/vfc) │ ─────────────────────────→ │ gcs │ ───────→ │ webviz │
    │ terminal         │ ←───────────────────────── │基站 │ ←─C2按钮─ │ 看板   │
    └──────────────────┘   link1 加密命令 → 9602      └─────┘  14550   └────────┘

- 本机只做基站：gcs（认证/解密/C2 加密下发）+ webviz 看板，**不启动 terminal/vfc**。
- C2 命令经 gcs 加密后直发飞行器命令口 9602（--drone 指定，默认 127.0.0.1）。
- 飞行器断线/未接入时：看板顶部胶囊显示「● 基站待命」，面板显示 —（不造假数据）。
- 接入后自动变「● 实时链路」，认证/遥测/HUD/轨迹/回执全部来自飞行器真实数据。

用法：
    python webviz/station_demo.py                        # 默认飞行器 127.0.0.1
    python webviz/station_demo.py --drone uav-terminal.local   # 用 mDNS 名（需系统解析）
    python webviz/station_demo.py --port 8898            # 换看板端口

注意：Windows 首次运行若弹出防火墙提示，请选择"允许"（gcs 需在局域网收 9600/9601）。
无人机端（队友树莓派）启动示例见 webviz/README.md「无人机端」一节。
端口被残留进程占用时，脚本会列出端口并退出——手动结束对应进程后重试即可。
"""
from __future__ import annotations

import argparse
import atexit
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
LOGS = HERE / "logs"

# 基站本机监听（0.0.0.0：飞行器在局域网另一侧，必须对外可达）
GCS_ADDR = "0.0.0.0:9600"         # gcs 遥测解密监听
GCS_AUTH = "0.0.0.0:9601"         # gcs SM2 双向认证（TCP）
GCS_QGCIN = "0.0.0.0:14550"       # gcs 收看板 C2 命令（本机 127.0.0.1 也能到）

# --drone 只允许主机名/IP 形态（字母数字点横线），杜绝任何命令注入面
DRONE_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,62}[A-Za-z0-9])?$")


def _port_busy(proto: str, port: int) -> bool:
    """占用检测：尝试绑定回环，失败即视为占用。"""
    s = socket.socket(socket.AF_INET,
                      socket.SOCK_STREAM if proto == "TCP" else socket.SOCK_DGRAM)
    try:
        s.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def lan_ip() -> str:
    """基站本机在局域网的 IP（告诉队友 gcs 地址用；不发包）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))  # 不实际发送
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "(未知)"


def main() -> None:
    ap = argparse.ArgumentParser(description="A1-36 基站值守模式（飞行器由远端接入）")
    ap.add_argument("--drone", default="127.0.0.1",
                    help="飞行器（树莓派 terminal）地址，默认 127.0.0.1（mDNS uav-terminal.local）")
    ap.add_argument("--port", type=int, default=8898, help="看板端口（默认 8898）")
    args = ap.parse_args()

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    if not DRONE_RE.match(args.drone):
        print(f"[station] --drone 只接受主机名或 IP（字母/数字/./-）：{args.drone!r}")
        sys.exit(2)
    drone_cmd_addr = "%s:%d" % (args.drone, 9602)   # drone 已过 DRONE_RE 白名单

    gcs_bin = REPO / "target" / "release" / ("gcs.exe" if sys.platform == "win32" else "gcs")
    if not gcs_bin.exists():
        print(f"[station] 缺少二进制 {gcs_bin}，请先构建：cargo build --release -p gcs")
        sys.exit(1)

    need = [("UDP", 9600, "gcs 遥测"), ("TCP", 9601, "gcs 认证"),
            ("UDP", 14550, "gcs QGC 命令入"), ("TCP", args.port, "webviz 看板")]
    busy = [f"{proto} {port}（{what}）" for proto, port, what in need
            if _port_busy(proto, port)]
    if busy:
        print("[station] 端口被占用，请先结束对应进程再重试：")
        for item in busy:
            print(f"          {item}")
        sys.exit(1)

    LOGS.mkdir(exist_ok=True)
    live_gcs = LOGS / "live-gcs.log"
    live_web = LOGS / "live-webviz.log"
    live_gcs.write_bytes(b"")

    procs: list[tuple[str, subprocess.Popen]] = []
    files = []

    def spawn(name, cmd, log):
        f = log.open("wb")
        files.append(f)
        p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT,
                             cwd=str(REPO))
        procs.append((name, p))
        print(f"[station] 启动 {name:<7} PID {p.pid:>6}  →  {log.relative_to(REPO)}")

    def cleanup():
        for name, p in reversed(procs):
            if p.poll() is None:
                try:
                    p.terminate()
                    print(f"[station] 已停止 {name} (PID {p.pid})")
                except OSError:
                    pass
        for f in files:
            f.close()

    atexit.register(cleanup)

    gcs_argv = [
        str(gcs_bin), "listen",
        "--sk", "gcs_sk.hex", "--peer-pk", "device_pk.hex",
        "--addr", GCS_ADDR, "--auth", GCS_AUTH,
        "--qgc-in", "udpin:" + GCS_QGCIN,
        "--pi-cmd", drone_cmd_addr,
        "--selftest-attacks", "--count", "0",
    ]
    web_argv = [
        sys.executable, "-u", str(HERE / "server.py"),
        "--port", str(args.port), "--index", "gcs.html",
        "--log", str(live_gcs),
        "--c2", "127.0.0.1:14550",
    ]

    my_ip = lan_ip()
    print("[station] A1-36 基站值守 · 本机只做地面站（gcs + 看板），无本地模拟组件")
    print(f"[station] 基站局域网 IP: {my_ip}   飞行器: {args.drone}")
    spawn("gcs", gcs_argv, live_gcs)
    time.sleep(0.6)
    spawn("webviz", web_argv, live_web)
    time.sleep(1.5)
    for name, p in procs:
        if p.poll() is not None:
            print(f"\n[station] ✖ {name} 已退出（code {p.returncode}），日志见 webviz/logs/")
            cleanup()
            sys.exit(1)

    print()
    print(f"[station] ✔ 看板:  http://127.0.0.1:{args.port}/   （顶部显示 ● 基站待命）")
    print(f"[station] ✔ C2:    按钮命令经 gcs 加密直发 {drone_cmd_addr}")
    print(f"[station] 等待飞行器接入：队友在树莓派上启动 terminal，")
    print(f"[station]   --to {my_ip}:9600  --auth {my_ip}:9601")
    print(f"[station] 接入后胶囊自动变 ● 实时链路，全部数据来自飞行器。")
    print(f"[station] Ctrl+C 结束。日志：webviz/logs/live-gcs.log")
    print()
    try:
        while True:
            time.sleep(1)
            for name, p in procs:
                if p.poll() is not None:
                    print(f"[station] ⚠ {name} 退出（code {p.returncode}），结束。")
                    cleanup()
                    sys.exit(1)
    except KeyboardInterrupt:
        print("\n[station] 收到退出信号，清理子进程…")
    finally:
        cleanup()


if __name__ == "__main__":
    main()
