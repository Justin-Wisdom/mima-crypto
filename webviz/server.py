#!/usr/bin/env python3
"""A1-36 web visualization server (Python standard library only).

Serves a single-page dashboard that shows:
  * /api/bench   -> real benchmark numbers read from benchmarks/criterion-summary.csv
  * /events      -> Server-Sent Events stream parsed from a runtime log file (tail -f)

It changes no Rust code and introduces no new protocol flows: it is a passive
observer of the existing programs' stdout.

Usage:
    python webviz/server.py [--log webviz/demo.log] [--port 8787] [--host 127.0.0.1]
    python webviz/server.py --port 8898 --index gcs.html   # ground-station port

Then open http://127.0.0.1:8787
Pages: /index.html portal, /gcs.html ground station, /monitor.html live,
       /bench.html benchmarks. Any port serves all pages; --index picks `/`.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import queue
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import c2link  # C2 command frames (MAVLink COMMAND_LONG -> gcs --qgc-in)

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
BENCH_CSV = REPO / "benchmarks" / "criterion-summary.csv"

# Static pages: portal + ground station + monitor + bench, shared CSS/JS.
STATIC = {
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/gcs.html": ("gcs.html", "text/html; charset=utf-8"),
    "/monitor.html": ("monitor.html", "text/html; charset=utf-8"),
    "/bench.html": ("bench.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/bench.js": ("bench.js", "application/javascript; charset=utf-8"),
    "/flight.js": ("flight.js", "application/javascript; charset=utf-8"),
    "/track.js": ("track.js", "application/javascript; charset=utf-8"),
    "/three.min.js": ("three.min.js", "application/javascript; charset=utf-8"),
    "/bg.js": ("bg.js", "application/javascript; charset=utf-8"),
    "/campus.js": ("campus.js", "application/javascript; charset=utf-8"),
    "/hust-data.js": ("hust-data.js", "application/javascript; charset=utf-8"),
}

# ---------------------------------------------------------------------------
# Log parsing: turn human-readable stdout lines into structured events.
# Patterns mirror the exact println! formats in crates/{gcs,terminal,cloud}.
# ---------------------------------------------------------------------------
RULES = [
    # act1: link1 handshake + mutual auth
    ("auth_handshake", re.compile(r"\[gcs\] link1 密钥协商完成")),
    ("auth_wait", re.compile(r"\[gcs\] 等待终端认证连接")),
    ("auth_connected", re.compile(r"\[gcs\] 终端已连接:\s*(\S+)")),
    ("auth_ok_gcs", re.compile(r"\[gcs\] 双向身份认证通过")),
    ("auth_ok_term", re.compile(r"\[terminal\] 双向身份认证通过")),
    ("auth_fail", re.compile(r"\[(?:gcs|terminal)\] (?:终端|地面站)身份认证失败")),
    # act2: encrypted telemetry
    ("bridge_open", re.compile(r"\[terminal\] 桥接开始：(\S+)\s*--加密-->\s*(\S+)")),
    ("first_ct", re.compile(r"\[terminal\] 首条加密遥测已发出（密文 (\d+) 字节，前 32 字节:\s*([0-9a-f]+)")),
    ("first_ct", re.compile(r"\[gcs\] 首条密文包（(\d+) 字节）:\s*([0-9a-f]+)")),  # 新版 gcs 格式
    ("term_handshake", re.compile(r"\[terminal\] link1 密钥协商完成")),
    ("forwarded", re.compile(r"\[terminal\] 已加密转发 (\d+) 条")),
    ("sim_sent", re.compile(r"sent (\d+) heartbeat \+ (\d+) attitude \+ (\d+) gps -> (\S+)")),
    ("telemetry", re.compile(r"\[gcs\] #(\d+) from (\S+):\s*(.+)")),
    ("telemetry_progress", re.compile(r"\[gcs\] 已解密 (\d+) 条")),
    ("rejected", re.compile(r"\[gcs\] ⚠ 非法报文被拒绝")),
    ("listen", re.compile(r"\[gcs\] 解密监听 (\S+) 开始")),
    # act3: video uplink
    ("upload_start", re.compile(r"\[terminal\] 待上传 (\S+)：(\d+) 字节，SM3 摘要 ([0-9a-f]+)")),
    ("upload_enc", re.compile(r"\[terminal\] 混合加密完成：封装密钥 (\d+)B \+ 密文 (\d+)B \+ 签名 (\d+)B")),
    ("cloud_resp", re.compile(r"\[terminal\] 云平台响应: (OK \d+|ERR.*)")),
    ("cloud_listen", re.compile(r"\[cloud\] 云平台监听 (\S+)，存储目录 (\S+)")),
    ("cloud_verify", re.compile(r"\[cloud\] 设备签名校验通过")),
    ("cloud_store", re.compile(r"\[cloud\] 存储 pkg-(\d+)（(\d+) 字节：封装密钥 (\d+)B \+ 密文 (\d+)B \+ 签名 (\d+)B）")),
    ("cloud_reject", re.compile(r"\[cloud\] 包签名校验失败，拒绝存储")),
    # act4: user round-trip
    ("user_list", re.compile(r"^(pkg-\d+\.bin)\s+(\d+)B\s*$")),
    ("user_wrote", re.compile(r"\[user\] 已写出 (\S+)（(\d+) 字节）")),
    # act5: attack selftest
    ("attack_begin", re.compile(r"\[gcs\] ==== 攻击自测开始 ====")),
    ("attack_baseline", re.compile(r"\[gcs\] 基线检查通过")),
    ("attack_replay", re.compile(r"\[gcs\] 重放攻击（重复包）\s*:\s*(已拒绝|未拦截)")),
    ("attack_tamper", re.compile(r"\[gcs\] 篡改攻击（改密文）\s*:\s*(已拒绝|未拦截)")),
    ("attack_forge", re.compile(r"\[gcs\] 伪造攻击（随机包）\s*:\s*(已拒绝|未拦截)")),
    ("attack_summary", re.compile(r"\[gcs\] ==== 攻击自测(全部通过（拦截率 (\d+)/(\d+)）|存在未拦截项)")),
    # act5b: live attacker on the path (tools/attacker.py forward + inject)
    ("attacker_start", re.compile(r"\[attacker\] 监听 (\S+) -> 转发 (\S+) 开始")),
    ("attacker_fwd", re.compile(r"\[attacker\] 已转发 (\d+) 条")),
    ("attacker_replay", re.compile(r"\[attacker\] 重放攻击已发送")),
    ("attacker_tamper", re.compile(r"\[attacker\] 篡改攻击已发送")),
    ("attacker_forge", re.compile(r"\[attacker\] 伪造攻击已发送")),
    # act7: C2 command uplink (gcs -> terminal -> flight controller)
    ("c2_send", re.compile(r"\[gcs\] 收到 QGC 命令 (\S+)，已加密发往 (\S+)")),
    ("c2_inject", re.compile(r"\[terminal\] 注入命令 (\d+) 帧 (\d+)B")),
    ("c2_drop", re.compile(r"\[terminal\] .*(命令.*(丢弃|拒绝)|非法命令)")),
    # virtual flight controller (live_demo 本机闭环; replay 模式下不会出现)
    ("vfc", re.compile(r"\[vfc\] (.+)")),
]

# Panel state snapshot: Hub.recent only covers seconds at full telemetry rate,
# so a freshly opened page would show empty panels. The latest event of each
# kind below is replayed to every new subscriber (frontend renders them with
# replay=true, skipping the log stream but updating all panels).
SNAPSHOT_ORDER = [
    "auth_handshake", "auth_wait", "auth_connected", "auth_ok_gcs",
    "auth_ok_term", "bridge_open", "first_ct", "forwarded",
    "attack_begin", "attack_baseline", "attack_replay", "attack_tamper",
    "attack_forge", "attack_summary", "attacker_start",
    "upload_start", "upload_enc", "cloud_resp", "cloud_verify", "cloud_store",
    "user_list", "user_wrote", "c2_send", "c2_inject",
]
SNAPSHOT_SET = set(SNAPSHOT_ORDER)


def parse_line(line: str) -> dict | None:
    """Return {"kind":..., "raw":..., "groups":[...]} for a recognised line."""
    l = line.rstrip("\n")
    for kind, pat in RULES:
        m = pat.search(l)
        if m:
            return {"kind": kind, "raw": l, "groups": list(m.groups()), "t": time.time()}
    return None


# ---------------------------------------------------------------------------
# Benchmark data (real, read from the persisted CSV)
# ---------------------------------------------------------------------------
def load_bench() -> dict:
    rows = []
    if BENCH_CSV.exists():
        with BENCH_CSV.open(newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                r["unit"] = int(r["unit"])
                r["MiB_per_second"] = float(r["MiB_per_second"])
                r["median_ns"] = float(r["median_ns"])
                rows.append(r)
    host = ""
    md = REPO / "benchmarks" / "criterion-summary.md"
    if md.exists():
        for line in md.read_text(encoding="utf-8").splitlines():
            if line.startswith("- Host:") or line.startswith("- CPU:"):
                host += line[2:] + "  "
    return {"rows": rows, "host": host.strip(), "count": len(rows)}


# ---------------------------------------------------------------------------
# Log tailing thread -> broadcasts events to all SSE subscribers
# ---------------------------------------------------------------------------
class Hub:
    def __init__(self, log_paths: Path | list[Path]):
        # Accept one path (legacy demo.log mode) or a list (multi-role single-PC
        # mode: cloud/gcs/terminal/attacker each own a file, avoids Windows
        # exclusive-lock contention on a single shared log).
        if isinstance(log_paths, Path):
            log_paths = [log_paths]
        self.log_paths = list(log_paths)
        self.subs: list[queue.Queue] = []
        self.lock = threading.Lock()
        self.recent: list[dict] = []          # replay for late subscribers
        self.state: dict[str, dict] = {}      # latest event per snapshot kind
        self.position = None
        self.follow_logs()

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue()
        with self.lock:
            self.subs.append(q)
            q.put({"kind": "snapshot",
                   "state": {k: self.state[k] for k in SNAPSHOT_ORDER if k in self.state},
                   "order": list(SNAPSHOT_ORDER),
                   "t": time.time()})
            for ev in self.recent:
                q.put(ev)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)

    def broadcast(self, ev: dict) -> None:
        with self.lock:
            raw = ev.get("raw") or ""
            fields = ev.get("fields") or {}
            alt = None
            rel_alt = None
            if ev.get("kind") in ("telem", "telemetry"):
                match = re.search(r"GLOBAL_POSITION_INT.*?alt=(-?\d+(?:\.\d+)?)m\s+rel=(-?\d+(?:\.\d+)?)m", raw)
                if match:
                    alt, rel_alt = float(match[1]), float(match[2])
                elif fields:
                    # live bridge events: kind "telem" carries decoded MAVLink fields
                    try:
                        alt = float(fields.get("alt") or 0.0)
                        rel_alt = float(fields.get("rel_alt") or 0.0)
                    except (TypeError, ValueError):
                        alt = rel_alt = None
            if alt is not None and rel_alt is not None:
                self.position = {"alt": alt, "rel_alt": rel_alt, "received": time.monotonic()}
            self.recent.append(ev)
            self.recent = self.recent[-500:]
            if ev.get("kind") in SNAPSHOT_SET:
                self.state[ev["kind"]] = ev
            for q in self.subs:
                q.put(ev)

    def follow_logs(self) -> None:
        for p in self.log_paths:
            t = threading.Thread(target=self._tail_loop, args=(p,), daemon=True)
            t.start()

    def _tail_loop(self, log_path: Path) -> None:
        pos = 0
        while True:
            try:
                if not log_path.exists():
                    time.sleep(1.0)
                    continue
                with log_path.open("r", encoding="utf-8", errors="replace") as f:
                    f.seek(pos)
                    while True:
                        line = f.readline()
                        if line == "":
                            pos = f.tell()
                            time.sleep(0.4)
                            continue
                        if not line.endswith("\n"):
                            # 多进程并发 append 时可能读到写了一半的行；
                            # 回退到行首，等写完整后再解析，避免丢事件。
                            f.seek(pos)
                            time.sleep(0.2)
                            continue
                        pos = f.tell()
                        ev = parse_line(line)
                        if ev:
                            self.broadcast(ev)
            except Exception:  # noqa: BLE001 - keep the tailer alive
                time.sleep(1.0)


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    hub: Hub = None  # type: ignore
    bench: dict = {}
    bridge = None  # optional DroneBridge (set when --mavlink given)
    index_page = ("index.html", "text/html; charset=utf-8")

    def log_message(self, *a):  # silence per-request logging
        pass

    def _send(self, code, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _serve_file(self, name: str, ctype: str):
        p = HERE / name
        if p.exists():
            self._send(200, p.read_bytes(), ctype)
        else:
            self._send(404, f"{name} not found".encode(), "text/plain; charset=utf-8")

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/":
            name, ctype = self.index_page
            self._send(200, (HERE / name).read_bytes(), ctype)
        elif path in STATIC:
            self._serve_file(*STATIC[path])
        elif path == "/api/bench":
            self.bench = load_bench()  # re-read each call so it stays fresh
            self._send(200, json.dumps(self.bench, ensure_ascii=False).encode(),
                       "application/json; charset=utf-8")
        elif path == "/api/health":
            self._send(200, b'{"ok":true}', "application/json")
        elif path == "/api/mode":
            self._serve_mode()
        elif path == "/api/drone":
            if self.bridge is None:
                self._send(200, b'{"enabled":false}', "application/json")
            else:
                st = dict(self.bridge.state)
                self._send(200, json.dumps({"enabled": True, "state": st,
                                            "last_ack": self.bridge.last_ack},
                                           ensure_ascii=False).encode(),
                           "application/json; charset=utf-8")
        elif path == "/events":
            self._serve_sse()
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            req = json.loads(raw or b"{}")
        except Exception:  # noqa: BLE001
            self._send(400, b'{"ok":false,"error":"bad json"}', "application/json")
            return
        if path == "/api/c2":
            self._handle_c2(req)
            return
        if path != "/api/control":
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        if self.bridge is None:
            self._send(503, b'{"ok":false,"error":"drone bridge disabled (start with --mavlink)"}',
                       "application/json")
            return
        action = (req.get("action") or "").lower()
        params = req.get("params") or {}
        try:
            if action == "arm":
                res = self.bridge.arm()
            elif action == "disarm":
                res = self.bridge.disarm()
            elif action == "takeoff":
                res = self.bridge.takeoff(float(params.get("alt", 2.5)))
            elif action == "land":
                res = self.bridge.land()
            elif action == "mode":
                res = self.bridge.set_mode(str(params.get("name", "POSCTL")))
            elif action == "goto":
                res = self.bridge.goto(float(params["lat"]), float(params["lon"]),
                                       float(params.get("alt", 2.5)), float(params.get("speed", 1.5)))
            elif action == "pilot":
                res = self.bridge.pilot(str(params.get("direction", "hold")),
                                        float(params.get("speed", 1.5)))
            else:
                res = {"sent": False, "error": f"未知动作 {action}"}
            body = json.dumps({"ok": bool(res.get("accepted", False)), **res}, ensure_ascii=False).encode()
            self._send(200, body, "application/json; charset=utf-8")
        except ValueError as e:
            self._send(400, json.dumps({"ok": False, "error": str(e)}).encode(),
                       "application/json; charset=utf-8")
        except Exception as e:  # noqa: BLE001
            self._send(500, json.dumps({"ok": False, "error": str(e)}).encode(),
                       "application/json; charset=utf-8")

    def _handle_c2(self, req):
        """C2 加密命令通道：看板按钮 -> MAVLink COMMAND_* -> gcs --qgc-in。

        gcs 用 link1 会话加密后经 9602 发给树莓派 terminal，terminal 解密
        注入飞控。本端只负责造帧与 UDP 投递，回执经遥测回路里的
        COMMAND_ACK 呈现（gcs 日志 -> SSE -> C2 面板）。
        """
        action = (req.get("action") or "").lower()
        params = req.get("params") or {}
        alt_raw = params.get("alt")
        try:
            alt = None if alt_raw is None else float(alt_raw)
        except (TypeError, ValueError):
            self._send(400, b'{"ok":false,"error":"invalid altitude"}', "application/json")
            return
        host, port = getattr(self, "c2_target", ("127.0.0.1", 14550))
        try:
            with self.hub.lock:
                position = dict(self.hub.position) if self.hub.position else None
            if action in ("goto", "takeoff") and (not position or time.monotonic() - position["received"] > 5):
                raise ValueError("等待新鲜的GLOBAL_POSITION_INT海拔/相对高度遥测")
            if action == "goto":
                cmd, sent = c2link.send_action(host, port, action, alt,
                                               params.get("lat"), params.get("lon"),
                                               current_alt=position["rel_alt"],
                                               home_alt=position["alt"] - position["rel_alt"])
            else:
                cmd, sent = c2link.send_action(host, port, action, 2.5 if alt is None else alt,
                    home_alt=position["alt"] - position["rel_alt"] if position else None)
        except ValueError as e:
            self._send(400, json.dumps({"ok": False, "error": str(e)},
                                       ensure_ascii=False).encode(),
                       "application/json; charset=utf-8")
            return
        except Exception as e:  # noqa: BLE001
            self._send(500, json.dumps({"ok": False, "error": str(e)},
                                       ensure_ascii=False).encode(),
                       "application/json; charset=utf-8")
            return
        body = json.dumps({"ok": True, "action": action, "mav_cmd": cmd,
                            "params": sent, "via": f"{host}:{port}",
                            "sent": True, "accepted": None},
                          ensure_ascii=False).encode()
        self._send(200, body, "application/json; charset=utf-8")


    def _serve_mode(self):
        """活链路检测：tail 的日志文件 6 秒内有更新 → live（页面显示 实时/回放 胶囊）。"""
        now = time.time()
        logs = []
        for p in getattr(self.hub, "log_paths", []):
            try:
                age = max(0, int((now - p.stat().st_mtime) * 1000))
            except OSError:
                age = None
            logs.append({"name": p.name, "age_ms": age})
        live = any(l["age_ms"] is not None and l["age_ms"] < 6000 for l in logs)
        self._send(200, json.dumps({"live": live, "logs": logs,
                                    "bridge": self.bridge is not None},
                                   ensure_ascii=False).encode(),
                   "application/json; charset=utf-8")

    def _serve_sse(self):
        q = self.hub.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    ev = q.get(timeout=15)
                    data = json.dumps(ev, ensure_ascii=False)
                    self.wfile.write(f"data: {data}\n\n".encode())
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")  # keep-alive
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.hub.unsubscribe(q)


def main():
    # Windows 默认 GBK 控制台直接 print 中文/✓/⚠ 会乱码或崩溃，优先切 UTF-8。
    try:
        import sys
        if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="A1-36 visualization server")
    ap.add_argument("--log", default=str(HERE / "demo.log"),
                    help="runtime log file(s) to tail (default: webviz/demo.log); "
                         "comma-separated for multi-role mode, e.g. gcs.log,terminal.log")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--mavlink", default="",
                    help="MAVLink conn to enable drone telemetry/control, e.g. udpin:0.0.0.0:14550 "
                         "(omit to keep the dashboard read-only)")
    ap.add_argument("--index", default="index.html",
                    help="landing page for / (default: index.html portal; "
                         "use gcs.html for the ground-station port)")
    ap.add_argument("--c2", default="127.0.0.1:14550",
                    help="C2 command target = gcs --qgc-in address (default 127.0.0.1:14550)")
    args = ap.parse_args()

    log_paths = [Path(p.strip()).resolve() for p in args.log.split(",") if p.strip()]
    Handler.hub = Hub(log_paths[0] if len(log_paths) == 1 else log_paths)
    Handler.bench = load_bench()
    Handler.index_page = (args.index, "text/html; charset=utf-8")
    _c2h, _, _c2p = args.c2.partition(":")
    Handler.c2_target = (_c2h, int(_c2p or "14550"))

    if args.mavlink:
        try:
            from drone_bridge import DroneBridge
            Handler.bridge = DroneBridge(args.mavlink, Handler.hub.broadcast).start()
            print(f"[webviz] drone bridge: {args.mavlink} (telemetry + control enabled)")
        except Exception as e:  # noqa: BLE001
            print(f"[webviz] WARN: drone bridge disabled: {e}")
            try:
                import traceback, os
                with open(os.path.join(str(HERE), "logs", "bridge.err"), "a",
                          encoding="utf-8") as _f:
                    import sys as _s
                    _f.write("py=%s cwd=%s path0=%s\n" % (
                        _s.executable, os.getcwd(),
                        _s.path[0] if _s.path else ""))
                    traceback.print_exc(file=_f)
            except Exception:  # noqa: BLE001
                pass
            Handler.bridge = None

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[webviz] server:   http://{args.host}:{args.port}")
    for p in log_paths:
        print(f"[webviz] tail log: {p}  (exists={p.exists()})")
    print(f"[webviz] bench CSV:{BENCH_CSV}  ({Handler.bench['count']} rows)")
    print(f"[webviz] drone:    {'enabled' if Handler.bridge else 'disabled'}")
    print("[webviz] Ctrl+C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[webviz] stopped")


if __name__ == "__main__":
    main()
