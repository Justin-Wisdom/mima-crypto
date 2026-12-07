#!/usr/bin/env python3
"""Measure actual terminal/gcs MAVLink forwarding over PC <-> Pi UDP.

Uses independent ports and freshly generated test keys. No flight endpoint is used.
Both timestamps are taken on the PC; no clock synchronization or RTT/2 assumption.
Requires pymavlink, a native gcs binary, genkeys binary and two prepared Pi terminals.
Windows SSH/SCP runs through WSL with an existing SSH_ASKPASS helper.
"""
import argparse
import csv
import json
import math
import os
from pathlib import Path
import shlex
import socket
import statistics
import subprocess
import tempfile
import time

from pymavlink.dialects.v20 import common as mavlink


def percentile(values, p):
    values = sorted(values)
    if not values:
        return None
    pos = (len(values) - 1) * p
    lo = math.floor(pos)
    hi = math.ceil(pos)
    return values[lo] + (values[hi] - values[lo]) * (pos - lo)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pi", default="127.0.0.1")
    parser.add_argument("--user", default="pi")
    parser.add_argument("--remote-build", required=True)
    parser.add_argument("--gcs", type=Path, required=True)
    parser.add_argument("--genkeys", type=Path, required=True)
    parser.add_argument("--temp-parent", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=400)
    parser.add_argument("--interval-ms", type=float, default=10)
    parser.add_argument("--timeout", type=float, default=1)
    parser.add_argument("--wsl", default="Ubuntu-22.04")
    parser.add_argument("--askpass", default="/mnt/c/Users/justin/AppData/Local/Temp/opencode/askpass.sh")
    args = parser.parse_args()
    assert args.samples > 0 and args.interval_ms >= 0 and args.timeout > 0
    assert args.temp_parent.is_dir() and args.out.parent.is_dir()
    assert args.gcs.is_file() and args.genkeys.is_file()
    args.out.mkdir(exist_ok=True)
    gcs_exe = str(args.gcs.resolve())
    genkeys_exe = str(args.genkeys.resolve())
    host = f"{args.user}@{args.pi}"
    opts = ["-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=/tmp/kh_pi", "-o", "ConnectTimeout=8"]

    def wsl_command(argv):
        exports = f"export SSH_ASKPASS={shlex.quote(args.askpass)} SSH_ASKPASS_REQUIRE=force DISPLAY=:0; "
        return ["wsl", "-d", args.wsl, "bash", "-lc", exports + "exec setsid -w " + shlex.join(argv)]

    def ssh(command, background=False):
        argv = wsl_command(["ssh", *opts, host, command])
        if background:
            return subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        result = subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        return result.stdout.decode("utf-8", "replace").strip()

    def scp(path, remote):
        # wslpath returns the mounted path without embedding Windows quoting in bash.
        linux = subprocess.check_output(["wsl", "-d", args.wsl, "wslpath", "-a", str(path.resolve())]).decode().strip()
        subprocess.run(wsl_command(["scp", *opts, linux, f"{host}:{remote}"]), check=True, timeout=30)

    def free_port(kind=socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.bind(("0.0.0.0", 0))
            return sock.getsockname()[1]

    route = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    route.connect((args.pi, 24650))
    pc_ip = route.getsockname()[0]
    route.close()
    rows = []
    run_metadata = []
    remote = ssh("mktemp -d /tmp/a136-e2e.XXXXXX")
    assert remote.startswith("/tmp/a136-e2e.")
    print(f"PC={pc_ip} Pi={args.pi} remote_test_dir={remote}", flush=True)
    with tempfile.TemporaryDirectory(prefix="a136-e2e-", dir=args.temp_parent) as local:
        local = Path(local)
        for name in ["device", "gcs"]:
            subprocess.run([genkeys_exe, name], cwd=local, check=True)
        for name in ["device_sk.hex", "gcs_pk.hex"]:
            scp(local / name, remote + "/" + name)
        # Reserve only the two independent Pi test ports; fail rather than displace a process.
        ssh("python3 -c " + shlex.quote("import socket; a=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); a.bind(('0.0.0.0',24650)); b.bind(('0.0.0.0',24652)); print('test ports free')"))
        for run_id, mode in enumerate(["baseline", "optimized", "optimized", "baseline"]):
            uplink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            uplink.bind(("0.0.0.0", 0))
            qgc_out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            qgc_out.bind(("127.0.0.1", 0))
            gcs_port, auth_port, cmd_port = free_port(), free_port(socket.SOCK_STREAM), free_port()
            terminal_ssh = None
            gcs = None
            log_path = args.out / f"gcs-{run_id}-{mode}.log"
            mav = mavlink.MAVLink(None, srcSystem=251, srcComponent=190)

            def receive(sock, match):
                deadline = time.perf_counter() + args.timeout
                while True:
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        raise TimeoutError("correlated MAVLink frame not received")
                    sock.settimeout(remaining)
                    try:
                        raw, _ = sock.recvfrom(4096)
                    except socket.timeout as exc:
                        raise TimeoutError("correlated MAVLink frame not received") from exc
                    stamp = time.perf_counter_ns()
                    decoder = mavlink.MAVLink(None)
                    for msg in decoder.parse_buffer(raw) or []:
                        if match(msg):
                            return stamp

            def exchange(seq):
                ping = mavlink.MAVLink_ping_message(seq + 1, seq, 0, 0).pack(mav)
                # Downlink packet goes only to this script's dummy endpoint.
                request = mavlink.MAVLink_command_long_message(251, 190, mavlink.MAV_CMD_REQUEST_MESSAGE, 0, 0, 0, 0, 0, 0, 0, float(seq)).pack(mav)
                start = time.perf_counter_ns()
                uplink.sendto(ping, (args.pi, 24650))
                up_end = receive(qgc_out, lambda msg: msg.get_type() == "PING" and msg.seq == seq)
                down_start = time.perf_counter_ns()
                uplink.sendto(request, ("127.0.0.1", cmd_port))
                end = receive(uplink, lambda msg: msg.get_type() == "COMMAND_LONG" and int(msg.param7) == seq)
                return (up_end - start) / 1e6, (end - down_start) / 1e6, (end - start) / 1e6, len(ping), len(request)

            with log_path.open("wb") as log:
                try:
                    command = [gcs_exe, "listen", "--sk", "gcs_sk.hex", "--peer-pk", "device_pk.hex", "--addr", f"0.0.0.0:{gcs_port}", "--auth", f"0.0.0.0:{auth_port}", "--qgc", f"udpout:127.0.0.1:{qgc_out.getsockname()[1]}", "--qgc-in", f"udpin:127.0.0.1:{cmd_port}", "--pi-cmd", f"{args.pi}:24652", "--count", "0"]
                    gcs = subprocess.Popen(command, cwd=local, stdout=log, stderr=log)
                    time.sleep(0.5)
                    remote_cmd = f"cd {shlex.quote(remote)} && echo $$ > run.pid && exec {shlex.quote(args.remote_build + '/terminal-' + mode)} --sk device_sk.hex --peer-pk gcs_pk.hex --sitl udpin:0.0.0.0:24650 --sitl-peer {pc_ip}:{uplink.getsockname()[1]} --to {pc_ip}:{gcs_port} --auth {pc_ip}:{auth_port} --cmd 0.0.0.0:24652 --count 0 > terminal-{run_id}-{mode}.log 2>&1"
                    terminal_ssh = ssh(remote_cmd, background=True)
                    time.sleep(2)
                    if gcs.poll() is not None or terminal_ssh.poll() is not None:
                        raise RuntimeError("test endpoint exited during startup")
                    for i in range(20):
                        exchange(run_id * 10000 + i)
                    attempted = args.samples
                    for i in range(attempted):
                        target = time.perf_counter() + args.interval_ms / 1000
                        seq = run_id * 10000 + 100 + i
                        try:
                            up, down, total, uplen, downlen = exchange(seq)
                            rows.append(dict(run=run_id, mode=mode, seq=seq, status="ok", uplink_ms=up, downlink_ms=down, cycle_ms=total, uplink_frame_bytes=uplen, downlink_frame_bytes=downlen))
                        except TimeoutError:
                            rows.append(dict(run=run_id, mode=mode, seq=seq, status="timeout", uplink_ms="", downlink_ms="", cycle_ms="", uplink_frame_bytes=26, downlink_frame_bytes=45))
                        time.sleep(max(0, target - time.perf_counter()))
                    own = [row for row in rows if row["run"] == run_id]
                    ok = [row["cycle_ms"] for row in own if row["status"] == "ok"]
                    run_metadata.append(dict(run=run_id, mode=mode, attempted=attempted, received=len(ok), cycle_p50_ms=percentile(ok, .5), cycle_p95_ms=percentile(ok, .95), cycle_p99_ms=percentile(ok, .99)))
                    print(json.dumps(run_metadata[-1]), flush=True)
                finally:
                    try:
                        ssh(f"cd {shlex.quote(remote)}; test ! -f run.pid || kill $(cat run.pid) 2>/dev/null || true")
                    finally:
                        if terminal_ssh is not None:
                            try: terminal_ssh.wait(timeout=5)
                            except subprocess.TimeoutExpired: terminal_ssh.kill(); terminal_ssh.wait()
                        if gcs is not None:
                            gcs.terminate()
                            try: gcs.wait(timeout=5)
                            except subprocess.TimeoutExpired: gcs.kill(); gcs.wait()
                        uplink.close(); qgc_out.close()
            time.sleep(0.5)

    with (args.out / "samples.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader(); writer.writerows(rows)
    summary = dict(pc=pc_ip, pi=args.pi, remote_test_dir=remote, interval_ms=args.interval_ms, timeout_s=args.timeout, order=[r["mode"] for r in run_metadata], timestamp_clock="PC perf_counter_ns both endpoints", boundary="PC emitter -> Pi terminal -> PC gcs -> PC receiver; PC gcs command -> Pi terminal -> PC dummy receiver; no flight controller, no actual station dashboard", runs=run_metadata, results={})
    for mode in ["baseline", "optimized"]:
        selected = [row for row in rows if row["mode"] == mode]
        ok = [row for row in selected if row["status"] == "ok"]
        metrics = dict(attempted=len(selected), received=len(ok), timeouts=len(selected)-len(ok))
        for metric in ["uplink_ms", "downlink_ms", "cycle_ms"]:
            values = [row[metric] for row in ok]
            metrics[metric] = dict(mean=statistics.mean(values) if values else None, p50=percentile(values,.5), p95=percentile(values,.95), p99=percentile(values,.99), max=max(values) if values else None)
        summary["results"][mode] = metrics
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
