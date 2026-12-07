#!/usr/bin/env python3
"""Explicit local SITL flight test: low speed, configured maximum, then land."""
import argparse
import json
import statistics
import time
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

URL = "http://127.0.0.1:8899"


def checked_url(url: str) -> str:
    """本工具只与本机看板通信（设计契约）：仅允许 http/https，且 host 必须是
    本机回环地址——任何外部/非回环地址一票否决，防止被改成指向任意主机。"""
    u = urlparse(url)
    if u.scheme not in ("http", "https") or u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(f"拒绝非本机看板地址: {url}")
    return url


def state():
    with urlopen(checked_url(URL + "/api/drone"), timeout=3) as response:
        return json.load(response)["state"]


def command(action, **params):
    request = Request(checked_url(URL + "/api/control"),
                      json.dumps({"action": action, "params": params}).encode(),
                      {"Content-Type": "application/json"})
    with urlopen(request, timeout=6) as response:
        result = json.load(response)
    if not result.get("ok"):
        raise RuntimeError(result)
    return result


def wait_for(predicate, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            s = state()
        except OSError:
            time.sleep(.5)
            continue
        if predicate(s):
            return s
        time.sleep(.25)
    raise RuntimeError("SITL state timeout")


def phase(speed, seconds):
    samples = []
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        response = command("pilot", direction="forward", speed=speed)
        s = state()
        samples.append({"elapsed": round(time.monotonic()-start, 3),
                        "speed": s["groundspeed"], "altitude": s["rel_alt"],
                        "mode": s["mode"], "lookahead": response["lookahead"]})
        if not s["armed"] or s["rel_alt"] < .5:
            raise RuntimeError("SITL lost flight state")
        time.sleep(.2)
    tail = [s["speed"] for s in samples if s["elapsed"] > seconds-3]
    return {"requested": speed, "peak": max(s["speed"] for s in samples),
            "steady_mean": statistics.mean(tail), "samples": samples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-sitl-test", action="store_true", required=True)
    parser.add_argument("--output", default="/tmp/a136-speed-test.json")
    args = parser.parse_args()
    report = {}
    try:
        s = wait_for(lambda s: s["connected"] and s["speed_limits"].get("ready")
                     and s["speed_limits"].get("model_hold_speed"), 60)
        report["limits"] = s["speed_limits"]
        if not s["armed"]:
            deadline = time.monotonic()+70
            while not s["armed"]:
                try:
                    command("arm")
                    s = wait_for(lambda s: s["armed"], 5)
                except RuntimeError:
                    if time.monotonic()>deadline:
                        raise
                    time.sleep(2)
                    s = state()
        if s["rel_alt"] < 6:
            command("takeoff", alt=8)
            wait_for(lambda s: s["rel_alt"] > 7, 35)
        report["low"] = phase(1.5, 10)
        command("pilot", direction="hold", speed=1.5)
        wait_for(lambda s: s["groundspeed"] < .4, 15)
        report["maximum"] = phase(report["limits"]["horizontal"], 18)
        # Do not refresh or send a hold: test the missing-client watchdog too.
        report["watchdog_stopped"] = bool(wait_for(lambda s: s["groundspeed"] < .4, 18))
        expected_max = min(report["limits"]["horizontal"], report["limits"].get("model_hold_speed", float("inf")))
        report["expected_physical_max"] = expected_max
        report["passed"] = (abs(report["low"]["steady_mean"]-1.5) < .5
                            and report["maximum"]["steady_mean"] >= .9*expected_max)
    finally:
        try:
            s = state()
            if s["armed"]:
                if s["rel_alt"] >= .5:
                    command("pilot", direction="hold", speed=1.5)
                command("land")
                wait_for(lambda s: not s["armed"], 40)
        finally:
            Path(args.output).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            print(json.dumps({k: {a: b for a,b in v.items() if a != "samples"} if isinstance(v,dict) else v
                              for k,v in report.items()}, ensure_ascii=False, indent=2), flush=True)
    if not report.get("passed"):
        raise SystemExit("Speed tracking did not meet the test threshold")


if __name__ == "__main__":
    main()
