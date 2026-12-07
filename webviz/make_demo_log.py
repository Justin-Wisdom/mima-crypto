#!/usr/bin/env python3
"""Assemble webviz/demo.log from REAL run logs captured in demo-run/.

Every line written here is copied verbatim from an actual run of
gcs / terminal / cloud. No values are hand-entered. Re-run the demo
scripts in demo-run/ to regenerate; this file is only a packaging step.
"""
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE.parent / "demo-run"
OUT = HERE / "demo.log"

gcs = (RUN / "gcs.log").read_text(encoding="utf-8").splitlines()
term = (RUN / "terminal_bridge.log").read_text(encoding="utf-8").splitlines()
uplink = (RUN / "terminal_uplink.log").read_text(encoding="utf-8").splitlines()
cloud = (RUN / "cloud.log").read_text(encoding="utf-8").splitlines()
ulist = (RUN / "user_list.log").read_text(encoding="utf-8").splitlines()
ufetch = (RUN / "user_fetch.log").read_text(encoding="utf-8").splitlines()

lines = []
lines += gcs[:4]                                   # act1: handshake + auth
lines += [l for l in term if "认证通过" in l][:1]    # act1: terminal side auth
lines += [l for l in term if "桥接开始" in l]        # act2: bridge open
lines += [l for l in term if "首条加密遥测" in l]     # act2: first ciphertext
lines += [l for l in term if "已加密转发" in l]       # act2: forward counters
# act2: decrypted telemetry — take the first 3 and then every 25th real line
gpos = [l for l in gcs if re.match(r"\[gcs\] #\d+ from", l)]
lines += gpos[:3] + gpos[24::25]
lines += [l for l in gcs if "攻击自测开始" in l]      # act5: attack selftest
lines += [l for l in gcs if "基线检查" in l]
lines += [l for l in gcs if "攻击（" in l]
lines += [l for l in gcs if "拦截率 3/3" in l]
lines += [l for l in gcs if "解密监听" in l]
lines += uplink                                     # act3: video uplink
lines += cloud                                      # act3: cloud stores ciphertext
lines += ulist                                      # act4: user list
lines += ufetch                                     # act4: user fetch + decrypt

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote {OUT} with {len(lines)} real lines")
