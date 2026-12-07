#!/usr/bin/env bash
# A1-36 单机一键停止（WSL/Linux）。
pkill -f 'target/debug/(gcs|terminal|cloud)' 2>/dev/null
pkill -f 'tools/attacker.py' 2>/dev/null
pkill -f 'webviz/server.py' 2>/dev/null
echo "已停止单机演示进程"
