#!/usr/bin/env bash
# =============================================================================
# fetch_libc.sh —— 取本机 i386 配套 libc 作为 ret2libc3 的离线符号文件
# 课堂做法：从实验机“盗取”目标进程实际加载的 libc.so.6，用其符号偏移计算基址
# =============================================================================
set -euo pipefail

SRC="/lib/i386-linux-gnu/libc.so.6"
DST="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/common/libc"

mkdir -p "${DST}"
if [ ! -f "${SRC}" ]; then
    echo "[fetch_libc] 未找到 32 位 libc：${SRC}" >&2
    exit 1
fi
cp -L "${SRC}" "${DST}/libc.so.6"
echo "[fetch_libc] 已复制 ${SRC} -> ${DST}/libc.so.6"
file "${DST}/libc.so.6"
