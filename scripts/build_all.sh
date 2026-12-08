#!/usr/bin/env bash
# =============================================================================
# build_all.sh —— 从源码干净构建全部 7 题，并准备 ret2libc3 配套 libc
# 可直接运行：若 PATH 中没有 gcc32，会自动把工程内 toolchain/bin 注入 PATH，
# 因此不强制要求先 source envsetup.sh（Python 利用/回归仍需 conda rop 环境）。
# =============================================================================
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${SRC_DIR}"

# 工具链 PATH 自举：找不到 gcc32 时使用工程内零-sudo 包装器
TC_BIN="${SRC_DIR}/../toolchain/bin"
if ! command -v gcc32 >/dev/null 2>&1; then
    if [ -x "${TC_BIN}/gcc32" ]; then
        export PATH="$(cd "${TC_BIN}" && pwd):${PATH}"
        echo "[build] 已自动注入工具链 PATH：${TC_BIN}"
    else
        echo "[build] 未找到 gcc32，请先运行 bash scripts/setup_toolchain.sh" >&2
        exit 127
    fi
fi

echo "================ [1/3] 准备本机 i386 libc ================"
bash scripts/fetch_libc.sh

echo "================ [2/3] 清理旧产物 ================"
make clean

echo "================ [3/3] 全量构建 ================"
make

echo
echo "构建完成，题目产物："
find challenges -maxdepth 2 -type f -executable | sort
