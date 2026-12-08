#!/usr/bin/env bash
# =============================================================================
# snapshot_checksec.sh —— 统一采集 7 题 checksec 保护面留档
# 输出同时打印并保存到 evidence_runs/checksec_snapshot.log
# =============================================================================
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${SRC_DIR}"
mkdir -p evidence_runs
OUT="evidence_runs/checksec_snapshot.log"
: > "${OUT}"

for d in challenges/*/; do
    name=$(basename "${d}")
    bin_name="${name#[0-9][0-9]_}"          # 去掉两位序号前缀
    bin="${d}${bin_name}"
    # ret2shellcode 的实际利用目标是 RWE 后处理产物
    if [ -f "${d}${bin_name}_rwx" ]; then
        bin="${d}${bin_name}_rwx"
    fi
    {
        echo "================ ${name} ================"
        echo "binary: ${bin}"
        python3 -c "
from pwn import *
context.log_level='error'
e=ELF('${bin}')
print(e.checksec())
"
        echo
    } | tee -a "${OUT}"
done
echo "已保存至 ${OUT}"
