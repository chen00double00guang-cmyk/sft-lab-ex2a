#!/usr/bin/env bash
# =============================================================================
# collect_disasm.sh —— 采集各题 main 函数序言/结语反汇编与关键证据
# 输出到每题 evidence/disasm_main.log，用于报告中说明栈帧布局与 leave;ret
# =============================================================================
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${SRC_DIR}"

for d in challenges/*/; do
    name=$(basename "${d}")
    bin_name="${name#[0-9][0-9]_}"
    bin="${d}${bin_name}"
    [ -f "${d}${bin_name}_rwx" ] && bin="${d}${bin_name}_rwx"
    out="${d}evidence/disasm_main.log"
    mkdir -p "${d}evidence"
    {
        echo "# ${name} main 反汇编（栈帧/漏洞/结语证据）"
        echo "# binary: ${bin}"
        objdump -d -M intel "${bin}" | sed -n "/<main>:/,/^$/p"
    } > "${out}"
    echo "saved ${out}"
done
