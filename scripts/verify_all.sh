#!/usr/bin/env bash
# =============================================================================
# verify_all.sh —— 7 题非交互全量回归
# 每题重复 RUNS 次（默认 10），每次都是全新进程、ASLR 全程开启，
# 以 exp.py 退出码与 PWN_ 标记双重判定，最后输出成功率汇总。
# 用法：bash scripts/verify_all.sh [重复次数]
# =============================================================================
set -uo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNS="${1:-10}"
cd "${SRC_DIR}"

CHALLENGES=(
    "01_ret2text"
    "02_ret2shellcode"
    "03_ret2syscall"
    "04_ret2libc1"
    "05_ret2libc2"
    "06_ret2libc3"
    "07_ret2dlresolve"
)

mkdir -p evidence_runs
SUMMARY="evidence_runs/summary_$(date +%Y%m%d_%H%M%S).log"
echo "实验2A 全量回归（每题 ${RUNS} 次，ASLR=$(cat /proc/sys/kernel/randomize_va_space)）" | tee "${SUMMARY}"

pass_total=0
run_total=0
fail_list=()

for c in "${CHALLENGES[@]}"; do
    pass=0
    logf="evidence_runs/${c}.log"
    : > "${logf}"
    for i in $(seq 1 "${RUNS}"); do
        if python3 "challenges/${c}/exp.py" >>"${logf}" 2>&1; then
            pass=$((pass + 1))
            printf "."
        else
            printf "x"
        fi
    done
    echo "  ${c}: ${pass}/${RUNS}" | tee -a "${SUMMARY}"
    pass_total=$((pass_total + pass))
    run_total=$((run_total + RUNS))
    [ "${pass}" -eq "${RUNS}" ] || fail_list+=("${c}")
done

echo "----------------------------------------" | tee -a "${SUMMARY}"
echo "总计 ${pass_total}/${run_total} 成功" | tee -a "${SUMMARY}"
if [ "${#fail_list[@]}" -eq 0 ]; then
    echo "ALL GREEN ✅" | tee -a "${SUMMARY}"
    exit 0
fi
echo "失败题目：${fail_list[*]}" | tee -a "${SUMMARY}"
exit 1
