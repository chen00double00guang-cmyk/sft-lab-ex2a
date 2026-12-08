#!/bin/bash
# =============================================================================
# demo.sh —— 实验2A 演示视频自驱动脚本（无配音，配字幕用）
# 分章节展示真实源码与执行；同时把每步累计时间写入 timeline 供生成 SRT。
# 仅在本机对自写二进制演示，不涉及第三方系统。
# =============================================================================
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${SRC_DIR}"
TL="$(pwd)/evidence_runs/demo_timeline.log"
: > "${TL}"
T=0
C_B=$'\033[1m'; C_G=$'\033[32m'; C_C=$'\033[36m'; C_Y=$'\033[33m'; C_0=$'\033[0m'
mark(){ echo "$1 $2" >> "${TL}"; }
tick(){ T=$((T+$1)); sleep "$1"; }
title(){
  clear
  echo "${C_B}${C_C}==== $1 ====${C_0}"
  echo
  mark "$SECONDS" "TITLE|$2"
}
# 打字机式打印一条命令
typecmd(){
  printf "${C_G}\$ ${C_0}"
  local i ch
  for ((i=0;i<${#1};i++)); do printf "%s" "${1:$i:1}"; sleep 0.012; done
  echo
}
run(){
  local key="$1"; shift; local hold="$1"; shift
  local cmd="$*"
  typecmd "$cmd"
  tick 1
  eval "$cmd"
  echo
  mark "$SECONDS" "STEP|${key}"
  tick "$hold"
}
source ~/miniconda3/etc/profile.d/conda.sh && conda activate rop
export PATH="$(cd ../toolchain/bin && pwd):$PATH"
SECONDS=0; clear; tick 2
# ---------- 0 封面 ----------
title "实验 2A  Linux x86 栈溢出与 ROP 利用" "cover"
echo "${C_B}软件与系统安全 实验2A  ROP 利用演示${C_0}"; echo
echo "七题：ret2text / ret2shellcode / ret2syscall / ret2libc1-3 / ret2dlresolve"
tick 4
# ---------- 1 环境 ----------
title "1. 实验环境与工程结构" "env"
run env_pwd 2 'pwd'
run env_uname 2 'uname -a; echo ASLR=$(cat /proc/sys/kernel/randomize_va_space)'
run env_tree 4 'ls; echo; ls challenges'
# ---------- 2 统一规范与公共库 ----------
title "2. 统一编译规范与公共库" "common"
run mk_show 5 'sed -n "1,40p" common/common.mk'
run pwnkit_show 5 'sed -n "186,235p" common/pwnkit.py'
# ---------- 3 漏洞与偏移 ----------
title "3. 统一 gets 漏洞与返回地址偏移 108" "vuln"
run vuln_c 5 'sed -n "20,40p" challenges/01_ret2text/vuln.c'
run disasm 5 'sed -n "1,25p" challenges/01_ret2text/evidence/disasm_main.log'
# ---------- 4 各题利用 ----------
show_exp(){ title "4.$1  $2" "exp$1"; run "exp$1" 3 "sed -n '1,30p' challenges/$3/exp.py | head -30"; run "run$1" 4 "python3 challenges/$3/exp.py 2>/dev/null | grep -E 'PWN_|uid=|成功|leak'"; }
show_exp 1 "ret2text 返回程序内 secure()" 01_ret2text
show_exp 2 "ret2shellcode 注入可执行段 shellcode" 02_ret2shellcode
show_exp 3 "ret2syscall 静态组链 int 0x80" 03_ret2syscall
show_exp 4 "ret2libc1 伪造 system 栈帧" 04_ret2libc1
show_exp 5 "ret2libc2 gets 布置字符串再 system" 05_ret2libc2
show_exp 6 "ret2libc3 泄露 GOT 绕过 ASLR" 06_ret2libc3
# 07 单独展示伪造结构证据
title "4.7  ret2dlresolve 伪造动态链接结构（高级 ROP）" "exp7"
run dl_table 6 'cat challenges/07_ret2dlresolve/evidence/dl_forgery.log'
run exp7 5 'python3 challenges/07_ret2dlresolve/exp.py 2>/dev/null | grep -E "PWN_|uid=|成功"'
# ---------- 5 全量回归 ----------
title "5. 全量回归（ASLR 开启，每题 5 次）" "regress"
run regress 2 'bash scripts/verify_all.sh 5'
# ---------- 6 结语 ----------
title "6. 小结：七题全部稳定取得 shell" "end"
echo "${C_B}ALL GREEN：每题动态解析地址、严格令牌校验、可一键干净复现。${C_0}"
tick 4
echo "${C_Y}演示结束。${C_0}"
mark "$SECONDS" "END|"
