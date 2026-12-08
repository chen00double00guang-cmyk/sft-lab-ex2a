#!/usr/bin/env bash
# =============================================================================
# 实验 2A 环境初始化（请用 source envsetup.sh 加载，不要直接执行）
# 作用：激活 pwntools conda 环境、注入零-sudo 32 位工具链、统一终端变量
# 作者：Course Lab（身份信息已脱敏）
# =============================================================================

# 工程根目录（本文件所在目录的上一级 src 的父目录即 ROP_experiments）
_ENV_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
_PROJECT_ROOT="$(cd "${_ENV_DIR}/.." && pwd)"

# 1. 激活 conda rop 环境（Python 3.11 + pwntools + ROPgadget）
CONDA_BASE="${HOME}/miniconda3"
if [ -f "${CONDA_BASE}/etc/profile.d/conda.sh" ]; then
    # shellcheck disable=SC1091
    source "${CONDA_BASE}/etc/profile.d/conda.sh"
    conda activate rop
else
    echo "[envsetup] 未找到 miniconda3: ${CONDA_BASE}" >&2
fi

# 2. 注入本地 32 位交叉包装编译器 gcc32
export PATH="${_PROJECT_ROOT}/toolchain/bin:${PATH}"

# 3. pwntools/curses 终端兼容
export TERM="${TERM:-xterm}"
export PWNLIB_SILENT=0

# 4. 暴露工程根，供脚本/exp 定位 evidence、libc 等
export ROP_PROJECT_ROOT="${_PROJECT_ROOT}"

echo "[envsetup] conda env: $(python --version 2>&1) @ ${CONDA_DEFAULT_ENV}"
echo "[envsetup] gcc32: $(command -v gcc32)"
echo "[envsetup] project root: ${ROP_PROJECT_ROOT}"
