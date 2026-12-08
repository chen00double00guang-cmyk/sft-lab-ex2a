# =============================================================================
# common.mk —— 实验 2A 统一编译规则（被各题目 Makefile include）
# 前提：已 source envsetup.sh，gcc32 在 PATH 中
# =============================================================================

CC      := gcc32
PYTHON  ?= python3

# 统一编译规范：i386 / 无 PIE / 无 canary / 关 CET property / 4 字节栈对齐
# 说明见 docs/01_技术方案设计.md §3
BASE_CFLAGS := -m32 -no-pie -fno-stack-protector -fcf-protection=none \
               -mpreferred-stack-boundary=2 -g

CFLAGS  := $(BASE_CFLAGS) $(EXTRA_CFLAGS)
LDFLAGS := $(EXTRA_LDFLAGS)

# 题目目录需自行定义 BIN 与 SRC
# 可选变量：
#   EXTRA_CFLAGS  额外编译选项（如 -static）
#   EXTRA_LDFLAGS 额外链接选项（如 -z execstack）
#   RWX_OUTPUT    若定义，则额外生成该名字的 RWE 段后处理产物

.PHONY: all checksec clean

all: $(BIN) $(RWX_OUTPUT)

$(BIN): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(BIN) $(LDFLAGS)

# ret2shellcode 专用：先 execstack 编译，再改写数据段 PT_LOAD 为 RWE
$(RWX_OUTPUT): $(BIN)
	$(PYTHON) ../../common/make_rwx.py $(BIN) $(RWX_OUTPUT)

checksec: $(BIN)
	@echo "===== checksec: $(BIN) ====="
	@$(PYTHON) -c "from pwn import *; context.log_level='error'; e=ELF('./$(BIN)'); print(e.checksec())"

clean:
	rm -f $(BIN) $(RWX_OUTPUT)
