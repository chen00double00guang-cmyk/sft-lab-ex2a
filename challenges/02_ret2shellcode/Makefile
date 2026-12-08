# CLS-02 ret2shellcode：execstack 编译 + 数据段 PT_LOAD 改写为 RWE
BIN := ret2shellcode
SRC := vuln.c

EXTRA_LDFLAGS := -z execstack
RWX_OUTPUT := ret2shellcode_rwx

include ../../common/common.mk
