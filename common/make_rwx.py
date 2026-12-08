#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
make_rwx.py —— ELF32 程序头权限改写工具（仅用于本课程实验自写二进制）

背景：
    现代内核对 i386 兼容进程不再因 GNU_STACK=RWE 就把全部可读页隐式提升为
    可执行（历史 READ_IMPLIES_EXEC 语义在新内核上对无 CET 标记的新编译程序
    亦不触发）。为精确复现课堂 ret2shellcode 题目“可写数据区同时可执行”的
    条件，本工具直接改写 ELF 程序头表中数据段 PT_LOAD 的 p_flags，
    将 PF_R|PF_W(6) 提升为 PF_R|PF_W|PF_X(7)。

用法：
    python3 make_rwx.py <input_elf> <output_elf>

安全声明：仅处理本项目 challenges/ 下自行编译的教学二进制，不用于其他程序。
"""
import struct
import sys
import shutil
import os

PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2,4


def patch_elf32(src: str, dst: str) -> int:
    with open(src, "rb") as f:
        data = bytearray(f.read())

    if data[:4] != b"\x7fELF":
        raise ValueError("不是 ELF 文件")
    if data[4] != 1:
        raise ValueError("仅支持 ELF32（本实验目标架构 i386）")

    # Elf32_Ehdr 字段偏移
    e_phoff = struct.unpack_from("<I", data, 0x1C)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x2A)[0]
    e_phnum = struct.unpack_from("<H", data, 0x2C)[0]

    patched = 0
    for i in range(e_phnum):
        base = e_phoff + i * e_phentsize
        fields = struct.unpack_from("<IIIIIIII", data, base)
        p_type = fields[0]
        p_flags = fields[6]
        if p_type == PT_LOAD and p_flags == (PF_R | PF_W):
            # p_flags 位于 Elf32_Phdr 偏移 24
            struct.pack_into("<I", data, base + 24, PF_R | PF_W | PF_X)
            patched += 1

    if patched == 0:
        raise RuntimeError("未找到 RW 的 PT_LOAD 段，无需改写或文件不符合预期")

    shutil.copyfile(src, dst)
    with open(dst, "wb") as f:
        f.write(data)
    os.chmod(dst, 0o755)
    return patched


def main() -> None:
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    n = patch_elf32(sys.argv[1], sys.argv[2])
    print(f"[make_rwx] {sys.argv[1]} -> {sys.argv[2]}，改写 PT_LOAD 段 {n} 个为 RWE")


if __name__ == "__main__":
    main()
