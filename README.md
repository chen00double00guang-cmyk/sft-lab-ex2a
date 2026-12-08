# 软件与系统安全 · 实验 2A：Linux x86 栈溢出与 ROP 利用

作者：Course Lab（教学实验仓库，身份信息已脱敏）

本项目在 **Ubuntu 20.04 x86_64（内核 5.15，ASLR 全开）** 上，针对自行编写源码、
自行编译的 7 个 i386 ELF 漏洞程序，完整实现课堂讲授的 6 类栈溢出利用，并完成
一道 CTF-Wiki 高级 ROP 自选题目（ret2dlresolve）。所有利用仅在本地对本项目自写二进制进行，
不涉及任何第三方系统。

## 题目一览

| 目录 | 题目 | NX | 链接 | 核心技术 |
|---|---|---|---|---|
| 01_ret2text | ret2text | on | 动态 | 返回程序内自带 `system("/bin/sh")` |
| 02_ret2shellcode | ret2shellcode | off（RWX 数据段） | 动态 | shellcode 写入可执行 bss 并跳转 |
| 03_ret2syscall | ret2syscall | on | 静态 | gadget 组链 `int 0x80` 调 execve |
| 04_ret2libc1 | ret2libc（一） | on | 动态 | 伪造 system("/bin/sh") 栈帧 |
| 05_ret2libc2 | ret2libc（二） | on | 动态 | gets 写字符串到 bss 再 system |
| 06_ret2libc3 | ret2libc（三） | on | 动态 | 泄露 GOT 绕过 ASLR，二次触发 |
| 07_ret2dlresolve | 自选题（高级 ROP） | on | 动态 | 伪造延迟绑定结构劫持 `_dl_runtime_resolve` |

统一保护面：`i386-32-little / Partial RELRO / No canary / No PIE (0x08048000)`，
漏洞点统一为 `main` 中无边界检查的 `gets(char s[100])`。

## 目录结构

```
src/
├── common/            公共库：pwnkit（偏移自检/shell 判定/gadget 解析）、
│                      make_rwx（ELF 段权限改写）、libc（ret2libc3 配套 libc）
├── challenges/        7 道题目，每题含 vuln.c / Makefile / exp.py / evidence
├── scripts/           工具链搭建、全量构建、10 轮回归、checksec 留档脚本
├── writeups/          每题独立 writeup（报告底稿）
├── Makefile           顶层统一构建
└── envsetup.sh        环境激活（conda + gcc32 + TERM）
```

## 从零复现

### 1. Python 利用环境（用户态 conda，无需 root）

```bash
conda create -n rop -c conda-forge -y python=3.11 pip
conda activate rop
pip install pwntools ROPgadget
```

调试器可选：系统 gdb 9.2 搭配 GEF 2023.08（兼容 gdb 内嵌 Python 3.8）。

### 2. 32 位编译链（无 root）

```bash
bash scripts/setup_toolchain.sh     # 下载并解压 i386 开发包，生成 gcc32
```

### 3. 一键构建与回归

```bash
source envsetup.sh                  # 激活 conda rop、注入 gcc32
bash scripts/build_all.sh           # 干净构建 7 题 + 准备配套 libc
bash scripts/snapshot_checksec.sh   # 采集保护面
bash scripts/verify_all.sh 10       # 每题连跑 10 次（ASLR 开启），全绿预期 70/70
```

### 4. 单题运行

```bash
cd challenges/01_ret2text
make
python3 exp.py
```

## 工程约定

- 所有地址、gadget、符号均由 exp 通过 ELF 表与 ROPgadget **动态解析**，不硬编码；
- 每个 exp 启动先做 cyclic + corefile 偏移自检（本编译规范下偏移为 108）；
- exp 以退出码表达成败，`verify_all.sh` 据此聚合统计；
- ret2shellcode 的可执行数据段通过 `common/make_rwx.py` 改写 ELF 程序头得到，
  原理与现代内核 `READ_IMPLIES_EXEC` 语义变化见实验报告。

## 免责声明

本仓库为高校课程安全教学实验，所有目标程序均为自行编写的最小演示程序，
运行于隔离实验环境，仅供学习缓冲区溢出原理与主流防护机制之用。
请勿将其中技术用于任何未授权系统。
