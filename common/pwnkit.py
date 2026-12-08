#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pwnkit.py —— 实验 2A 公共利用工具库

统一封装：
  * pwntools context 与本地/远程进程启动
  * cyclic + corefile 偏移自动定位与断言
  * ROPgadget 子进程解析（按指令文本查找，地址不写死）
  * shell 存活判定（唯一标记命令回显）
  * evidence 目录日志落盘

所有课堂题目 exp.py 均通过本库复用能力，保证七题风格与可靠性一致。
"""
from __future__ import annotations

import os
import re
import resource
import subprocess
import time
import uuid
from pathlib import Path

from pwn import (
    context, ELF, process, remote, cyclic, cyclic_find, p32, u32,
    asm, shellcraft, log,
)

# 本文件: <src>/common/pwnkit.py  -> src 根为上两级
SRC_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = SRC_ROOT.parent
CHALLENGE_DIR_NAME = "challenges"

# 本工具链编译规范下，char s[100] 到返回地址的实测偏移（见 docs/02 Spike 记录）。
# exp 不盲信该常量：默认运行时通过反汇编 main 栈帧确定性核验（零 core 落盘）；
# 若需经典 cyclic+corefile 动态取证，设置环境变量 PWN_CORECHECK=1。
CANONICAL_OFFSET = 108


def _disable_core_preexec():
    """
    传给 pwntools process 的 preexec_fn，在其内部 preexec（会把 RLIMIT_CORE
    提升为 unlimited）之后、exec 之前执行，把 core 软限制重置为 0。
    目的：本机 core_pattern 指向 apport，崩溃 core 落入 root 所属目录用户无法
    清理；禁用后利用进程崩溃不再产生系统级 core，回归保持环境干净。
    """
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass


def setup(binary_path: str | os.PathLike, log_level: str = "info"):
    """初始化 context 并返回 ELF 对象。"""
    binary_path = str(binary_path)
    context.binary = binary_path
    context.os = "linux"
    context.arch = "i386"
    context.bits = 32
    context.log_level = log_level
    context.terminal = ["bash", "-c"]
    return ELF(binary_path)


def start(binary_path: str | os.PathLike, argv=None, env=None):
    """
    启动目标进程：
      - 默认本地 process()，并通过 preexec_fn 禁止 core 落盘
      - 设置环境变量 REMOTE=host:port 时切换 remote()，便于未来远程复现
    """
    binary_path = str(binary_path)
    rem = os.environ.get("REMOTE")
    if rem:
        host, port = rem.split(":")
        return remote(host, int(port))
    return process(
        [binary_path] + (argv or []),
        env=env,
        preexec_fn=_disable_core_preexec,
    )


def _offset_from_disasm(binary_path: str) -> int:
    """
    零 core 的确定性偏移核验：反汇编 main，定位 gets 参数 s 的栈寻址
    `lea reg,[ebp-0xNN]`，缓冲区 s 距保存 EBP 为 NN，返回地址再 +4。
    从二进制真实指令推导而非盲信常量；编译 flags 改变时会立即失配。
    """
    out = subprocess.check_output(
        ["objdump", "-d", "-M", "intel", str(binary_path)],
        stderr=subprocess.DEVNULL,
    ).decode("utf-8", "replace")
    in_main = False
    candidates: set[int] = set()
    for line in out.splitlines():
        if re.match(r"[0-9a-f]+ <main>:", line):
            in_main = True
            continue
        if in_main:
            if line and not line.startswith(" "):
                break  # 离开 main 段
            m = re.search(r"lea\s+\w+,\[ebp-0x([0-9a-f]+)\]", line)
            if m:
                candidates.add(int(m.group(1), 16))
    if not candidates:
        raise RuntimeError("反汇编未找到 main 内基于 ebp 的缓冲区寻址，无法核验偏移")
    s_to_ebp = max(candidates)          # 局部数组 s 是栈帧内最深的负偏移对象
    return s_to_ebp + 4                 # 越过保存 EBP 的 4 字节即返回地址


def find_return_offset(binary_path: str | os.PathLike, crash_size: int = 200) -> int:
    """
    返回地址偏移定位，提供两种方式：
      - 默认：反汇编确定性核验，不崩溃、不产生 core；
      - PWN_CORECHECK=1：经典 cyclic 崩溃 + corefile EIP 反算（教学取证用，
        注意本机该模式会在系统 apport 目录留下 core）。
    """
    binary_path = str(binary_path)
    if os.environ.get("PWN_CORECHECK") == "1":
        io = process(binary_path)      # 不传 preexec_fn，保留 pwntools 默认 core 行为
        io.sendline(cyclic(crash_size))
        io.wait()
        core = io.corefile             # pwntools 4.x 中为属性
        offset = cyclic_find(core.eip)
        core_path = getattr(core, "path", None)
        io.close()
        if core_path and os.path.exists(core_path):
            try:
                os.remove(core_path)
            except OSError:
                pass
        if offset < 0:
            raise RuntimeError("cyclic 定位 EIP 失败，请检查漏洞触发路径")
        return offset
    return _offset_from_disasm(binary_path)


def assert_offset(binary_path: str | os.PathLike, expected: int = CANONICAL_OFFSET) -> int:
    """核验返回地址偏移并与编译规范常量核对，返回核验值。"""
    measured = find_return_offset(binary_path)
    if measured != expected:
        raise AssertionError(
            f"返回地址偏移异常：实测 {measured}，期望 {expected}。"
            "请确认编译 flags 是否包含 -mpreferred-stack-boundary=2"
        )
    method = "cyclic+core" if os.environ.get("PWN_CORECHECK") == "1" else "反汇编核验"
    log.success(f"返回地址偏移自检通过（{method}）：{measured} (0x{measured:x})")
    return measured


def run_ropgadget(binary_path: str | os.PathLike) -> list[tuple[int, str]]:
    """执行 ROPgadget 并解析为 (地址, 指令文本) 列表。"""
    out = subprocess.check_output(
        ["ROPgadget", "--binary", str(binary_path)],
        stderr=subprocess.DEVNULL,
    ).decode("utf-8", "replace")
    gadgets: list[tuple[int, str]] = []
    for line in out.splitlines():
        m = re.match(r"\s*(0x[0-9a-fA-F]+)\s*:\s*(.+?)\s*$", line)
        if m:
            gadgets.append((int(m.group(1), 16), m.group(2).strip()))
    return gadgets


def find_gadget(binary_path: str | os.PathLike, insn_pattern: str) -> int:
    """
    按完整指令文本精确查找 gadget 地址。
    insn_pattern 例: 'pop eax ; ret'、'pop edx ; pop ebx ; ret'
    """
    for addr, insn in run_ropgadget(binary_path):
        if insn == insn_pattern:
            return addr
    raise LookupError(f"未找到 gadget: {insn_pattern}")


def find_gadget_re(binary_path: str | os.PathLike, regex: str) -> tuple[int, str]:
    """按正则查找首个匹配 gadget，返回 (地址, 指令文本)。"""
    pat = re.compile(regex)
    for addr, insn in run_ropgadget(binary_path):
        if pat.fullmatch(insn):
            return addr, insn
    raise LookupError(f"未找到匹配 {regex!r} 的 gadget")


def check_shell(
    io,
    token: str | None = None,
    timeout: int = 2,
    attempts: int = 6,
    retry_gap: float = 0.4,
) -> tuple[bool, bytes]:
    """
    在已劫持的交互通道中执行 echo 唯一标记，*严格*验证 shell 真实存活。

    关键正确性约束：pwntools 的 recvuntil(delim, timeout=t) 在超时但未找到
    分隔符时，可能静默返回已收到的（甚至为空的）字节而不抛异常。因此绝不能
    仅凭"recvuntil 正常返回"判定成功，必须确认返回数据中确实含有唯一令牌。

    为吸收 dash 启动/调度抖动（验证命令早于 shell 就绪、单轮等待不足），采用
    多轮重发 + 轮询：每轮重发一次验证命令并在 `timeout` 秒内等待令牌，任一轮
    严格命中即成功；进程提前 EOF 立即判负；全部轮次仍无令牌则判失败（False），
    由调用方据此返回非 0 退出码，杜绝"未确认却计成功"的假阳性。
    返回 (是否成功, 回显内容)。
    """
    token = token or f"PWN_{uuid.uuid4().hex[:10]}"
    cmd = f"echo {token}; id; uname -m".encode()
    needle = token.encode()
    data = b""
    ok = False
    for _ in range(max(1, attempts)):
        try:
            io.sendline(cmd)
        except EOFError:
            return False, data
        except Exception:
            break
        try:
            chunk = io.recvuntil(needle, timeout=timeout)
        except EOFError:
            # 目标进程已退出，不可能再有可用 shell
            return False, data
        except Exception:
            # 超时等异常：不臆断成功，落兜为当前缓冲区快照后进入重试
            chunk = io.buffer.data if hasattr(io, "buffer") else b""
        data += chunk or b""
        if needle in data:
            ok = True
            # 补读同一命令后续 id / uname 两行，容忍个别行超时
            for _ in range(2):
                try:
                    data += io.recvline(timeout=2)
                except Exception:
                    break
            break
        time.sleep(retry_gap)
    try:
        io.sendline(b"exit")
    except Exception:
        pass
    return ok, data


def evidence_path(exp_file: str | os.PathLike, name: str) -> Path:
    """返回本题 evidence/ 下的文件路径并确保目录存在。"""
    d = Path(exp_file).resolve().parent / "evidence"
    d.mkdir(exist_ok=True)
    return d / name


def save_evidence(exp_file: str | os.PathLike, name: str, content: bytes | str) -> Path:
    p = evidence_path(exp_file, name)
    if isinstance(content, str):
        p.write_text(content, encoding="utf-8")
    else:
        p.write_bytes(content)
    return p


def stamp() -> str:
    return time.strftime("%Y%m%d_%H%M%S")
