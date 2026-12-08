# 02 ret2shellcode（返回 shellcode）

## 1. 适用条件与二进制保护面

ret2shellcode 要求存在一块**同时可写且可执行**的内存，且程序把输入写进该区域后能控制 EIP 跳过去。现代内核默认对数据段施加 NX，仅靠编译期 `-z execstack` 在本机（内核 5.15）已不足以让 BSS 可执行，因此本题在 `-z execstack` 编译后，再用 `common/make_rwx.py` 改写 ELF 程序头，使承载 shellcode 的数据段具备 RWE 权限（见 02_技术Spike记录）。

checksec 结果：

```text
Arch: i386-32-little  RELRO: Partial RELRO  Stack Canary: No canary found
NX: NX disabled       PIE: No PIE (0x8048000)
```

程序额外提供一个位于 BSS 的全局缓冲区 `buf2`，并回显其地址：

```c
char buf2[100] __attribute__((aligned(0x10)));
gets(buf2);                 // 第一段输入：shellcode 写入全局缓冲
...
gets(s);                    // 第二段输入：栈溢出，劫持返回地址
printf("%p\n", buf2);       // 泄露 buf2 起始地址
```

## 2. 漏洞原理

`main` 中对栈缓冲区 `s[100]` 使用无长度限制的 `gets`，可越过返回地址。利用分两阶段：

1. 第一次 `gets(buf2)` 把 shellcode 写入已知地址的全局缓冲（该段经处理后可执行）；
2. 第二次 `gets(s)` 填满 108 字节（104 字节到保存 EBP + 4 字节覆盖 EBP）后，用 `buf2` 地址覆盖返回地址，`ret` 即跳入 shellcode。

## 3. 地址解析与利用构造

所有地址均在 exp 中由 pwntools 动态解析，不写死：

- `buf2 = elf.symbols['buf2']`（当前构建样例 `0x804c060`）；
- shellcode 采用 `asm(shellcraft.sh())`，32 位 Linux `execve("/bin/sh",0,0)`，长度 44 字节且不含 `\x00`，可被 `gets` 安全搬运；
- `payload1 = shellcode`；
- `payload2 = b'A'*108 + p32(buf2)`。

关键防护点说明：`make_rwx.py` 定位唯一可写 `PT_LOAD`，把 `p_flags` 由 `PF_R|PF_W(6)` 改为 `PF_R|PF_W|PF_X(7)`，加载器据此把该段映射为 `rwxp`。处理后 `/proc/self/maps` 可观察到 BSS 所在段为 `rwxp`，这是 shellcode 能执行的前提。

## 4. 栈/内存布局

```text
高地址
  saved EIP  -> buf2 (0x804c060)
  saved EBP  -> AAAA
  s[100]     -> A * 104
低地址

BSS:  buf2 -> [ shellcode: xor; push "/bin/sh"; mov ecx/edx; int 0x80 ]
```

## 5. 结果与验证

exp 启动时先做 cyclic+core 自检，断言返回地址偏移为 108；随后发送两段载荷，进入交互后由 `check_shell` 发送唯一 `PWN_` 令牌并回读确认，证明取得真实 shell。10 轮回归在 ASLR=2 下 10/10 成功。证据见 `evidence/`（运行日志）、`evidence/disasm_main.log`（栈帧）。

## 6. 小结

本题展示 NX 关闭（或数据段可执行）条件下最直接的代码注入攻击。工程上的两个真实坑是：现代内核不再因 `PT_GNU_STACK` 可执行而对 BSS 启用 `READ_IMPLIES_EXEC`，必须显式改写数据段权限；shellcode 需自包含且不含 `\x00` 等截断字符。防御侧对应 NX/DEP、栈金丝雀与对可写段禁止执行。
