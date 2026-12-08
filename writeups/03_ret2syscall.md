# 03 ret2syscall（静态链接 ROP 调 int 0x80）

## 1. 适用条件与二进制保护面

本题二进制使用 `-static` 静态链接，程序内不依赖外部 libc，无法通过 PLT/GOT 调用 `system`，但静态链接把大量库代码一并装入文本段，天然提供充足 gadget。攻击思路退化为最纯粹的 ROP：不注入任何代码，只用 `ret` 串联 gadgets 完成一次 `execve("/bin/sh", NULL, NULL)` 系统调用。

checksec：

```text
Arch: i386-32-little  RELRO: Partial RELRO  Stack Canary: No canary found
NX: NX enabled        PIE: No PIE (0x8048000)  （静态链接）
```

> checksec 对静态二进制可能报 `Canary found`，经 `objdump` 核实 `main` 既无 `gs:0x14` 取值也无 `__stack_chk_fail` 调用，该提示来自 `libc.a` 携带的符号，属于误报，报告中专门说明。

## 2. 系统调用约定（i386）

`execve` 的系统调用号为 `0xb`，通过软中断 `int 0x80` 陷入内核，参数走寄存器：

| 寄存器 | 取值 | 含义 |
|---|---|---|
| eax | `0xb` | syscall 号 execve |
| ebx | "/bin/sh" 地址 | 文件名指针 |
| ecx | `0` | argv = NULL |
| edx | `0` | envp = NULL |

## 3. gadget 检索与一处关键约束

用 ROPgadget 在静态文本段检索，glibc 2.31 静态库中**没有**裸的 `pop ecx; ret` 与 `pop edx; ret`，实际可用的是：

- `pop eax; ret`
- `pop edx; pop ebx; ret`
- `pop ecx; add al, 0xf6; ret`
- `int 0x80`

`add al, 0xf6` 会改写 eax 低 8 位，因此链的**排列顺序至关重要**：必须先设置 ecx、edx、ebx，最后才 `pop eax = 0xb`，否则 eax 会被污染导致调用号错误。这一约束已在 exp 中固化并注释。所有 gadget 用 `pwnkit.find_gadget` / `find_gadget_re` 在二进制内动态检索，缺失即抛错，不写死地址。

程序内还存在字符串 `"/bin/sh"`（静态库带入），用 `next(e.search(b'/bin/sh\x00'))` 取得地址（当前构建样例 `0x80b4008`）。

## 4. ROP 链布局

```text
saved EIP
 ├─ pop eax; ret            -> 先占位（链首）
 ... 实际顺序如下（自低向高）：
 ├─ pop ecx; add al,0xf6; ret ; 0x0          # ecx=0（会污染 al，故放前面）
 ├─ pop edx; pop ebx; ret ; 0x0 ; binsh_addr # edx=0, ebx="/bin/sh"
 ├─ pop eax; ret ; 0xb                       # 最后设置 eax=11
 └─ int 0x80                                 # 陷入内核
```

前置 `b'A'*108` 覆盖到返回地址。

## 5. 结果与验证

cyclic 自检偏移 108；链执行后 `execve` 成功，`check_shell` 令牌回读确认拿到 shell。10 轮回归 ASLR=2 下 10/10 成功（静态链接 No PIE，gadget 地址固定，稳定性高）。证据见 `evidence/`、`evidence/disasm_main.log`。

## 6. 小结

本题是 NX 开启下"不注入、只复用"的标准 ROP 范例，演示了系统调用约定、gadget 检索与寄存器编排。真实环境中静态大程序 gadget 丰富但也存在带副作用指令（如本例 `add al`），编排顺序必须把副作用纳入考虑。防御侧对应 ASLR（增加 gadget/字符串定位难度）、CFI 与减少可用 gadget 的编译选项。
