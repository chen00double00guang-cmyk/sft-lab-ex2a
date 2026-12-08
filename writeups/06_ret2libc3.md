# 06 ret2libc3（GOT 泄露 + 回卷重入，绕过 ASLR）

## 1. 适用条件与二进制保护面

本题是 ret2libc 最贴近真实的形态：动态链接、NX、No PIE、无金丝雀，且**没有**现成 `system@plt` 可直接用、也没有 `"/bin/sh"`。在 ASLR=2 下 libc 每次加载基址随机，无法预知 `system` 地址。攻击分两次触发漏洞：先利用 PLT/GOT 机制**泄露**一个已解析 libc 函数的真实运行地址，反推 libc 基址；再让程序回到 `_start` 重新执行，第二次用算出的 `system` 地址完成利用。

checksec：

```text
Arch: i386-32-little  RELRO: Partial RELRO  Stack Canary: No canary found
NX: NX enabled        PIE: No PIE (0x8048000)
```

Partial RELRO 是关键：它保留可写的 GOT，使泄露与延迟解析机制可被利用。

## 2. 泄露原理

- 程序调用过 `puts`，故 `puts@GOT` 中存放的是 `puts` 在 libc 中的**运行期真实地址**（首次调用后已回填）。
- 用 ROP 调用 `puts@plt(puts_got)`：`puts` 从 GOT 槽读出该地址并当作字符串打印，攻击者即可收到 4 字节运行地址。
- 同一进程内 ASLR 只在启动时随机化一次，libc 内各符号相对基址偏移固定，因此：

```text
libc_base = puts_runtime - puts_offset_in_libc
system    = libc_base + system_offset
binsh     = libc_base + offset_of_"/bin/sh"
```

## 3. 回卷重入

泄露后进程需要"再来一次"以使用新地址。把泄露调用的返回地址设为 `_start`（或 `main`），程序重新初始化并再次走到 `gets`，第二次溢出时填入计算得到的 `system` 与 `/bin/sh` 地址。

## 4. 地址解析与校验（动态）

- `puts_plt = elf.plt['puts']`、`puts_got = elf.got['puts']`（样例 GOT `0x804c014`）、`_start = elf.symbols['_start']`（样例 `0x8049080`）；
- libc 用与目标一致的副本 `common/libc/libc.so.6`（由 `fetch_libc.sh` 从 `/lib/i386-linux-gnu` 取得，glibc 2.31）加载，取其 `puts/system` 符号与 `/bin/sh` 偏移；
- **页对齐断言**：`assert libc_base & 0xfff == 0`，若泄露字节解析错误会立即失败，而非产生错误地址静默崩溃，提升可靠性；
- 泄露读取按 `recv(4)` 处理并 `ljust(4,b'\x00')`，兼容地址中可能出现的空字节截断。

两条链：

```python
# 第一次：泄露
leak  = b'A'*108 + p32(puts_plt) + p32(_start) + p32(puts_got)
# 第二次：利用
stage2= b'A'*108 + p32(system) + p32(0xdeadbeef) + p32(binsh)
```

## 5. 栈帧布局

```text
第一次溢出: puts@plt | _start(泄露后返回，重入) | puts@GOT(参数)
     ── 收到 puts 运行地址，本地计算 libc_base/system/binsh
第二次溢出: system(libc内绝对地址) | dummy | "/bin/sh"(libc内绝对地址)
```

## 6. 结果与验证

cyclic 自检偏移 108；exp 打印泄露地址、基址（样例 `0xf7ce2000`，页对齐断言通过）与各符号地址，二次触发后 `check_shell` 令牌回读确认 shell。10 轮回归 ASLR=2 下 10/10 成功——每次基址都不同，证明确实绕过了 ASLR 而非撞地址。证据见 `evidence/`、`evidence/disasm_main.log`。

## 7. 小结

本题是"信息泄露驱动利用"的范式：先打破地址未知，再实施控制流劫持。其成立依赖 Partial RELRO（GOT 可写/可读）与可重入的程序结构。防御侧 Full RELRO 可收紧 GOT，PIE 让代码段地址随机，栈金丝雀阻断覆盖返回地址，ASLR 则需配合避免泄露点才能真正生效。
