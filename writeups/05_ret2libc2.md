# 05 ret2libc2（gets 写入 /bin/sh 再调用 system）

## 1. 适用条件与二进制保护面

与 04 相同的 NX/No PIE/无金丝雀环境，区别在于二进制内**没有** `"/bin/sh"` 字符串，但同时存在 `gets@plt`、`system@plt` 与一个可写的全局缓冲 `buf2`（BSS，地址固定）。攻击通过两段 ROP 链串联：先让 `gets` 把命令字符串写进 `buf2`，再让 `system` 以 `buf2` 为参数执行。

checksec：

```text
Arch: i386-32-little  RELRO: Partial RELRO  Stack Canary: No canary found
NX: NX enabled        PIE: No PIE (0x8048000)
```

## 2. 原理与 gadget 需求

第一段调用 `gets(buf2)`，需要把 `buf2` 作为参数放到栈顶。`gets` 返回到下一段链，因此在 `gets@plt` 之后放一个能把栈指针跳过自身返回槽、并让 `ebx`（此处仅借用）不影响后续的小 gadget：`pop ebx; ret`，用它消耗掉 `gets` 的返回地址槽并衔接到 `system` 段。完整链分两部分：

```text
gets@plt | pop ebx; ret | buf2          # 调用 gets(buf2)，ret 后落到下一段
system@plt | dummy(0xdeadbeef) | buf2   # 调用 system(buf2)
```

`pop ebx; ret` 是程序内可检索到的简单 gadget，exp 用 `ROP().find_gadget(['pop ebx','ret'])` 动态取得，找不到即报错。

## 3. 地址解析（全部动态）

- `gets_plt = elf.plt['gets']`、`system_plt = elf.plt['system']`；
- `buf2 = elf.symbols['buf2']`（BSS，No PIE 下固定）；
- 全程不使用 libc 绝对地址，对 libc 随机化免疫。

发送序列：

1. `payload = b'A'*108 + 链`，触发第一次 ROP，执行 `gets(buf2)`，进程等待输入；
2. 第二次发送 `b'/bin/sh\x00'`，由 `gets` 写入 `buf2`；
3. 链继续执行 `system(buf2)` 取得 shell。

时序上 exp 用 `recvuntil` 等待程序提示后再发送第二段，避免早期连续 `sendline` 的竞态。

## 4. 栈帧布局

```text
saved EIP 起自低向高：
 gets@plt -> pop ebx;ret -> &buf2
 system@plt -> 0xdeadbeef(占位) -> &buf2
BSS:  buf2 <- 第二阶段写入 "/bin/sh\0"
```

## 5. 结果与验证

2026 年 11 月 30 日最后一轮共运行 10 次，ASLR 设置为 2。[本轮汇总](../evidence_runs/summary_20261130_162731.log)按实验脚本退出状态记为 10/10。逐次核对[分题明细](../evidence_runs/05_ret2libc2.log)，其中 8 次同时记录了本次运行标记和用户身份回显；第 4、8 次有成功提示，未见这两项输出，记为未确认。

记录位置：第 1 次的两项输出在第 19–20 行；第 4、8 次的记录在第 70–90、160–180 行。

## 6. 小结

本题体现 ROP 的"组合"能力：即使缺少现成字符串，也能复用程序已有的输入函数（`gets`）把任意数据布置到可写内存，再喂给危险函数。这解释了为什么防御不能只盯着 `system`——输入原语与可写内存同样可被串联利用。对应缓解包括限制危险函数、Full RELRO、栈金丝雀、PIE+ASLR。
