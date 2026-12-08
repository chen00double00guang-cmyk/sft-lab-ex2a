# CLS-01 ret2text

## 1. 题目条件

| 项目 | 实测值 |
|---|---|
| 架构 | i386-32-little |
| RELRO | Partial RELRO |
| 栈保护 | No canary found |
| NX | NX enabled（栈/数据不可执行） |
| PIE | No PIE（装载基址固定 0x08048000） |

程序 `main` 用 `gets()` 读入 `char s[100]`，无任何长度检查；同时程序内部定义了 `secure()`，函数体为 `system("/bin/sh")`。

## 2. 漏洞与思路

`gets` 以换行符为唯一终止条件，向 100 字节栈缓冲区写入超长数据时，可以依次越过局部变量区、保存的 EBP，最终覆盖函数返回地址。NX 开启意味着无法把栈当代码执行，但程序 `.text` 段本身就存在一段“拿到 shell”的现成逻辑 `secure()`。ret2text 的核心即：**不注入任何代码，只把返回地址改成程序内已有代码的地址**，这也是 ROP“复用代码段”思想的最小形态。

## 3. 偏移定位

编译采用 `-mpreferred-stack-boundary=2`，函数序言为标准 `push ebp; mov ebp,esp; ...; leave; ret`。exp 启动时先用 pwntools 的 cyclic 模式串制造崩溃，从 corefile 的 EIP 反解偏移，自检结果恒为 **108（0x6c）**：

```
[+] 返回地址偏移自检通过：108 (0x6c)
```

脚本断言实测值等于规范常量后才发射正式 payload，避免环境漂移导致的静默失败。

## 4. 地址解析与 payload

地址不硬编码，直接读 ELF 符号表（No PIE 下为运行时固定绝对地址）：

```python
secure_addr = elf.symbols["secure"]     # 实测 0x80491a6
payload = b"A"*108 + p32(secure_addr)
```

栈布局：

```
高地址
  secure() 入口地址   <- 覆盖原返回地址，ret 时跳入 EIP
  保存的 EBP（4 字节 A）
  s[100] ...（108 字节填充）
低地址
```

## 5. 利用结果

`main` 返回时 `ret` 弹出被覆盖的返回地址，EIP 指向 `secure()`，其中的 `system("/bin/sh")` 启动交互式 shell：

```
PWN_9229853f80
uid=1000(lab) gid=1000(lab) ...
x86_64
[+] ret2text 成功拿到 shell
```

## 6. 要点小结

- NX 解决的是“数据不可执行”，但挡不住“跳向合法代码段”；防御方需要配合 PIE（地址随机化）、Canary（覆盖检测）等多层机制。
- 函数入口地址通过符号表动态解析，换一套编译产物仍可直接利用，体现可复现工程思想。
- shell 退出后进程在伪造栈帧上继续 `ret` 会段错误，属预期现象（攻击目标 shell 已取得）。
