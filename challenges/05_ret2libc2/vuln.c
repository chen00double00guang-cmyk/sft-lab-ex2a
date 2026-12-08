/*
 * CLS-05 ret2libc2 漏洞程序
 * --------------------------------------------------------------------------
 * 赛题条件：i386 / Partial RELRO / No canary / NX enabled / No PIE（动态链接）
 * 给定元素：
 *   1) gets 与 system 均在 PLT（system 由 daily_task 正常引入）；
 *   2) 二进制内【没有】"/bin/sh" 字符串；
 *   3) 存在固定地址的 bss 全局缓冲 buf2。
 * 利用方式（两阶段 ROP）：
 *   阶段一：劫持到 gets(buf2)，由攻击者把 "/bin/sh" 写入 bss；
 *   阶段二：紧接着调用 system(buf2)。
 *   gets 只带一个参数，返回时需用 "pop ; ret" gadget 平衡栈上参数。
 * --------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

char buf2[100];                  /* bss 固定地址，用于写入 "/bin/sh" */

void daily_task(void)
{
    system("echo ret2libc2: write the string yourself");
}

int main(void)
{
    char s[100];

    daily_task();
    fflush(stdout);
    gets(s);                     /* 漏洞语句 */
    return 0;
}
