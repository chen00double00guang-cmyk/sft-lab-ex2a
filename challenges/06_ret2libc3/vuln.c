/*
 * CLS-06 ret2libc3 漏洞程序
 * --------------------------------------------------------------------------
 * 赛题条件：i386 / Partial RELRO / No canary / NX enabled / No PIE（动态链接）
 * 给定元素（最苛刻的一题）：
 *   1) 只有 puts/gets 等常规 libc 函数在 PLT；
 *   2) 二进制内【没有】system，也【没有】"/bin/sh"；
 *   3) 系统 ASLR 全开，libc 每次加载基址随机；
 *   4) 实验者可获取本机配套 libc.so.6（已置于 common/libc/）。
 * 利用方式（泄露 + 二次触发）：
 *   第一轮 ROP：puts(puts@GOT) 泄露 puts 运行时真实地址，返回 _start 重入；
 *   结合配套 libc 的符号偏移算出 libc 基址，进而得到 system 与 "/bin/sh"；
 *   第二轮 ROP：system("/bin/sh")。
 * --------------------------------------------------------------------------
 */
#include <stdio.h>
#include <unistd.h>

static const char banner[] = "ret2libc3: leak a GOT entry and come back again";

int main(void)
{
    char s[100];

    puts(banner);
    fflush(stdout);
    gets(s);                 /* 漏洞语句 */
    return 0;
}
