/*
 * CLS-01 ret2text 漏洞程序
 * --------------------------------------------------------------------------
 * 赛题条件（checksec）：
 *   Arch i386-32-little / Partial RELRO / No canary / NX enabled / No PIE
 * 漏洞点：
 *   main 中 gets() 读取 char s[100]，无长度检查，可栈溢出覆盖返回地址。
 * 可利用元素：
 *   程序自身的 secure() 内调用 system("/bin/sh")。NX 开启使栈/数据不可执行，
 *   但代码段存在现成的“拿 shell”逻辑，只需把返回地址改写为 secure() 入口，
 *   即 ret2text（return-to-text，返回程序已有代码）。
 * --------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* 程序内自带的后门函数：这是 ret2text 要复用的 .text 段现成逻辑 */
void secure(void)
{
    system("/bin/sh");
}

int main(void)
{
    char s[100];

    puts("ret2text: gets() has no boundary check, try to hijack EIP.");
    fflush(stdout);
    gets(s);                 /* 漏洞语句：不限制输入长度 */
    return 0;
}
