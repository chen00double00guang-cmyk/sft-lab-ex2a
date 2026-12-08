/*
 * CLS-04 ret2libc1 漏洞程序
 * --------------------------------------------------------------------------
 * 赛题条件：i386 / Partial RELRO / No canary / NX enabled / No PIE（动态链接）
 * 给定元素：
 *   1) 程序正常功能中调用了 system()，故 PLT/GOT 中存在 system 入口；
 *   2) 二进制内自带 "/bin/sh" 字符串（全局只读数组），但没有现成的后门
 *      直接把它交给 system。
 * 利用方式：按 cdecl 约定在栈上伪造 system("/bin/sh") 调用帧。
 * --------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* 题目给定的关键字符串，exp 在二进制中动态搜索其地址 */
const char g_shell_str[] = "/bin/sh";

/* 正常业务函数：仅用于让 system 进入 PLT，与利用目标参数不同 */
void daily_task(void)
{
    system("echo ret2libc1: system@plt is linked in");
}

int main(void)
{
    char s[100];

    daily_task();
    fflush(stdout);
    gets(s);                 /* 漏洞语句 */
    return 0;
}
