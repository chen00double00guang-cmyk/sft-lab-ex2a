/*
 * CLS-03 ret2syscall 漏洞程序（静态链接）
 * --------------------------------------------------------------------------
 * 赛题条件（checksec）：
 *   i386 / Partial RELRO / No canary（注：pwntools 对静态二进制可能因 libc.a
 *   携带 __stack_chk_fail 符号而误报 Canary，反汇编 main 无 gs:0x14 即可证伪）
 *   / NX enabled / No PIE；静态链接使 .text 体量巨大、gadget 充足。
 * 漏洞点：gets(s) 栈溢出。
 * 给定元素：二进制内存在 "/bin/sh" 字符串，但不存在可直接调用的 system。
 * 利用方式：串联 gadget 配置 execve 系统调用号与参数，执行 int 0x80。
 * --------------------------------------------------------------------------
 */
#include <stdio.h>
#include <unistd.h>

/* 保证 "/bin/sh" 作为只读数据进入二进制，exp 动态搜索其地址 */
const char g_cmd[] = "/bin/sh";

int main(void)
{
    char s[100];

    write(STDOUT_FILENO, "ret2syscall: craft execve via int 0x80\n", 39);
    gets(s);                 /* 漏洞语句 */
    return 0;
}
