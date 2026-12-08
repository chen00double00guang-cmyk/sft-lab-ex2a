/*
 * CLS-02 ret2shellcode 漏洞程序
 * --------------------------------------------------------------------------
 * 赛题条件（checksec）：
 *   Arch i386-32-little / Partial RELRO / No canary / NX disabled / No PIE，
 *   且数据段经 PT_LOAD 权限后处理具备可执行属性（Has RWX segments）。
 * 漏洞点：
 *   main 中 gets(s) 栈溢出；随后 strncpy 把输入复制到全局 buf2。
 * 可利用元素：
 *   buf2 位于固定地址的可写且可执行段；将无 '\0' 的 i386 execve("/bin/sh")
 *   shellcode 经 strncpy 送入 buf2，再把返回地址覆盖为 buf2 入口即可。
 * 构造模型（对照第 7 章课件）：
 *   shellcode + 填充 + 返回地址，属 RNS 变体（返回地址区覆盖 RET，
 *   落点指向 buf2 中 shellcode 起始）。
 * --------------------------------------------------------------------------
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

char buf2[200];                 /* 全局缓冲，位于 .bss，地址在 No PIE 下固定 */

int main(void)
{
    char s[100];

    gets(s);                                /* 漏洞输入 */
    strncpy(buf2, s, 0x64);                 /* 输入被复制到可执行数据区 */
    printf("%p\n", buf2);                   /* 题目回显 buf2 地址 */
    fflush(stdout);
    return 0;
}
