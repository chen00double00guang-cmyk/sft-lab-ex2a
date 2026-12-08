/*
 * OPT-01 ret2dlresolve 漏洞程序（CTF-Wiki 高级 ROP 自选）
 * --------------------------------------------------------------------------
 * 赛题条件：i386 / Partial RELRO / No canary / NX enabled / No PIE（动态链接）
 * 给定元素：
 *   仅有 puts/gets 的 PLT；二进制内没有 system，也没有 "/bin/sh"；
 *   攻击者【不掌握】libc 文件，也不做任何地址泄露。
 * 利用思想：
 *   ELF 延迟绑定（lazy binding）依靠 _dl_runtime_resolve 依据“重定位表项下标”
 *   在运行时解析符号。攻击者在可写数据区伪造 Elf32_Rel / Elf32_Sym / 符号名与
 *   参数，再让控制流以伪造下标进入 PLT[0]，诱使动态链接器“合法地”解析出
 *   system("/bin/sh")。Partial RELRO 允许改写/追加这些结构，Full RELRO 则在
 *   装载期完成全部绑定从而根除该攻击。
 * --------------------------------------------------------------------------
 */
#include <stdio.h>
#include <unistd.h>

static const char banner[] = "ret2dlresolve: trick the lazy-binding resolver";

int main(void)
{
    char s[100];

    puts(banner);
    fflush(stdout);
    gets(s);                 /* 漏洞语句，同时承担把伪造结构读入数据区的能力 */
    return 0;
}
