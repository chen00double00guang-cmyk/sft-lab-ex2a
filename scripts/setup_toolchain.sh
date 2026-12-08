#!/usr/bin/env bash
# =============================================================================
# setup_toolchain.sh —— 在无 root 的 Ubuntu 20.04 x86_64 上搭建 i386 交叉编译链
#
# 原理：
#   系统已具备 i386 运行库（/lib/ld-linux.so.2、/lib/i386-linux-gnu），
#   仅缺 gcc -m32 所需的 crt 启动文件与 32 位 libgcc。本脚本用
#   `apt-get download`（不需要 root）取回 multilib 开发包，解压到用户目录，
#   再生成 gcc32 包装器驱动系统 gcc-9，全程不写系统目录、不需要 sudo。
#
# 适用：Ubuntu 20.04、gcc 9.x、已启用 i386 foreign architecture 的环境。
# 若 i386 未启用且无 root，则需管理员先执行 dpkg --add-architecture i386。
# =============================================================================
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TC="${PROJECT_ROOT}/toolchain"
DEBS="${TC}/debs"
SYS="${TC}/sysroot32"

mkdir -p "${DEBS}" "${TC}/bin"

echo "================ [1/5] 下载 i386 开发包（免 root） ================"
cd "${DEBS}"
apt-get download libc6-dev-i386 libgcc-9-dev:i386 linux-libc-dev:i386

echo "================ [2/5] 解压到本地 sysroot ================"
mkdir -p "${SYS}"
for d in "${DEBS}"/*.deb; do
    dpkg-deb -x "${d}" "${SYS}"
done

echo "================ [3/5] 构造多架构头文件叠加层 ================"
D="${SYS}/usr/include/x86_64-linux-gnu"
mkdir -p "${D}" "${D}/gnu"
shopt -s nullglob
for e in /usr/include/x86_64-linux-gnu/*; do
    [ -f "${e}" ] || continue
    n=$(basename "${e}")
    [ -e "${D}/${n}" ] || ln -sf "${e}" "${D}/${n}"
done
for e in /usr/include/x86_64-linux-gnu/gnu/*; do
    [ -f "${e}" ] || continue
    n=$(basename "${e}")
    [ -e "${D}/gnu/${n}" ] || ln -sf "${e}" "${D}/gnu/${n}"
done
shopt -u nullglob

echo "================ [4/5] 修复 libc.so 链接脚本与 lib32 布局 ================"
mkdir -p "${SYS}/lib32"
ln -sf /lib/i386-linux-gnu/libc.so.6 "${SYS}/lib32/libc.so.6"
ln -sf /lib/ld-linux.so.2 "${SYS}/lib32/ld-linux.so.2"
if [ -f "${SYS}/usr/lib32/libc.so" ] && [ ! -f "${SYS}/usr/lib32/libc.so.orig" ]; then
    cp "${SYS}/usr/lib32/libc.so" "${SYS}/usr/lib32/libc.so.orig"
    sed -e "s# /lib32/# ${SYS}/lib32/#g" \
        -e "s# /usr/lib32/# ${SYS}/usr/lib32/#g" \
        "${SYS}/usr/lib32/libc.so.orig" > "${SYS}/usr/lib32/libc.so"
fi

echo "================ [5/5] 生成 gcc32 包装器 ================"
cat > "${TC}/bin/gcc32" <<EOF
#!/bin/bash
# 由 setup_toolchain.sh 自动生成
TC="${SYS}"
export LIBRARY_PATH="\$TC/usr/lib32:\$TC/usr/lib/gcc/i686-linux-gnu/9"
exec /usr/bin/gcc -m32 -B"\$TC/usr/lib/gcc/i686-linux-gnu/9/" \\
  -L"\$TC/usr/lib32" \\
  -isystem "\$TC/usr/include/x86_64-linux-gnu" -isystem "\$TC/usr/include" "\$@"
EOF
chmod +x "${TC}/bin/gcc32"

echo "完成。请执行：export PATH=\"${TC}/bin:\$PATH\" 后用 gcc32 编译。"
"${TC}/bin/gcc32" --version | head -1
