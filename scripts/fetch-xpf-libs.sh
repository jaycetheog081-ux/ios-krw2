#!/bin/sh
# XPF 的 ChOma 依赖两个预编译 OpenSSL 静态库（约 47MB），不入库，用这个脚本拉。
set -e
D="$(cd "$(dirname "$0")/.." && pwd)/third_party/darksword/XPF/external/ChOma/external/ios"
mkdir -p "$D"
B=https://raw.githubusercontent.com/wh1te4ever/darksword-kexploit-fun/main/darksword-kexploit-fun/XPF/external/ChOma/external/ios
for f in libcrypto.a libssl.a; do
  [ -f "$D/$f" ] || curl -L -o "$D/$f" "$B/$f"
done
ls -l "$D"
