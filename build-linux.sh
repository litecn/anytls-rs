#!/bin/bash
# 编译 Linux x86_64 版本（静态 musl，仅用于 Linux 服务器测试）。
#
# 使用 Docker + rust:1-alpine：Alpine 上 musl 是原生 libc，无需交叉工具链，
# 产物为 static-pie，可在任意 x86_64 Linux 发行版直接运行。
#
# 编译缓存放在 Docker 命名卷 anytls-linux-build 里（不污染工作区），
# 产物统一输出到 dist/。
#
# 用法:  ./build-linux.sh
# 产物:  dist/anytls-server  dist/anytls-client
set -euo pipefail
cd "$(dirname "$0")"

if ! docker info >/dev/null 2>&1; then
    echo "错误: Docker 未运行，请先启动 Docker Desktop" >&2
    exit 1
fi

mkdir -p dist

echo "==> 编译 x86_64-unknown-linux-musl (release) ..."
docker run --rm --platform linux/amd64 -w /src \
    -v "$PWD":/src:delegated \
    -v anytls-linux-build:/cache \
    -e CARGO_TARGET_DIR=/cache/target \
    -e CARGO_HOME=/cache/cargo \
    rust:1-alpine \
    sh -c "
        set -e
        cargo build --release --bin anytls-server --bin anytls-client
        cp /cache/target/release/anytls-server /cache/target/release/anytls-client /src/dist/
    "

echo ""
echo "==> 完成，产物在 dist/:"
ls -lh dist/anytls-server dist/anytls-client
echo ""
file dist/anytls-server
shasum -a 256 dist/anytls-server dist/anytls-client
echo ""
echo "上传到服务器:"
echo "  scp dist/anytls-server user@host:/usr/local/bin/"
