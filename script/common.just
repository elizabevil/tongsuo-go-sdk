# 通用命令

# 列出所有命令
default:
    @just --list

# 环境体检
doctor:
    #!/usr/bin/env bash
    set -euo pipefail
    miss=0
    for c in git make perl gcc; do
        if command -v "$c" >/dev/null; then
            printf 'ok   %-24s %s\n' "$c" "$(command -v "$c")"
        else
            printf 'MISS %-24s\n' "$c"; miss=1
        fi
    done
    for c in x86_64-linux-musl-gcc autoconf automake libtoolize qemu-aarch64; do
        if command -v "$c" >/dev/null; then
            printf 'ok   %-24s\n' "$c"
        else
            printf 'warn %-24s 缺失\n' "$c"
        fi
    done
    echo
    echo "版本 8.3/8.4/8.5 · libc musl/glibc · 链接 static/dynamic · 架构 amd64/arm64"
    exit "$miss"

# 清理：just clean 8.3 / just clean all
clean version="all":
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    if [ "{{version}}" = all ]; then
        rm -rf build
        echo "已清理 build/"
    else
        vdir=$(vdir_of {{version}})
        rm -rf "build/$vdir"
        echo "已清理 build/$vdir"
    fi

# 单格全流程：编译 → 冒烟（有 autotools 时再编 curl）：just all 8.5 musl static amd64
all version libc="musl" link="static" arch="amd64": (tongsuo-build version libc link arch) (tongsuo-verify version libc link arch)
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v autoconf >/dev/null 2>&1; then
        just curl-build {{version}} {{libc}} {{link}} {{arch}}
    else
        echo "[SKIP] curl（缺 autotools）"
    fi
    echo "✔ {{version}} {{libc}} {{link}} {{arch}} 完成"

# 矩阵：3 版本 × 3 档（amd64）
matrix:
    @just all 8.3 musl static amd64
    @just all 8.3 glibc dynamic amd64
    @just all 8.4 musl static amd64
    @just all 8.4 glibc dynamic amd64
    @just all 8.4 glibc static amd64
    @just all 8.5 musl static amd64
    @just all 8.5 glibc dynamic amd64
    @just all 8.5 glibc static amd64
