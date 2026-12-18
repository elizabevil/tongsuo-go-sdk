#!/usr/bin/env bash
# script/lib.sh —— just 模块共享的 shell 函数
#
# just 没有函数定义能力，多个 recipe 的公共逻辑集中在这里；
# 各 script/*.just 通过 `source script/lib.sh` 调用。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export ROOT

# ref_of <version> → git ref
ref_of() {
    case "${1:-}" in
        8.3) echo 8.3-stable ;;
        8.4) echo 8.4-stable ;;
        8.5) echo 8.5.0 ;;
        *)
            echo "未知版本: ${1:-<空>}（支持 8.3 / 8.4 / 8.5）" >&2
            return 2
            ;;
    esac
}

# vdir_of <version> → 目录名（8.3 → 8-3-stable，8.5 → 8-5-0）
vdir_of() {
    local ref
    ref=$(ref_of "$1") || return 2
    printf '%s' "${ref//./-}"
}

# sdk_env <version> <libc> <link> <arch>
# libc: musl | glibc；link: static | dynamic（musl 只支持 static）
# 导出 TONGSUO_HOME / CGO_CFLAGS / CGO_LDFLAGS / CC / GOARCH / PREFIX / VDIR / LIBC_TAG
sdk_env() {
    local version="$1" libc="$2" link="$3" arch="$4" ref
    ref=$(ref_of "$version") || return 2
    case "$libc" in
        musl|glibc) ;;
        *) echo "未知 libc: $libc（支持 musl / glibc）" >&2; return 2 ;;
    esac
    case "$link" in
        static|dynamic) ;;
        *) echo "未知 link: $link（支持 static / dynamic）" >&2; return 2 ;;
    esac
    if [ "$libc" = musl ] && [ "$link" = dynamic ]; then
        echo "musl 只支持 static（当前 libc=musl link=dynamic）" >&2
        return 2
    fi
    VDIR="${ref//./-}"
    export VDIR

    # 编译器按架构选：musl 用 musl 交叉工具链；glibc 档 amd64 用宿主 cc，
    # arm64 用 aarch64-linux-gnu-gcc。两者都必须在 PATH 里。
    local musl_cc glibc_cc
    case "$arch" in
        amd64) musl_cc=x86_64-linux-musl-gcc; glibc_cc=cc ;;
        arm64) musl_cc=aarch64-linux-musl-gcc; glibc_cc=aarch64-linux-gnu-gcc ;;
        *) echo "未知 arch: $arch（支持 amd64 / arm64）" >&2; return 2 ;;
    esac
    export GOARCH="$arch" CGO_ENABLED=1

    if [ "$libc" = musl ]; then
        LIBC_TAG=musl
        PREFIX="$ROOT/build/$VDIR/tongsuo-$arch-musl"
        export CC="$musl_cc"
        export CGO_LDFLAGS="-L$PREFIX/lib -static -lssl -lcrypto"
    elif [ "$link" = static ]; then
        LIBC_TAG=glibc-static
        PREFIX="$ROOT/build/$VDIR/tongsuo-$arch-glibc-static"
        export CC="$glibc_cc"
        export CGO_LDFLAGS="-L$PREFIX/lib -static -lssl -lcrypto"
    else
        LIBC_TAG=glibc
        PREFIX="$ROOT/build/$VDIR/tongsuo-$arch-glibc"
        export CC="$glibc_cc"
        export CGO_LDFLAGS="-L$PREFIX/lib -Wl,-rpath,$PREFIX/lib -lssl -lcrypto"
    fi
    export LIBC_TAG
    export PREFIX
    export TONGSUO_HOME="$PREFIX"
    export CGO_CFLAGS="-I$PREFIX/include -Wno-deprecated-declarations"
}

# require_prefix：确认当前 PREFIX 下已有 Tongsuo 产物
require_prefix() {
    [ -d "${PREFIX:?需要先调用 sdk_env}" ] || {
        echo "缺少产物: $PREFIX（先执行 just tongsuo-build <version> <libc> <link> <arch>）" >&2
        return 2
    }
}

# cert_root：证书根目录（testdata 下分 gm/ 与 intl/）
cert_root() {
    printf '%s' "$ROOT/examples/tongsuo-go/testdata"
}

# sdk_dir：Go 模块目录
sdk_dir() {
    printf '%s' "$ROOT/examples/tongsuo-go"
}

# fork_dir：go-sdk 模块目录（仓库根）
fork_dir() {
    printf '%s' "$ROOT"
}

# check_go_fix <dir> <name>：go fix -diff 无待替换输出
check_go_fix() {
    local mod="$1" name="$2" fix_out

    # go fix -diff 打印待替换的 diff；Go 1.26 在存在 diff 时退出码仍为 0，按输出判断
    if ! fix_out="$(go -C "$mod" fix -diff ./... 2>&1)" && [ -z "$fix_out" ]; then
        echo "  ✗ go fix 执行失败: $name" >&2
        return 1
    fi
    if [ -n "$fix_out" ]; then
        echo "  ✗ go fix 未通过（有待替换的旧写法或类型错误）: $name" >&2
        printf '%s\n' "$fix_out" >&2
        return 1
    fi
    echo "  ✅ go fix"
}

# lint_go_module <dir> <name>：golangci-lint 检查一个 Go 模块（需已安装）
lint_go_module() {
    local mod="$1" name="$2"

    command -v golangci-lint >/dev/null || {
        echo "缺少 golangci-lint：无法检查 $name" >&2
        return 2
    }
    echo "== lint $name =="
    (cd "$mod" && golangci-lint run --config "$ROOT/.golangci.yml" ./...)
    echo "  ✅ golangci-lint"
}

# check_go_module <dir> <name>：gofmt + go fix + vet + build 一个 Go 模块
check_go_module() {
    local mod="$1" name="$2" dirs_out unformatted
    local dirs=()

    echo "== $name =="
    # 只检查模块内的包目录：在仓库根用 gofmt -l . 会扫到 download/ 与 build/
    dirs_out="$(go -C "$mod" list -f '{{.Dir}}' ./...)"
    mapfile -t dirs <<< "$dirs_out"
    unformatted="$(gofmt -l "${dirs[@]}")" || {
        echo "  ✗ gofmt 执行失败: $name" >&2
        return 1
    }
    if [ -n "$unformatted" ]; then
        echo "  ✗ gofmt 未格式化: $name" >&2
        printf '%s\n' "$unformatted" >&2
        return 1
    fi
    echo "  ✅ gofmt"

    check_go_fix "$mod" "$name"

    go -C "$mod" vet ./...
    echo "  ✅ go vet"

    go -C "$mod" build ./...
    echo "  ✅ go build"
}
