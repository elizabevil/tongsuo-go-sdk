#!/usr/bin/env bash
# 冒烟运行 SDK 自带的示例程序（examples/ 下的 main 包）。
# 用法：在仓库根的 examples/justfile 里由 examples test 调用；也可以直接
# bash examples/smoke.sh，前提是环境里已有 sdk_env 导出的 CGO_* 与 CC，
# 以及已构建的 Tongsuo 前缀。
# 编译产物写到临时目录；cert_gen 会在仓库的 examples/cert_gen/ 下写证书（已 gitignore）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
SERVER_PID=""

cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf -- "$TMP"
}
trap cleanup EXIT

build_example() {  # build_example <name>
    go -C "$ROOT" build -o "$TMP/$1" "./examples/$1"
}

# 自检型示例：退出码 0 即通过
for ex in sm3 sm4 hmac_sm3 sm2_keygen sm2_sign sm2_encrypt sm2_signasn1; do
    build_example "$ex"
    "$TMP/$ex"
    echo "  ✅ $ex"
done

# 证书生成示例：输出到仓库的 examples/cert_gen/（已 gitignore）
build_example cert_gen
(cd "$ROOT" && "$TMP/cert_gen")
echo "  ✅ cert_gen"

# TLCP 示例：随机端口起服务端，客户端发一行并等回显
port=$(( 18460 + RANDOM % 200 ))
build_example tlcp_server
build_example tlcp_client
(cd "$ROOT" && exec "$TMP/tlcp_server" -accept "127.0.0.1:$port") >"$TMP/tlcp_server.log" 2>&1 &
SERVER_PID=$!

open=0
for _ in $(seq 1 50); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        open=1
        break
    fi
    sleep 0.2
done
if [ "$open" -ne 1 ]; then
    echo "  ✗ tlcp_server 未监听 127.0.0.1:$port" >&2
    cat "$TMP/tlcp_server.log" >&2
    exit 1
fi

(cd "$ROOT" && printf 'hello\n' | timeout 20 "$TMP/tlcp_client" -conn "127.0.0.1:$port") \
    >"$TMP/tlcp_client.log" 2>&1
grep -q 'NTLSv1.1' "$TMP/tlcp_client.log"
echo "  ✅ tlcp_server + tlcp_client"
