# 证书生成：testdata/ 下分 gm/（国密）与 intl/（国际）
#
# 两种生成方式，二选一：
#
#   just certs-generate             命令行方式（推荐，任何 Tongsuo 版本都能用）
#                                   国密 → Tongsuo 版 openssl（校验 version 含 Tongsuo/BabaSSL）
#                                   国际 → 系统 openssl
#
#   just certs-generate-go 8.5 musl static amd64
#                                   用 go-sdk 生成（8.4/8.5 已修复 SM2 签发）

# 命令行方式生成证书：just certs-generate [out]
certs-generate out="":
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh

    target="{{out}}"
    target="${target:-$(cert_root)}"

    args=(--out "$target")
    [ -n "${GM_OPENSSL:-}" ]   && args+=(--gm-openssl "$GM_OPENSSL")
    [ -n "${INTL_OPENSSL:-}" ] && args+=(--intl-openssl "$INTL_OPENSSL")

    bash script/gen-certs.sh "${args[@]}"

# 用 go-sdk 生成证书：just certs-generate-go 8.5 musl static amd64
certs-generate-go version="8.5" libc="musl" link="static" arch="amd64":
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    require_prefix

    root=$(cert_root)
    if [ -f "$root/gm/ca.crt" ] && [ -f "$root/intl/server.crt" ] && [ -z "${FORCE:-}" ]; then
        echo "证书已存在: $root（FORCE=1 可重建）"
        exit 0
    fi

    cd "$(sdk_dir)"
    go run ./examples/certgen -out "$root"
