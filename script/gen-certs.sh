#!/usr/bin/env bash
#
# 生成测试证书。国密证书必须用 Tongsuo 版 openssl，国际证书用系统 openssl。
#
# 用法:
#   script/gen-certs.sh --out <dir> [--gm-openssl <path>] [--intl-openssl <path>]
#
# 默认查找顺序:
#   国密  $GM_OPENSSL → $TONGSUO_HOME/bin/openssl → build/*/tongsuo-*/bin/openssl
#   国际  $INTL_OPENSSL → 系统 PATH 上的 openssl
#
# 产物:
#   <dir>/gm/ca.crt                    SM2 CA
#   <dir>/gm/server_sign.crt|key       只签名（digitalSignature）
#   <dir>/gm/server_enc.crt|key        只做密钥交换（keyEncipherment）
#   <dir>/intl/server.crt|key          RSA 自签，仅用于对比
#
# 环境变量:
#   FORCE=1   已存在时也重建
set -euo pipefail

log() { printf '[certs] %s\n' "$*" >&2; }
die() { printf '[certs] 错误: %s\n' "$*" >&2; exit 2; }
usage() { sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'; }

out=""
gm_openssl="${GM_OPENSSL:-}"
intl_openssl="${INTL_OPENSSL:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --out)          out="${2:-}";         shift 2 ;;
        --gm-openssl)   gm_openssl="${2:-}";  shift 2 ;;
        --intl-openssl) intl_openssl="${2:-}"; shift 2 ;;
        -h|--help)      usage; exit 0 ;;
        *)              die "未知参数: $1（--help 查看用法）" ;;
    esac
done
[ -n "$out" ] || die "缺少 --out <dir>"

# openssl 的 req 需要读配置；安装不完整（缺 ssl/openssl.cnf）时造一个最小配置
min_conf=""
ensure_conf() {
    local oss="$1" dir
    [ -n "${OPENSSL_CONF:-}" ] && return 0
    dir=$("$oss" version -d 2>/dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')
    if [ -n "$dir" ] && [ -f "$dir/openssl.cnf" ]; then
        return 0
    fi
    min_conf=$(mktemp)
    cat >"$min_conf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
EOF
    export OPENSSL_CONF="$min_conf"
    log "  使用最小配置: $min_conf"
}

# 国密证书必须用 Tongsuo 版 openssl（校验 version 输出，避免误用系统 openssl）
find_gm_openssl() {
    local cand
    local -a cands=()
    [ -n "$gm_openssl" ] && cands+=("$gm_openssl")
    [ -n "${TONGSUO_HOME:-}" ] && cands+=("$TONGSUO_HOME/bin/openssl")
    while IFS= read -r cand; do
        [ -n "$cand" ] && cands+=("$cand")
    done < <(ls -1 build/*/tongsuo-*/bin/openssl 2>/dev/null || true)

    for cand in "${cands[@]}"; do
        [ -x "$cand" ] || continue
        if "$cand" version 2>/dev/null | grep -Eq 'Tongsuo|BabaSSL'; then
            printf '%s' "$cand"
            return 0
        fi
    done
    return 1
}

# 国际证书用系统 openssl；没有就退回同一个二进制
find_intl_openssl() {
    local cand
    for cand in "$intl_openssl" "$(command -v openssl || true)"; do
        [ -n "$cand" ] && [ -x "$cand" ] && { printf '%s' "$cand"; return 0; }
    done
    return 1
}

# 生成一张由 CA 签发的国密证书
issue_gm_cert() {
    local oss="$1" dir="$2" name="$3" key_usage="$4" serial="$5" work="$6"

    "$oss" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$dir/$name.key"
    "$oss" req -new -key "$dir/$name.key" -sm3 \
        -subj "/C=CN/O=Tongsuo Test/CN=localhost" \
        -out "$work/$name.csr"
    {
        echo "basicConstraints=critical,CA:FALSE"
        echo "keyUsage=critical,$key_usage"
        echo "subjectAltName=DNS:localhost,IP:127.0.0.1"
    } >"$work/$name.ext"
    "$oss" x509 -req -in "$work/$name.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
        -set_serial "$serial" -days 3650 -sm3 \
        -extfile "$work/$name.ext" -out "$dir/$name.crt"
}

gen_gm() {
    local oss="$1" dir="$out/gm" work
    mkdir -p "$dir"
    work=$(mktemp -d)

    log "国密双证书 ← $oss"
    log "  $("$oss" version | head -1)"

    "$oss" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 -out "$dir/ca.key"
    "$oss" req -x509 -new -key "$dir/ca.key" -sm3 -days 3650 \
        -subj "/C=CN/O=Tongsuo Test/CN=TLCP Test CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,digitalSignature,keyCertSign,cRLSign" \
        -out "$dir/ca.crt"

    issue_gm_cert "$oss" "$dir" server_sign "digitalSignature,nonRepudiation" 2 "$work"
    issue_gm_cert "$oss" "$dir" server_enc  "keyAgreement,keyEncipherment,dataEncipherment" 3 "$work"

    rm -rf "$work"
}

gen_intl() {
    local oss="$1" dir="$out/intl"
    mkdir -p "$dir"

    log "国际证书 ← $oss"
    log "  $("$oss" version | head -1)"

    if ! "$oss" req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -subj "/C=CN/O=Plain TLS Test/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -keyout "$dir/server.key" -out "$dir/server.crt" 2>/dev/null; then
        die "生成国际证书失败（$oss）"
    fi
}

main() {
    if [ -f "$out/gm/ca.crt" ] && [ -f "$out/intl/server.crt" ] && [ -z "${FORCE:-}" ]; then
        log "证书已存在: $out（FORCE=1 可重建）"
        exit 0
    fi

    local gm intl
    gm=$(find_gm_openssl) || die "找不到 Tongsuo 版 openssl：用 --gm-openssl 指定，或先 just tongsuo-build 8.5 musl static amd64"
    intl=$(find_intl_openssl) || intl="$gm"

    ensure_conf "$gm"

    rm -rf "$out/gm" "$out/intl"
    gen_gm "$gm"
    gen_intl "$intl"

    log ""
    log "完成，产物在 $out:"
    log "  gm/   ca.crt  server_sign.crt|key  server_enc.crt|key"
    log "  intl/ server.crt|key"

    [ -n "$min_conf" ] && rm -f "$min_conf"
}

main
