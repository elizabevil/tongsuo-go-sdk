# Go 相关配方：静态检查、测试、案例编译与互通

mod examples '../examples'

# 全量测试（先跑 check）：示例模块与仓库根的 go test：just test 8.5 musl static amd64
test version libc="musl" link="static" arch="amd64": (check version libc link arch) (examples::test version libc link arch)
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    require_prefix
    cd "$(fork_dir)"
    go test ./...

# 代码静态检查（gofmt + go fix + vet + build，不跑测试）：just check 8.5 musl static amd64
check version libc="musl" link="static" arch="amd64": (examples::check version libc link arch)
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    require_prefix
    check_go_module "$(fork_dir)" "."
    echo "✔ {{version}} {{libc}} {{link}} {{arch}} Go 自带检查通过"

# 编译全部案例到 build/<vdir>/bin-<arch>-<libc>，并打印脱离 just 的等价命令
examples-build version libc="musl" link="static" arch="amd64":
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    require_prefix

    out="$ROOT/build/$VDIR/bin-{{arch}}-$LIBC_TAG"
    mkdir -p "$out"
    cd "$(sdk_dir)"
    for ex in certgen https_server https_client compare; do
        go build -o "$out/$ex" "./examples/$ex"
        echo "  $out/$ex"
    done
    echo
    echo "等价的单条命令:"
    echo "  cd examples/tongsuo-go && CGO_CFLAGS=\"$CGO_CFLAGS\" CGO_LDFLAGS=\"$CGO_LDFLAGS\" \\"
    echo "    go build -o $out/https_server ./examples/https_server"

# 对比演示：普通证书(TLS) vs 国密双证书(TLCP)：just examples-demo 8.5 musl static amd64
examples-demo version="8.5" libc="musl" link="static" arch="amd64": (certs-generate) (examples-build version libc link arch)
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    "$ROOT/build/$VDIR/bin-{{arch}}-$LIBC_TAG/compare" -certs "$(cert_root)"

# 与外部实现互通（五个方向，覆盖 TLCP 与标准 TLS）：just examples-interop 8.4 glibc dynamic amd64
# NTLS 要点：openssl 的 s_client/s_server 需要同时给 -ntls 和 -enable_ntls
examples-interop version="8.4" libc="glibc" link="dynamic" arch="amd64": (examples-build version libc link arch)
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    require_prefix

    certs=$(cert_root)
    gm="$certs/gm"
    intl="$certs/intl"
    opening="$PREFIX/bin/openssl"
    sdk_bin="$ROOT/build/$VDIR/bin-{{arch}}-$LIBC_TAG"
    curl_bin="$ROOT/build/$VDIR/curl-{{arch}}-$LIBC_TAG/src/curl"
    [ -x "$curl_bin" ] || { echo "缺少 curl：先 just curl-build {{version}} {{libc}} {{link}} {{arch}}"; exit 3; }
    [ -x "$opening" ] || { echo "缺少 openssl：$opening"; exit 3; }

    cipher=ECC-SM2-SM4-CBC-SM3
    tmp="$ROOT/build/$VDIR/.interop"
    mkdir -p "$tmp"
    pids=()

    wait_port() {
        local p=$1
        for _ in $(seq 1 50); do
            (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && { exec 3>&-; return 0; }
            sleep 0.2
        done
        return 1
    }
    stop_group() { kill -- -"$1" 2>/dev/null || true; }
    cleanup() {
        for pid in "${pids[@]:-}"; do stop_group "$pid"; done
    }
    trap cleanup EXIT

    echo "-- [1/5] curl（Tongsuo）--tlcp → SDK TLCP 服务端"
    port=$(( 18460 + RANDOM % 200 ))
    "$sdk_bin/https_server" -addr "127.0.0.1:$port" -certs "$certs" >"$tmp/sdk-server-1.log" 2>&1 &
    pids+=($!)
    wait_port "$port"
    body=$("$curl_bin" --tlcp -k --cacert "$gm/ca.crt" "https://127.0.0.1:$port/" -sS -m 10)
    echo "$body" | grep -q "hello over TLCP"
    echo "   $body"

    echo "-- [2/5] openssl s_client --ntls → SDK TLCP 服务端"
    port=$(( port + 1 ))
    "$sdk_bin/https_server" -addr "127.0.0.1:$port" -certs "$certs" >"$tmp/sdk-server-2.log" 2>&1 &
    pids+=($!)
    wait_port "$port"
    out=$({ printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'; sleep 1; } | \
        timeout 15 "$opening" s_client -ntls -enable_ntls -cipher "$cipher" \
        -connect "127.0.0.1:$port" -CAfile "$gm/ca.crt" 2>&1)
    echo "$out" | grep -q "NTLSv1.1"
    echo "$out" | grep -q "hello over TLCP"
    echo "   $(echo "$out" | grep -o 'Cipher is .*' | head -1)"

    echo "-- [3/5] SDK TLCP 客户端 → openssl s_server --ntls"
    port=$(( port + 1 ))
    setsid bash -c "sleep 30 | '$opening' s_server -ntls -enable_ntls -cipher '$cipher' \
        -accept 127.0.0.1:$port -www \
        -sign_cert '$gm/server_sign.crt' -sign_key '$gm/server_sign.key' \
        -enc_cert '$gm/server_enc.crt' -enc_key '$gm/server_enc.key' \
        -CAfile '$gm/ca.crt' >'$tmp/openssl-server-ntls.log' 2>&1" &
    pids+=($!)
    wait_port "$port"
    out=$("$sdk_bin/https_client" -addr "127.0.0.1:$port" -certs "$certs" 2>&1)
    echo "$out" | grep -q "NTLSv1.1"
    echo "$out" | grep -q "200 ok"
    echo "   $(echo "$out" | grep '协商套件' | head -1)"

    echo "-- [4/5] curl（Tongsuo）TLS → SDK 标准 TLS 服务端"
    port=$(( port + 1 ))
    "$sdk_bin/https_server" -mode tls -addr "127.0.0.1:$port" -certs "$certs" >"$tmp/sdk-server-tls.log" 2>&1 &
    pids+=($!)
    wait_port "$port"
    body=$("$curl_bin" --cacert "$intl/server.crt" "https://127.0.0.1:$port/" -sS -m 10)
    echo "$body" | grep -q "hello over TLS"
    echo "   $body"

    echo "-- [5/5] SDK 标准 TLS 客户端 → openssl s_server"
    port=$(( port + 1 ))
    setsid bash -c "sleep 30 | '$opening' s_server -accept 127.0.0.1:$port -www \
        -cert '$intl/server.crt' -key '$intl/server.key' \
        >'$tmp/openssl-server-tls.log' 2>&1" &
    pids+=($!)
    wait_port "$port"
    out=$("$sdk_bin/https_client" -mode tls -addr "127.0.0.1:$port" -certs "$certs" 2>&1)
    echo "$out" | grep -q "200 ok"
    echo "   $(echo "$out" | grep '协商协议' | head -1)"

    echo "PASS: 五个方向互通正常（TLCP 3 + 标准 TLS 2）"
