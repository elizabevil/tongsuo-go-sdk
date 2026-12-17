# 冒烟验证：版本串 / SM3 / SM4 / NTLS 套件：just tongsuo-verify 8.5 musl static amd64
tongsuo-verify version libc="musl" link="static" arch="amd64":
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    require_prefix

    o="$PREFIX/bin/openssl"
    [ "{{link}}" = dynamic ] && export LD_LIBRARY_PATH="$PREFIX/lib"

    fail=0
    pass() { echo "PASS  $1"; }
    bad()  { echo "FAIL  $1"; fail=1; }

    "$o" version -a | grep -Eq 'Tongsuo|BabaSSL' && pass "版本串" || bad "版本串"

    sm3=$(printf abc | "$o" dgst -sm3 | awk '{print $NF}')
    [ "$sm3" = 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0 ] \
        && pass "SM3 向量" || bad "SM3 向量 (got $sm3)"

    key=0123456789ABCDEFFEDCBA9876543210
    pt=0123456789ABCDEFFEDCBA98765432100123456789ABCDEFFEDCBA9876543210
    ct=$(printf "$pt" | perl -ne 'print pack("H*",$_)' \
        | "$o" enc -sm4-cbc -K "$key" -iv "$key" -nopad | od -An -v -tx1 | tr -d ' \n')
    [ "$ct" = 2677f46b09c122cc975533105bd4a22af6125f7275ce552c3a2bbcf533de8a3b ] \
        && pass "SM4-CBC 向量" || bad "SM4-CBC 向量 (got $ct)"

    n=$("$o" ciphers -v 'ALL:COMPLEMENTOFALL' | grep -c 'NTLSv1.*SM2' || true)
    [ "$n" = 4 ] && pass "NTLS 套件(4)" || bad "NTLS 套件 (got $n)"

    echo
    [ "$fail" -eq 0 ] && { echo "✔ $VDIR {{libc}} {{link}} 冒烟通过"; exit 0; }
    exit 2
