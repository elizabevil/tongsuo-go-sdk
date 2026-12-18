#!/usr/bin/env bash
# 短时 fuzz smoke：跑根包与 crypto 的关键模糊目标。
# 用法：在已导出 SDK 编译环境（CGO_CFLAGS / CGO_LDFLAGS 等）的前提下执行，
# 第一个参数是每个目标的 fuzztime，默认 10s。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fuzztime="${1:-10s}"

cd "$ROOT"
go test -run '^$' -fuzz '^FuzzSplitPEM$' -fuzztime="$fuzztime" .
go test -run '^$' -fuzz '^FuzzSetSession$' -fuzztime="$fuzztime" .
go test -run '^$' -fuzz '^FuzzLoadCertificateFromPEM$' -fuzztime="$fuzztime" ./crypto
go test -run '^$' -fuzz '^FuzzLoadPrivateKeyFromPEM$' -fuzztime="$fuzztime" ./crypto
