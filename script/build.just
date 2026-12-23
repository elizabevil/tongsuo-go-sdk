# 源码与编译

# 拉取 Tongsuo 源码：优先使用 download/ 下的归档，否则 git clone：just tongsuo-fetch 8.5
tongsuo-fetch version:
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    ref=$(ref_of {{version}})
    vdir=${ref//./-}
    dst="download/src/$vdir"

    if [ -d "$dst" ]; then
        echo "源码已存在: $dst"
        exit 0
    fi

    mkdir -p download/src
    archive=""
    for f in "download/Tongsuo-$ref".zip "download/Tongsuo-$ref".tar.gz \
             "download/Tongsuo-{{version}}"*.zip "download/Tongsuo-{{version}}"*.tar.gz; do
        [ -f "$f" ] && { archive="$f"; break; }
    done

    if [ -n "$archive" ]; then
        echo "解压 $archive"
        tmp=$(mktemp -d)
        case "$archive" in
            *.zip) unzip -q "$archive" -d "$tmp" ;;
            *)     tar -xzf "$archive" -C "$tmp" ;;
        esac
        top=$(find "$tmp" -mindepth 1 -maxdepth 1 -type d | head -1)
        [ -n "$top" ] || { echo "归档里没有顶层目录"; exit 2; }
        mv "$top" "$dst"
        rm -rf "$tmp"
        echo "源码: $dst（$ref）"
        exit 0
    fi

    echo "clone Tongsuo $ref ..."
    git clone --quiet --depth 1 --branch "$ref" --single-branch \
        https://github.com/Tongsuo-Project/Tongsuo.git "$dst"
    echo "源码: $dst @ $(git -C "$dst" rev-parse --short HEAD)"

# 编译 Tongsuo：just tongsuo-build 8.5 musl static amd64
tongsuo-build version libc="musl" link="static" arch="amd64": (tongsuo-fetch version)
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}

    cc=$CC
    if [ "{{link}}" = static ]; then
        libflag=no-shared
        # 不能把 -static 交给 Configure：OpenSSL 会因此 disable threads
        ldflag=""
    else
        libflag=""
        ldflag=""
        export LDFLAGS="-Wl,-rpath,$PREFIX/lib"
    fi

    case "{{version}}" in
        8.3)     feat="enable-ntls enable-export-sm4" ;;
        8.4|8.5) feat="enable-ntls" ;;
    esac

    case "{{arch}}" in
        amd64) target=config ;;
        arm64) target=linux-aarch64 ;;
    esac

    # 上游源码只读：拷贝一份到 build/<vdir>/src 再编译
    srccopy="$ROOT/build/$VDIR/src"
    if [ ! -d "$srccopy" ]; then
        echo "复制源码到 $srccopy（上游目录保持只读）"
        mkdir -p "$(dirname "$srccopy")"
        cp -a "$ROOT/download/src/$VDIR" "$srccopy"
    fi
    cd "$srccopy"
    make distclean >/dev/null 2>&1 || true

    if [ "$target" = config ]; then
        CC="$cc" ./config --prefix="$PREFIX" --libdir="$PREFIX/lib" $feat threads $libflag $ldflag
    else
        CC="$cc" ./Configure "$target" --prefix="$PREFIX" --libdir="$PREFIX/lib" $feat threads $libflag $ldflag
    fi

    if [ "{{link}}" != dynamic ]; then
        # 静态档位：先编库（threads 保持开启），再用 LDFLAGS=-static 链接程序。
        # 若把 -static 传给 Configure，OpenSSL 会自动 disable('threads')。
        if ! make -j"$(nproc)" build_libs; then
            echo "并行构建失败，降级 -j4 重试" >&2
            make -j4 build_libs
        fi
        make -j"$(nproc)" build_programs LDFLAGS="-static"
    else
        # 3.x 有 build_sw（不含 test/fuzz）；1.1.1 只有 build_libs + build_programs
        if make -n build_sw >/dev/null 2>&1; then
            targets="build_sw"
        else
            targets="build_libs build_programs"
        fi
        # 1.1.1 在高并行度下偶发 .d.tmp 竞争，失败后降级重试一次
        if ! make -j"$(nproc)" $targets; then
            echo "并行构建失败，降级 -j4 重试" >&2
            make -j4 $targets
        fi
    fi
    make install_sw
    make install_ssldirs >/dev/null 2>&1 || true   # 安装 ssl/openssl.cnf，供运行时使用

    echo
    echo "== 产物 =="
    file "$PREFIX/bin/openssl"
    "$PREFIX/bin/openssl" version -a | head -2

# 编译 curl（依赖已构建的 Tongsuo）：just curl-build 8.5 musl static amd64
curl-build version libc="musl" link="static" arch="amd64":
    #!/usr/bin/env bash
    set -euo pipefail
    source script/lib.sh
    sdk_env {{version}} {{libc}} {{link}} {{arch}}
    require_prefix

    for c in autoconf automake libtoolize; do
        command -v "$c" >/dev/null || { echo "缺少 $c：curl 需要 autotools"; exit 3; }
    done

    cc=$CC
    case "{{arch}}" in
        amd64) triple=x86_64 ;;
        arm64) triple=aarch64 ;;
    esac
    if [ "{{libc}}" = musl ]; then
        host="--host=$triple-linux-musl"
    elif [ "{{arch}}" = arm64 ]; then
        host="--host=$triple-linux-gnu"
    else
        host=""
    fi

    src=download/src/curl
    if [ ! -d "$src/.git" ]; then
        mkdir -p download/src
        git clone --quiet https://github.com/Tongsuo-Project/curl.git "$src"
    fi
    (
        cd "$src"
        # 幂等应用 Tongsuo 补丁（提供 --tlcp 等选项）
        if ! grep -q CURLOPT_SSLENCCERT include/curl/curl.h 2>/dev/null; then
            git apply tongsuo.patch
        fi
        autoreconf -fi >/dev/null 2>&1
    )

    bdir="$ROOT/build/$VDIR/curl-{{arch}}-$LIBC_TAG"
    rm -rf "$bdir"
    mkdir -p "$bdir"
    cd "$bdir"
    if [ "{{link}}" = dynamic ]; then
        ldflags="-L$PREFIX/lib -Wl,-rpath,$PREFIX/lib"
    else
        ldflags="-L$PREFIX/lib"
    fi
    PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" CC="$cc" LDFLAGS="$ldflags" \
        "$ROOT/$src/configure" $host --with-openssl="$PREFIX" \
        --disable-shared --enable-static \
        --without-zstd --without-zlib --without-brotli \
        --without-nghttp2 --without-libidn2 --without-libpsl --without-libgsasl
    if [ "{{link}}" != dynamic ]; then
        sed -i 's/^LDFLAGS = /LDFLAGS = -all-static /' src/Makefile lib/Makefile
    fi
    make -j"$(nproc)"
    file src/curl
