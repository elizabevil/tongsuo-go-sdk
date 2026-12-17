# 使用: 在仓库根执行 bash script/mv.sh <branch>  例如 bash script/mv.sh 8.3-stable
branch="${1:-8.3-stable}"
vdir="${branch//./-}"

echo "分支: ${branch}, 路径版本: ${vdir}"

sudo cp "build/${vdir}/tongsuo-amd64-musl/bin/openssl" "openssl-tongsuo-musl-amd64-${vdir}"
sudo cp "build/${vdir}/tongsuo-arm64-musl/bin/openssl" "openssl-tongsuo-musl-arm64-${vdir}"

sudo cp "build/${vdir}/curl-amd64-musl/src/curl" "curl-tongsuo-musl-amd64-${vdir}"
sudo cp "build/${vdir}/curl-arm64-musl/src/curl" "curl-tongsuo-musl-arm64-${vdir}"

echo ""
echo "openssl-tongsuo-musl-arm64-${vdir} #铜锁编译的openssl"
echo "openssl-tongsuo-musl-amd64-${vdir} #铜锁编译的openssl"
echo "curl-tongsuo-musl-arm64-${vdir} #铜锁编译的curl"
echo "curl-tongsuo-musl-amd64-${vdir} #铜锁编译的curl"
