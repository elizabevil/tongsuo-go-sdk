# 使用: 在仓库根执行 bash script/clean.sh <branch>  例如 bash script/clean.sh 8.3-stable
# 不传参数则清理整个 build/ 目录
branch="${1:-}"
if [ -z "$branch" ]; then
    echo "清理整个 build/ 目录"
    sudo rm -rf build/
else
    vdir="${branch//./-}"
    echo "清理 build/${vdir}/"
    sudo rm -rf "build/${vdir}"
fi
