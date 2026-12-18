set shell := ["bash", "-euo", "pipefail", "-c"]

# Tongsuo 编译 + SDK 可用性验证
#
# 模块划分（均通过 `source script/lib.sh` 复用公共函数）：
#   script/common.just   default / doctor / clean / all / matrix
#   script/build.just    tongsuo-fetch / tongsuo-build / curl-build
#   script/verify.just   tongsuo-verify
#   script/go.just       check / lint / test / race / cover / bench / fuzz / examples-build / examples-demo / examples-interop
#   script/certs.just    certs-generate / certs-generate-go
import 'script/common.just'
import 'script/build.just'
import 'script/verify.just'
import 'script/go.just'
import 'script/certs.just'
