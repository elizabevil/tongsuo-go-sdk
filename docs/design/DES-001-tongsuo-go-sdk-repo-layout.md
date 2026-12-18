# go-sdk 仓库布局

> 状态：当前实现

## 背景

go-sdk 曾是嵌套在 Tongsuo-Build 里的独立仓库（`sdk/tongsuo-go-sdk`，被外层
`.gitignore` 忽略），模块路径还是上游的 `github.com/tongsuo-project/tongsuo-go-sdk`，
没有对外版本。现在工作区根目录就是 go-sdk 仓库（origin
`git@github.com:elizabevil/tongsuo-go-sdk.git`），模块路径为
`github.com/elizabevil/tongsuo-go-sdk/v2`，可以作为 Go 依赖被外部项目引用；工作区
其余文件定为测试与验证代码。提案与实施记录见
[ARC-003](../archive/ARC-003-tongsuo-go-sdk-repo-layout-proposal.md)。

## 目录

```text
Tongsuo-Build/                      go-sdk 仓库根
├── go.mod                          module github.com/elizabevil/tongsuo-go-sdk/v2（go 1.26.0）
├── conn.go ctx.go net.go ssl.go pem.go http.go tickets.go init.go build.go build_static.go
├── shim.c shim.h sni.c
├── *_test.go
├── crypto/                         公开子包
├── internal/future/                Future
├── internal/errgroup/              ErrorGroup
├── examples/                       SDK 自带示例（sm3、sm4、tlcp_server 等）
├── examples/tongsuo-go/            示例模块（嵌套 module，自带 testdata）
├── examples/justfile               示例模块的 check / test
├── examples/smoke.sh               SDK 自带示例的冒烟运行
├── test/                           SDK 的证书夹具（ntls_test.go 与 tlcp 示例默认引用）
├── .github/workflows/main.yml      CI（Tongsuo 8.4/8.5、golangci-lint v2、-race、跨架构、interop）
├── .golangci.yml                   v2 配置
├── README.md CHANGELOG.md LICENSE AUTHORS
├── justfile                        测试与验证入口
├── script/                         配方与脚本（common、build、verify、go、certs）
├── docs/                           design / guides / archive / proposals / ai
└── download/ build/                gitignore
```

## 模块与依赖

- 模块路径 `github.com/elizabevil/tongsuo-go-sdk/v2`，`go` 指令 1.26.0。
- 面向 Tongsuo 8.4 与 8.5（OpenSSL 3.x），消费方需要把 `CGO_CFLAGS` 与
  `CGO_LDFLAGS` 指向 Tongsuo 前缀。8.3 无法编译本 SDK；协议层与 8.3 构建的对端
  仍可互通（已用 8.3 版 curl 对 8.5.0 服务端验证 TLCP 与标准 TLS）。
- `examples/tongsuo-go` 是嵌套 module，用 `replace` 指向仓库根，不进发布的
  module zip。
- `crypto` 是公开子包；`utils` 已拆成 `internal/future` 与 `internal/errgroup`。

## 配方

命名是「主体-动作」平铺：`tongsuo-fetch`、`tongsuo-build`、`tongsuo-verify`、
`curl-build`、`certs-generate`、`certs-generate-go`、`examples-build`、`examples-demo`、
`examples-interop`、`check`、`lint`、`test`、`race`、`cover`、`bench`、`fuzz`、`all`、
`matrix`、`clean`、`doctor`；示例模块
另有 `examples/justfile`，是 just 的 mod，提供 `just examples build`、
`just examples check` 与 `just examples test`；`build` 把仓库根 module 的十个
SDK 自带示例编译到 `build/<vdir>/examples-<arch>-<libc>`。

参数统一为 `version libc link arch`：`libc` 取 `musl`/`glibc`，`link` 取
`static`/`dynamic`，musl 只支持 static；`sdk_env` 校验三个维度并给出明确报错。
静态检查只有 `check` 一个入口（两个模块的 gofmt、go fix、vet、build），`lint` 依赖
`check` 再跑两个模块的 golangci-lint；`test` 依赖 `check` 再跑两个模块的 `go test`；
`race` 跑两个模块的 `-race`，`cover` 输出根模块 total 与示例模块包覆盖率，`bench`
跑仓库根的基准测试（`-benchmem`），`fuzz` 调 `script/fuzz-smoke.sh` 跑短时模糊测试；
`examples test` 先 `examples build`，再用 `EXAMPLES_DIR` 让 `examples/smoke.sh` 直接
运行 build 产出的那十个示例二进制。测试覆盖连接层公共 API、错误路径、并发连接/会话
导出、资源回收、边界输入、示例模块、基准与模糊测试。

产物目录是「工具-架构-libc」：`tongsuo-<arch>-<libc>`（glibc static 带 `-static`）、
`curl-<arch>-<libc>`、`bin-<arch>-<libc>`；`sdk_env` 导出 `LIBC_TAG`。
`download/src/<vdir>` 是 Tongsuo 源码，`download/src/curl` 是 curl 源码。

## 对外版本与门禁

`.github/workflows/main.yml` 是发布门禁：Tongsuo 8.4-stable/8.5.0、golangci-lint v2
（配置在仓库根的 `.golangci.yml`）、Linux `-race`、两个 Go 模块的测试与 `go fix`、
示例冒烟与短时 fuzz、musl 静态 amd64/arm64、glibc arm64（qemu）以及五个方向的
互操作检查。门禁全绿后发布 tag `v2.0.0`（模块路径 `/v2`）；旧的 `v1.0.0` 保留在
旧模块路径的提交上，v2 消费方需要使用 `/v2` 模块路径。

## 取舍

- 选「SDK 源码放工作区根目录」；被否：SDK 作为同级项目
  `/home/debi/IdeaProjects/tongsuo-go-sdk`、SDK 作为 submodule 留在 `sdk/`。
- 其余文件与 SDK 同仓库，发布出去的 module zip 会带上 `script/`、`docs/`、
  `justfile` 等文件，它们不影响编译。
- 根目录只把 `utils/` 移入 internal；`pem.go`、`http.go` 等导出文件不动。

## 已知差异

- 远端保留旧的 `v1.0.0`；`v2.0.0` 使用 `/v2` 模块路径。
- CI 新增的跨架构（musl/arm64、glibc arm64）与 interop 任务尚未在 GitHub 上实际
  运行验证。
