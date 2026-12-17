# go-sdk 仓库布局调整

> 状态：历史（原提案，已实施；最终布局见 [DES-001](../design/DES-001-tongsuo-go-sdk-repo-layout.md)）

## 背景

go-sdk 目前是嵌套在 Tongsuo-Build 里的独立仓库（`sdk/tongsuo-go-sdk`），被外层
`.gitignore` 忽略。它的模块路径仍是上游的 `github.com/tongsuo-project/tongsuo-go-sdk`，
仓库在 `elizabevil` 名下，外部项目无法按仓库地址依赖它；本地 `main` 领先
`origin/main` 28 个提交，没有对外版本；`utils` 包名违反团队规范（AI-004 §4.2）。

目标：工作区根目录成为 go-sdk 仓库，origin 为
`git@github.com:elizabevil/tongsuo-go-sdk.git`，模块路径为
`github.com/elizabevil/tongsuo-go-sdk`，能作为 Go 依赖被外部项目引用。工作区其余
文件（`justfile`、`script/`、`examples/tongsuo-go/`、`docs/`）定位为测试与验证
代码。

## 方案

### 目录

```text
Tongsuo-Build/                      go-sdk 仓库根
├── go.mod                          module github.com/elizabevil/tongsuo-go-sdk（go 1.27.5）
├── conn.go ctx.go net.go ssl.go pem.go http.go tickets.go init.go build.go build_static.go
├── shim.c shim.h sni.c
├── *_test.go
├── crypto/                         公开子包
├── internal/future/                由 utils/ 拆入
├── internal/errgroup/              由 utils/ 拆入
├── examples/                       SDK 自带示例
├── examples/tongsuo-go/            示例模块（嵌套 module）
├── examples/justfile               示例模块的 check / test
├── test/                           SDK 的证书夹具（examples/tlcp_server 默认引用）
├── .github/workflows/main.yml      发布门禁
├── .golangci.yml
├── README.md CHANGELOG.md LICENSE AUTHORS
├── justfile script/                测试与验证代码
├── docs/                           验证文档与协作规范
└── download/ build/                gitignore
```

### 模块路径

`go.mod`、全仓 import、README 的 `go get` 改为 `github.com/elizabevil/tongsuo-go-sdk`；
示例模块 `examples/tongsuo-go/go.mod` 的 `require` 同步改名，`replace` 指向仓库根（`../..`）。
`go` 指令保持 1.27.5。

### utils 拆入 internal

`utils/future.go` 移入 `internal/future`，`utils/errors.go` 移入 `internal/errgroup`；
`conn.go` 与两个测试文件的 import 和调用跟着改。根目录其余文件不动。

### 仓库与历史

以 fork 的历史作为仓库根的历史：fork 的 `.git` 移到工作区根，SDK 文件移到根目录，
其余文件作为新提交加入。外层 Tongsuo-Build（gitee）的历史在操作前打包备份，不进
新仓库。

### 对外版本与门禁

fork 的 CI（`.github/workflows/main.yml`：Tongsuo 8.5.0、Go 1.27.5、golangci-lint v2）
作为发布门禁，门禁全绿后打新 tag。远端旧的 `v1.0.0` 指向模块路径仍是上游名字的提交，
建议删除。

### 路径引用

`script/lib.sh` 的 `fork_dir()` 改为仓库根。`script/go.just` 的 `test` 与 `check`
配方在根目录执行 `gofmt` 时不能再用 `gofmt -l .`，它会扫到 `download/` 与 `build/`，
改为按 `go list` 给出的包目录检查。外层 `.gitignore` 去掉 `/sdk/tongsuo-go-sdk/`，
与 fork 的 `.gitignore` 合并后补上 `build`、`download/`。
`sdk_dir()` 与 `cert_root()` 改为指向 `examples/tongsuo-go`。

## 取舍

- 落点选「SDK 源码放工作区根目录」。被否的选项：SDK 作为同级项目
  `/home/debi/IdeaProjects/tongsuo-go-sdk`（发布仓库最干净，但工作区与 SDK 分成两个
  仓库）；SDK 作为 submodule 留在 `sdk/`（外层能锁版本，但操作繁琐）。
- 其余文件与 SDK 同仓库。后果是发布出去的 module zip 会带上 `script/`、`docs/`、
  `justfile` 这些文件；它们不影响编译，体积很小。
- `go` 指令保持 1.27.5。后果是消费方必须使用 Go 1.27.5 及以上（bk-cmdb 现在是
  1.25.0）。
- 根目录只处理 `utils/`，`pem.go`、`http.go` 等导出的文件不动。

## 风险

- 两个 git 仓库合并属于不可逆操作。实施前两个仓库都要打包备份，并把 fork 的 28 个
  本地提交推到远端或另存分支。
- CI 门禁里 macOS 与 Windows 两个 job 改成 Tongsuo 8.5.0 之后没有跑过，门禁在它们
  变绿之前会卡住发布。
- 根目录的 `test/` 已被 SDK 的证书夹具占用，其他文件不能再往 `test/` 下放。

## 已确认

1. 对外版本用新 tag `v1.1.0`。远端旧的 `v1.0.0` 是否删除尚未确认。
2. `internal` 拆成 `future` 与 `errgroup` 两个包。
3. 历史合并以 fork 历史为根，外层历史打包备份。
4. `docs/` 入库；`sdk/.golangci.yml` 与根目录那份一致，已删除。
5. 示例模块放 `examples/tongsuo-go`；三份验证文档归入 `docs/guides` 与
   `docs/archive`；`mv.sh` 移入 `script/`。

## 验收

- 外部模块执行 `go get github.com/elizabevil/tongsuo-go-sdk@v1.1.0` 能解析并编译。
- 根目录执行 `just tongsuo-build 8.5 glibc dynamic amd64`、`just check 8.5 glibc dynamic amd64`、
  `just test 8.5 glibc dynamic amd64` 可用。
- CI 全绿后才打 tag。
