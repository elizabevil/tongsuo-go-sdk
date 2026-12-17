# 测试体系建设任务计划（候选方案，待审核）

> 状态：历史（原文：待审核，不含实施）
> 关联：[ARC-001-tongsuo-go-sdk-compat.md](ARC-001-tongsuo-go-sdk-compat.md)

---

## 1. 现状基线（8.4，串行 `-parallel 1`）

| 包 | 覆盖率 |
|---|---|
| `tongsuo-go-sdk`（根） | 52.6% |
| `crypto` | 46.2% |
| `crypto/sm3` | **8.1%** |
| `crypto/sm4` | 79.0% |
| `crypto/sm2` | 78.1% |
| `crypto/md5` / `sha1` / `sha256` | 67.6% / 71.9% / 71.9% |

测试函数 81 个，导出 API 约 362 个。

## 2. 已知问题清单

| # | 问题 | 证据 | 影响 |
|---|---|---|---|
| B1 | **错误队列跨线程**（C6 根因） | 见 §3.1 | 并发下报错错乱、空错误串；也可能是真实并发 bug |
| B2 | fork CI / README 仍指向 8.3 | `.github/workflows/main.yml` 4 处、`README.md:25` | CI 必挂；与 3.x-only 定位矛盾 |
| B3 | **curl 补丁从未应用** | 配方写成 `git apply --check \|\| git apply`，check 成功时反而不 apply；`download/curl` 源码无改动 | `--tlcp` 不存在，互通测试无法做 |
| B4 | **curl 运行时链系统 OpenSSL** | `ldd` 显示 `/lib/x86_64-linux-gnu/libssl.so.3`；configure 用了 Tongsuo 前缀但缺 rpath | 互通测试用的是系统 TLS，结论无效 |
| B5 | `PopError()` 常返回空串 | `failed to sign certificate: error string:` | 排障困难 |
| B6 | 无互通测试 | 只有 SDK↔SDK | 协议细节无验证 |
| B7 | 无负向/无 `-race`/无泄漏检查 | — | 边界与资源问题不可见 |

---

## 3. 调研证据

### 3.1 错误队列不是线程安全的（B1）

`ERR_get_error()` 的语义是「取**当前线程**错误队列里最早的一条」：

> `ERR_get_error()` returns the earliest error code from the thread's error queue and removes the entry.

来源：[OpenSSL ERR_get_error 文档](https://docs.openssl.org/3.3/man3/ERR_get_error/)

而 cgo 调用从系统栈返回 goroutine 栈时**可能被调度到别的线程**，所以 Go 侧 `ERR_get_error` 可能取到别的 goroutine 的错误，或取不到——这正是我们看到的「空错误串」和并发下随机失败。

同源问题在 `golang-fips/openssl` 有专门 issue，给出了两种修法：

> - Calling `runtime.LockOSThread` and `defer runtime.UnlockOSThread` before every cgo call …
> - Replacing all OpenSSL cgo calls for a custom C wrapper function that calls the OpenSSL C function and also `ERR_get_error` if that fails. Note that this will work because a goroutine can't be rescheduled while in the system stack.

来源：[golang-fips/openssl#231 Error handling is not thread-safe](https://github.com/golang-fips/openssl/issues/231)

### 3.2 TLCP 互通测试的官方姿势

Tongsuo 官方文档（[国密 TLCP 使用手册](https://www.tongsuo.net/docs/features/TLCP/)）与我们在 8.3 上的实测一致：

- 服务端双证书：签名证书（只签名）+ 加密证书（只做密钥交换）
- 互通验证用 `openssl s_server -ntls` / `curl --tlcp`
- 套件形如 `ECC-SM2-SM4-CBC-SM3`、`ECDHE-SM2-SM4-CBC-SM3`

其他项目的实践参考：[yalantinglibs 国密 SSL 支持](https://github.com/alibaba/yalantinglibs/blob/54f9c0642386e7860e8e11ada698c484dc562d7d/website/docs/zh/coro_http/ntls_support.md)（同样依赖双证书 + NTLS 上下文）。

---

## 4. 候选方案（需你选择）

### 4.1 修 B1（错误队列）

| 方案 | 做法 | 成本 | 风险 | 评价 |
|---|---|---|---|---|
| **A（推荐）** | 每个 cgo 调用包一层 C 函数，失败时在**同一次 C 调用内**取 `ERR_get_error` 并返回错误码 | 中（要包 API 面） | 低，无性能损失 | 与 golang-fips 倾向一致 |
| B | 每次 cgo 调用 `runtime.LockOSThread` / `UnlockOSThread` | 低（改调用点） | 中，性能下降；goroutine 与 OS 线程绑定有副作用 | 快速止血可用 |
| C | 只让测试串行，不改代码 | 0 | 高，问题仍在线上 | 只作为过渡 |

> 建议：**A 作为最终方案，B 作为过渡**；两者都要有并发压测证明「串行/并行结果一致」。

### 4.2 测试放在哪一层

| 方案 | 做法 | 优点 | 缺点 |
|---|---|---|---|
| **A（推荐）** | fork 内建「单元 + 互通」测试；本仓库只做编排（`just test`） | 测试随 SDK 走，上游可复用 | 需要把 openssl/curl 路径通过环境变量注入 |
| B | 全部测试放本仓库 `sdk/tongsuo-go` | 集中 | fork 自身无回归保护，换使用者就丢 |

### 4.3 curl 构建（B3/B4）

| 方案 | 做法 |
|---|---|
| **A（推荐）** | 修 `git apply --check && git apply` 的取反逻辑；dynamic 加 `-Wl,-rpath,$PREFIX/lib`；static 强制 `-all-static` 并校验 `ldd` |
| B | 放弃自建 curl，用系统 curl + Tongsuo 动态库 `LD_LIBRARY_PATH` | 受系统 curl 是否支持 `--tlcp` 限制 |

### 4.4 覆盖率目标

| 方案 | 目标 |
|---|---|
| A | 根 60% / crypto 60% / sm3 80% |
| **B（推荐）** | 根 65% / crypto 65% / 所有 `crypto/*` ≥ 80%，只对**导出 API** 计 |

---

## 5. 任务清单

### P0 · 让「现状自洽」（约 0.5 天）

| ID | 任务 | 验收 |
|---|---|---|
| P0-1 | 更新 fork CI：8.4/8.5 矩阵、`-parallel 1`、去掉 8.3 job | CI 配置可解析；本地 `act`/语法检查通过 |
| P0-2 | fork README 改 3.x-only，注明 8.3 用上游 | 文档无 8.3 安装步骤 |
| P0-3 | 加「8.3 编译必须失败」的断言 | 用 8.3 头文件编译，期望命中 `#error` 文案 |

### P1 · 互通与负向（约 1.5 天）

| ID | 任务 | 验收 |
|---|---|---|
| P1-1 | 修 curl 补丁与 rpath（B3/B4） | `curl --help all` 含 `tlcp`；`ldd` 指向本前缀 |
| P1-2 | `just interop`：SDK server ↔ `curl --tlcp` | HTTP 200，套件 `ECC-SM2-SM4-CBC-SM3` |
| P1-3 | `just interop`：SDK client ↔ `openssl s_server -ntls` | 握手成功，协议 `NTLSv1.1` |
| P1-4 | 负向用例：坏 CA / 过期证书 / 错误套件 / 明文误入 | 每项返回预期错误，不是 panic/挂起 |

### P2 · 覆盖率与算法向量（约 2 天）

| ID | 任务 | 验收 |
|---|---|---|
| P2-1 | 补 `crypto/sm3`、`crypto` 未覆盖 API（DH/HMAC/SNI/ALPN/tickets/session） | 达到 §4.4 目标 |
| P2-2 | 算法向量表：SM2 签/验/加解密、SM3、SM4 四模式、HMAC-SM3 | 与 OpenSSL CLI 输出逐字节一致 |
| P2-3 | `-race` 全量跑 | 无数据竞争报告 |

### P3 · 根因与长期（约 2 天）

| ID | 任务 | 验收 |
|---|---|---|
| P3-1 | 按 §4.1 方案 A 改造错误处理 | 并发压测 100 轮，错误信息与串行一致 |
| P3-2 | 长连接泄漏检查（句柄/RSS 曲线） | 1000 次握手后无持续增长 |
| P3-3 | 把 `just test` 固化为提交前检查 | 一条命令覆盖 L0–L4 |

---

## 6. 需要你审核的决策点

1. **B1 修法**：A（C 包装取错误，推荐）/ B（LockOSThread 过渡）/ C（只串行）
2. **测试归属**：fork 内建（推荐）/ 全部放本仓库
3. **curl 是否继续自建**：修配方（推荐）/ 改用系统 curl
4. **覆盖率目标**：65%/80%（推荐）还是更低
5. **CI 平台**：GitHub Actions 是否可用（fork 在你自己账号下）

## 7. 风险

- 互通测试依赖 `openssl` / `curl` 二进制，CI 需要先构建 Tongsuo；
- 方案 A 需要包装较多 cgo 调用点，改动面大，建议分模块（crypto → ssl → ctx）逐步替换；
- 8.4（3.0.3）与 8.5（3.5.4）行为差异可能让某些用例只在单侧通过，需双版本分别记录，不取交集。

---

## 8. 执行进展（2026-12-02）

### 已完成

| 项 | 结果 |
|---|---|
| B1 错误捕获（方案 A） | 全部 cgo 调用改为同调用内捕获（`crypto.ErrBuf` + `*_e` 包装器） |
| `LockOSThread` 过渡方案 | 全部移除 |
| 错误队列并发缺陷 | `SSL_get_error` 在包装器内先于取文本调用，避免分类被破坏 |
| C6 并行 flaky | 根因是 `BIO_new_mem_buf` 持有 Go 内存但 BIO 生命周期更长，补 `runtime.KeepAlive`；默认并发 3/3 通过，`-race` 干净 |
| 互通 | 五方向通过：TLCP（`curl --tlcp` → SDK、`openssl s_client` → SDK、SDK → `openssl s_server`，NTLSv1.1）+ 标准 TLS（`curl` → SDK `-mode tls`、SDK `-mode tls` → `openssl s_server`，TLSv1.3） |

**NTLS 互通关键参数**：`s_client` / `s_server` 必须同时传 `-ntls` 和 `-enable_ntls`；
只传 `-ntls` 会在 `statem.c:410` 报 `internal error`（版本未初始化）。

### 已知问题（未解决）

**8.4/8.5（3.x）静态 musl 下 fork 测试段错误**

> 注意：8.3（1.1.1）的 musl 静态链路是正常的，`just check 8.3 static` 可通过
> （构建、curl、NTLS 冒烟）；崩溃只出现在 3.x 的 musl 静态 SDK 测试中。

- 现象：`go test ./...` 在 `static` 下稳定 SIGSEGV，单测单独跑可通过
- 崩溃点：`_Cfunc_X_SSL_read_e` 内，`SSL_read` 访问 `addr=0x0`
- 已排除：
  - 与本次错误处理重构无关——在 `d9fd251`（重构前）同样复现
  - 与线程数无关——`GOMAXPROCS=1` 同样崩溃
  - `__thread` 在 musl 静态 cgo 下工作正常（最小用例通过）
- 当前判断：更像 SDK/测试中的 use-after-free，被 musl 分配器的 `munmap` 行为暴露；
  glibc 动态链接下不崩，但可能仍有隐患
- 已拿到 C 侧栈（frame-pointer 走栈）：
  `SSL_write → ssl3_write_bytes → ossl_statem_connect → state_machine → ERR_clear_error → err_clear → free`
  崩溃指令落在 musl malloc 的 `get_meta`（`a_crash()`），即 OpenSSL 错误队列释放时堆已损坏
- 4.4/8.5 静态都复现；glibc 动态 + ASAN 插桩的 OpenSSL 跑同一用例**无任何报告**
- 已排除：`__thread`、`pthread_setspecific` 在 musl 静态 cgo 下均正常（最小用例）
- 顺带修复 `X_format_errors` 的截断越界（snprintf 返回值累加导致 `n-used` 回绕），
  但该修复不改变崩溃
- 现状策略：`static`（musl）保留，仅跑案例；新增 **`static-glibc`** 档位用于完整测试
  - `just sdk 8.4 static-glibc` / `just interop 8.4 static-glibc` 均通过（8.4、8.5）
  - `just build <v> static-glibc` 安装前缀为 `build/<vdir>/tongsuo-static-<arch>`，curl 产物为 `curl-build-static-<arch>`
- 用 glibc 静态（`cc ./config no-shared` + `-static`）复跑同一用例：**通过**
  → 问题不是「静态链接」本身，而是 **musl 静态** 特有
- 关掉错误捕获（`X_format_errors` 直接返回）仍崩 → 与 B1 重构无关
- gdb 下崩溃时 `free()` 的指针不在 `[stack]` 映射，属 musl 检测到 **malloc chunk 头损坏**
  （glibc 同场景不报，说明两者分配器健壮性不同）
- cgo 线程由 `_cgo_try_pthread_create` 创建；`threadentry` 里的 `free` 是 Go 正常路径
  （ThreadStart 本身由 malloc 分配），不是崩溃源
- 下一步（需要工具）：musl 目标的 ASAN/valgrind，或静态链路改用 glibc 静态

---

## 9. musl 静态：两个维度的排查（已定位并修复）

> 面向不熟悉 C/OpenSSL 的同事：看 [MUSL-STATIC-EXPLAINED.md](MUSL-STATIC-EXPLAINED.md)，
> 里面有名词解释、排查过程和根因图解。

必须区分两个维度，二者都要支持：

| 维度 | 含义 | 8.3 | 8.4 | 8.5 |
|---|---|---|---|---|
| **A** | Tongsuo 的 musl 静态库/二进制能否构建 | ✅ | ✅ | ✅ |
| **B1** | Go SDK 用 musl 静态能否编译/链接 | —（fork 3.x-only） | ✅ | ✅ |
| **B2** | SDK musl 静态基本运行（互通） | — | ✅ | 待补 |
| **B3** | SDK musl 静态高并发测试 | — | ❌ | ❌ |

- A 的口径：`just check <v> static`（构建 + curl + NTLS 冒烟）
- B2 的口径：`just interop <v> static`
- B3 的口径：`just sdk <v> static` 里的 fork 测试

### 实验

| 编号 | 做法 | 判定 |
|---|---|---|
| E1 | musl 静态 `openssl s_server` + N 并发 `s_client` 压力 | 崩 → A 的运行时问题；不崩 → Go 层 |
| E2 | 最小 cgo 程序（不经过 SDK）直接调 OpenSSL，多线程握手 | 崩 → Go+cgo+musl 运行时 |
| E3 | 缩小 `LotsOfConns` 参数（clients 1/2/10/50，loops 1/10） | 找触发阈值 |
| E4 | 8.4 musl 构建配置二分（去掉 `-static`、`no-asm`、`-O0`、`no-threads`） | 找 3.x 特有配置项 |
| E5 | musl 静态下按用例二分（`TestNTLS`/`TestSM2`/`TestOpenSSLSimple`） | 判断是否 RSA/AES128-SHA 特有 |

### 处置

- A 崩 → 先看 E4 是否命中构建配置；是则改配方，否则记录上游限制
- 仅 E2 崩 → B3 由 `static-glibc` 承担，musl 保留 A/B1/B2
- 仅 E3 崩 → 修 SDK/测试，恢复 musl 的 fork 测试

### 根因与修复

**根因**：OpenSSL 的 `Configure` 有一条规则——LDFLAGS 中出现 `-static` 时
自动 `disable('static','pic','threads')`（`Configure:1472`）。我们的静态配方
把 `-static` 传给了 Configure，导致静态库是 **threads_none.o**：没有锁，
并发下堆损坏，musl 的 `free` 检测到后崩溃。与 Go、SDK、3.x 版本都无关，
8.3 同样受影响。

**修复**：Configure 不再接收 `-static`（保留 threads），静态链接改在
`make build_programs LDFLAGS=-static` 阶段完成。

**验证**：

- 纯 C 并发 `SSL_CTX_new`：N=10/50 通过（修复前 N=10 必崩）
- 纯 C 并发握手（pthread）：通过
- Go SDK musl 静态 fork 全套测试：8/8 包通过（修复前 SIGSEGV）
- glibc 静态、动态不受影响

### 执行状态

- [x] E0 基线
- [x] E1 C-only 压力（单线程 server 未复现，说明需多线程）
- [x] E2 最小 cgo（复现，且与 SDK 无关）
- [x] E3 SDK 缩参（clients≥10 触发）
- [x] E4 构建配置（命中：`-static` → 自动关线程）
- [x] E5 用例二分（无需继续，根因已定位）
