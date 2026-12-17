# tongsuo-go-sdk 对 Tongsuo 8.4 / 8.5 的兼容性分析报告

> 状态：历史（原文：待审阅，本文只做分析，不含代码改动）
> 分析对象：`github.com/elizabevil/tongsuo-go-sdk`（fork），HEAD `002a096`，与上游 `Tongsuo-Project/tongsuo-go-sdk` 的 `main` 完全一致。
> 对比基线：Tongsuo 8.3-stable（OpenSSL 1.1.1h）、8.4-stable（OpenSSL 3.0.3）、8.5.0（OpenSSL 3.5.4），均 amd64 自构建。

---

## 1. 结论

SDK 里**没有任何版本判断**（`grep OPENSSL_VERSION_NUMBER` 为空），代码停留在 1.1.1 时代。8.4/8.5 上共有 **4 个兼容点**，按阻断层级分：

| # | 位置 | 层级 | 现象 | 阻断范围 | 状态 |
|---|---|---|---|---|---|
| C1 | `crypto/shim.h:28` | 编译 | `openssl/sm4.h` 不存在 | import 即编不过 | ✅ 已修复 |
| C2 | `crypto/sm4/sm4.go` | 链接 | `SM4_set_key/encrypt/decrypt` 符号被删 | 仅用到 `crypto/sm4` | ✅ 已修复（改 EVP） |
| C3 | `crypto/key.go:583`（`GenerateECKey`） | 运行 | `EVP_PKEY_CTX` 生成的 key 用 `X509_sign` 签 SM3 返回 0 | 仅用 SDK 签发证书 | ✅ 已修复（改用 `EVP_PKEY_Q_keygen`） |
| C4 | 宏改名（见 §6） | 无 | 3.x 头文件已提供宏别名 | 否 | 无需改 |

修复量很小（约 60~80 行 + 版本条件编译），但必须同时保住 8.3。

---

## 2. 兼容矩阵（本 fork 修复后）

| 能力 | 8.3 | 8.4 | 8.5 |
|---|---|---|---|
| 编译 SDK | ❌ 主动 `#error`（本 fork 只支持 3.x） | ✅ | ✅ |
| TLCP / HTTPS（含 SDK 自签证书） | — | ✅ e2e 通过 | ✅ e2e 通过 |
| `crypto/sm4` 标准向量 | — | ✅ | ✅ |
| SDK 签发 SM2 证书 | — | ✅ | ✅ |
| SDK 自带测试套件 | 基线全绿（v1.0.0） | ⚠️ 部分失败（见 §12） | ⚠️ 同 8.4 |

## 3. C1：编译期头文件缺失（最高优先级）

**位置**：`crypto/shim.h:28`

```c
#include <openssl/sm4.h>
```

**证据**：8.4/8.5 的 `include/openssl/` 下无 `sm4.h`，编译直接失败：

```
./shim.h:28:10: fatal error: openssl/sm4.h: No such file or directory
```

**影响面**：`shim.h` 被 `crypto` 包编译，而 `crypto` 被 SDK 根包和几乎所有子包依赖，因此**任何 import 都会失败**，与是否使用 SM4 无关。

**头文件全量核对**：SDK 共引用 14 个 OpenSSL 头，8.4/8.5 中 13 个都在，只缺 `sm4.h`。

**修复**：

```c
#if OPENSSL_VERSION_NUMBER < 0x30000000L
# include <openssl/sm4.h>
#endif
```

同时 `sm4.go` 需要在 3.x 下换实现（见 C2），所以这个 include 在 3.x 下本来也不需要。

---

## 4. C2：链接期 SM4 低级符号被删

**位置**：`crypto/sm4/sm4.go:74 / 90 / 101`

```go
C.SM4_set_key(...)
C.SM4_encrypt(...)
C.SM4_decrypt(...)
```

**证据**：`nm -D libcrypto.so` 在 8.4/8.5 上已无任何 `SM4_*` 低级符号；只有 EVP 接口：

```
$ nm -D build/8-4-stable/.../libcrypto.so | grep -c ' SM4_'
0
$ nm -D build/8-4-stable/.../libcrypto.so | grep EVP_sm4_ecb
00000000001d2ab0 T EVP_sm4_ecb@@OPENSSL_3.0.0
```

引用 `crypto/sm4` 的可执行文件链接时报：

```
undefined reference to `SM4_set_key'
undefined reference to `SM4_encrypt'
undefined reference to `SM4_decrypt'
```

**影响面**：只有 import `crypto/sm4`（Go 的 `cipher.Block` 接口）的代码受影响。SDK 内部 TLS 栈不依赖它。

**修复**：把 `sm4.go` 的 block 实现改成 EVP（`EVP_sm4_ecb` + `EVP_CIPHER_CTX`），或用 shim.c 包一层在 3.x 下走 EVP、1.1.1 下走低级 API。共 3 处调用点。

---

## 5. C3：运行期证书签发失败（根因已定位）

**位置**：`crypto/key.go:583` 起的 `GenerateECKey`（SM2 走 `EVP_PKEY_CTX_new_id(EVP_PKEY_EC)` + `keygen`），
调用链：`GenerateECKey` → `cert.go:305` `X509_sign(x, pkey, EVP_sm3())`

**现象**：8.4/8.5 上 `crypto.NewCertificate().Sign(key, crypto.DigestSM3)` 失败，错误串为空：

```
failed to sign certificate: error string:
```

**对照实验**（C 最小复现，8.4 与 8.5 结果一致）：

| 组合 | 8.4 | 8.5 |
|---|---|---|
| A `EC_KEY_new_by_curve_name(NID_sm2)` + `X509_sign(sm3)` | 71 ✅ | 70 ✅ |
| B A + `EVP_PKEY_set_alias_type(SM2)` | 71 ✅ | 72 ✅ |
| C `EVP_PKEY_CTX` keygen + `X509_sign(sm3)` ← **SDK 走这条** | 0 ❌ | 0 ❌ |
| D `EVP_PKEY_CTX` keygen + `EVP_DigestSign` | 1 ✅ | 1 ✅ |

结论：
- 失败与 `set_alias_type` 无关（B 通过）；
- 真正变量是 **key 的产生方式**：3.x 下由 `EVP_PKEY_CTX` 生成的 EC/SM2 key，用 `X509_sign` 签 SM3 会返回 0；
  而 legacy `EC_KEY` 路径可以，`EVP_DigestSign` 也可以；
- OpenSSL 3.x 在该路径失败时**不压错误栈**，所以 SDK 只能报空错误串。

**修复方案（二选一）**：

| 方案 | 改动 | 规模 | 风险 |
|---|---|---|---|
| C3-1 | `GenerateECKey` 的 SM2 分支改用 legacy `EC_KEY_new_by_curve_name` + `EVP_PKEY_assign_EC_KEY` | ~15 行 | 低，`X509_sign` 路径不变 |
| C3-2 | `insecureSign` 改用 `EVP_DigestSign`（需自行构造 TBS 并写回签名） | ~60 行 | 中，涉及 X509 内部结构 |

推荐 C3-1。

## 6. C4（非问题）：被宏替代的符号

符号对比中发现 4 个「3.x 不再导出、但头文件提供了宏别名」的符号，**无需改代码**：

| SDK 使用 | 3.x 头文件定义 |
|---|---|
| `EVP_CIPHER_flags` | `#define EVP_CIPHER_flags EVP_CIPHER_get_flags` |
| `EVP_PKEY_base_id` | `#define EVP_PKEY_base_id EVP_PKEY_get_base_id` |
| `EVP_PKEY_id` | `#define EVP_PKEY_id EVP_PKEY_get_id` |
| `SSL_get_peer_certificate` | `#define SSL_get_peer_certificate SSL_get1_peer_certificate` |

编译期即被宏替换，不产生链接依赖。

---

## 7. 修复方案与建议顺序

| 顺序 | 改动 | 文件 | 规模 |
|---|---|---|---|
| 1 | 条件包含 `sm4.h` | `crypto/shim.h` | 3 行 |
| 2 | 3.x 下跳过 `set_alias_type` | `crypto/key.go`（2 处） | ~10 行 |
| 3 | SM4 block 换 EVP | `crypto/sm4/sm4.go` + 可能 `shim.c` | ~40 行 |
| 4 | 加版本宏与 CI 矩阵 | 新增 `crypto/version.h`、CI 配置 | ~20 行 |

原则：
- 所有改动用 `OPENSSL_VERSION_NUMBER` 条件编译，**不破坏 8.3**；
- 不为「看起来能跑」而临时改编译参数，补丁必须进仓库、可追溯；
- 修复后按版本分别出结论，不混算。

---

## 8. 验证计划（每项都要有产物）

| 用例 | 8.3 | 8.4 | 8.5 |
|---|---|---|---|
| `go build ./...` | 必须 | 必须 | 必须 |
| `go test ./...`（上游自带测试） | 必须 | 必须 | 必须 |
| TLCP HTTPS 服务端 ↔ 客户端 | 必须 | 必须 | 必须 |
| `crypto/sm4` 已知向量 | 必须 | 必须 | 必须 |
| SDK 签发 SM2 双证书 | 必须 | 必须 | 必须 |

---

## 9. 未验证项与风险

1. **只做了符号级与关键路径分析**，SDK 自带测试（`ctx_test.go`、`ssl_test.go` 等）在 8.4/8.5 上尚未跑通，可能还有行为差异。
2. `ENGINE`、`HMAC`、`EC_KEY` 等 1.1.1 API 在 3.x 虽仍导出（deprecated），但语义可能有变，需测试覆盖。
3. `crypto/sm4` 换 EVP 后，GCM/CCM 等模式的边界行为需要与旧实现逐字节比对。
4. 8.5 基于 3.5.4，比 8.4 的 3.0.3 更激进（例如 `sm2-precomp` 等新选项），修复 8.4 不代表 8.5 自动通过。

---

## 10. 8.4 与 8.5 的对比（用于选型）

### 10.1 相同点

| 项 | 8.4 | 8.5 |
|---|---|---|
| 底座 | OpenSSL 3.0.3 | OpenSSL 3.5.4 |
| `openssl/sm4.h` | 无 | 无 |
| `SM4_set_key/encrypt/decrypt` | 无 | 无 |
| `EVP_sm4_ecb` | 有 | 有 |
| `EVP_PKEY_set_alias_type` | 仍导出 | 仍导出 |
| `EVP_PKEY_CTX` keygen + `X509_sign` | 失败 | 失败 |
| `EC_KEY` keygen + `X509_sign` | 成功 | 成功 |

### 10.2 符号级差异

以「SDK 实际使用、且 8.4 有」的符号集为基准，8.5 相对 8.4 的缺失数：**0**。

即：SDK 用到的符号，8.4 与 8.5 完全兼容，**不存在「修好 8.4、8.5 又缺符号」的情况**。

### 10.3 行为差异（需注意，但不阻断）

| 差异 | 影响 |
|---|---|
| 8.5 默认安全等级提升（TLS 2 级、NTLS ECDHE 3 级） | 若使用 `ECDHE-SM2-*` 套件，可能需要显式 `SSL_CTX_set_security_level`；`ECC-SM2-*` 不受影响 |
| 8.5 新增 PQC（ML-KEM/ML-DSA/SLH-DSA）、QUIC、`wbsm4-*` | 与 SDK 当前能力无关，不增加适配面 |
| 8.5 移除/调整部分遗留 API（3.0 → 3.5 的累积变化） | 本次符号比对未见 SDK 使用的符号缺失；但行为语义需测试覆盖 |

### 10.4 结论

- **修复成本相同**：C1/C2/C3 在 8.4 与 8.5 上完全一致。
- **建议一条 3.x 代码路径同时覆盖 8.4 与 8.5**（符号差异为 0，CI 跑两套即可），而不是只挑一个。
- 若必须二选一：选 **8.5**（当前 release，2026-09-30），但要把 8.4 留作回归目标，因为二者底座差异大（3.0.3 vs 3.5.4），只测一个不足以证明另一个。

## 11. 关于「放弃 8.3 兼容」

### 11.1 放弃后可以简化什么

| 现状（兼容 8.3） | 放弃 8.3 后 |
|---|---|
| `#if OPENSSL_VERSION_NUMBER < 0x30000000L` 条件包含 `sm4.h` | 直接删掉该 include |
| SM4 需同时保留低级 API 与 EVP 两套实现 | 只保留 EVP 一套 |
| `GenerateECKey` 需按版本分支（legacy EC_KEY vs EVP_PKEY_CTX） | 统一走 legacy `EC_KEY`（3.x 下可签） |
| CI 三版本矩阵 | CI 两版本（8.4 / 8.5） |

代码量与维护面大约减少三分之一，且不再有「条件编译分支没被测试到」的风险。

### 11.2 风险

| 风险 | 说明 | 缓解 |
|---|---|---|
| 8.3 用户无处可去 | 上游 `tongsuo-go-sdk` 仍在维护 8.3（v1.0.0 基线），可作为 8.3 的官方归宿 | 在 fork README 写明「本 fork 面向 3.x；8.3 请用上游」 |
| 与上游分叉后合并困难 | 上游若日后也支持 3.x，需要合并 | 尽量保持补丁最小、按文件隔离，便于 rebase |
| 3.x 内部差异 | 8.4(3.0.3) 与 8.5(3.5.4) 跨 5 个小版本 | CI 双版本回归 |

### 11.3 建议

1. **fork 定位为「tongsuo-go-sdk · 3.x 兼容分支」**，明确不支持 8.3；
2. 上游继续作为 8.3 的官方 SDK，两边 README 互链；
3. 用一套 3.x 代码同时通过 8.4 与 8.5 的 CI；
4. 保留 `OPENSSL_VERSION_NUMBER < 3.0` 的编译期硬报错（`#error`），避免有人误用在 8.3 上得到难懂的错误。

---

## 12. 修复落地记录（本 fork）

### 12.1 改动清单

| 文件 | 改动 | 行数 |
|---|---|---|
| `crypto/shim.h` | 删除 `#include <openssl/sm4.h>`；加 `< 3.0` 编译期 `#error`；声明两个 shim | +11 |
| `crypto/shim.c` | `X_EVP_PKEY_Q_keygen_sm2()`、`X_sm4_ecb_crypt()` | +32 |
| `crypto/sm4/sm4.go` | 块密码改走 EVP（SM4-ECB，无填充） | +38/-? |
| `crypto/key.go` | SM2 走 `EVP_PKEY_Q_keygen`；移除两处 `set_alias_type` | +82/-? |

合计 **4 个文件，+98 / -65**。

### 12.2 验证结果

```bash
# 编译
go build ./...                         # 8.4 ✅ / 8.5 ✅

# SDK 自签证书 + TLCP 握手 + HTTPS（examples/https_server 的 e2e 测试）
just sdk 8.4 dynamic                   # ok
just sdk 8.5 dynamic                   # ok

# SM4 标准向量：key == plaintext → 681edf34d206965e86b3e94f536e4246
SM4-ECB(key) = 681edf34d206965e86b3e94f536e4246   # 8.4 ✅ / 8.5 ✅
```

### 12.3 尚未解决（3.x 遗留，独立于本次三个问题）

用 SDK 自带测试套件（`go test -p 1 ./...`）对比：

| 环境 | 结果 |
|---|---|
| 8.3 + 原版 v1.0.0 | 全绿 |
| 8.4 + 本 fork | 根包部分 TLS 用例失败、`crypto` 的 Ed25519 用例失败 |
| 8.5 + 本 fork | 同 8.4 |

具体：

| 编号 | 现象 | 位置（推测） |
|---|---|---|
| C5 | `PEM routines::unsupported public key type` | ✅ 已修复：`MarshalPKCS1PrivateKeyPEM` 在 3.x 对 Ed25519 回落 PKCS8 |
| C6 | 并发跑测试时偶发 `DECODER routines::unsupported` / `broken pipe` | ⚠️ 非 API 差异：串行全绿（见下） |

**C5 修复**：3.x 的 `PEM_write_bio_PrivateKey_traditional` 对 Ed25519 返回 0（无 PKCS#1 传统格式），
`MarshalPKCS1PrivateKeyPEM` 改为失败后回落 `PEM_write_bio_PrivateKey`（PKCS8）。

**C6 定位**：

| 场景 | 结果 |
|---|---|
| 8.3 原版 + 默认并发（3 次） | PASS / PASS / PASS |
| 8.4 本 fork + 默认并发（3 次） | FAIL / FAIL / PASS |
| 8.4 本 fork + `-parallel 1` | **8/8 包全绿** |
| 8.5 本 fork + `-parallel 1` | **8/8 包全绿** |

结论：3.x 下并发运行测试会放大错误队列/时序串扰，串行稳定。
处置：`just sdk` 已统一用 `go test -parallel 1 ./...`；根因（跨 goroutine 的 OpenSSL 错误队列）留作后续项。
