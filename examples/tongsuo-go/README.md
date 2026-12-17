# tongsuo-go 案例

基于 [tongsuo-go-sdk](https://github.com/Tongsuo-Project/tongsuo-go-sdk) 的 **HTTPS over TLCP** 示例。

## 案例

| 目录 | 说明 |
|---|---|
| `examples/https_server` | TLCP 服务端：SM2 双证书 + `http.Server` |
| `examples/https_client` | TLCP 客户端：`ts.Dial` 后手写 HTTP/1.1 请求 |
| `examples/certgen` | 证书生成入口：国密双证书 + 普通 RSA 证书 |
| `examples/compare` | 对比：普通证书(TLS) vs 国密双证书(TLCP) |
| `internal/pki` | 生成 CA、签名/加密双证书（SM2）与普通证书（RSA） |
| `internal/tlcp` | 双证书 + NTLS 上下文的封装（Listen / Dial） |

服务端与普通 HTTPS 只差两点：用 `ts.NewCtxWithVersion(ts.NTLS)`，以及同时加载
**签名证书/私钥**与**加密证书/私钥**。之后 `ts.Listen` 返回的是 `net.Listener`，
可以直接交给 `http.Server`。

## 跑法

由仓库根目录的 justfile 统一驱动（自动设好 `CGO_*`、`TONGSUO_HOME`）：

```bash
just certs-generate      # 生成证书：国密用 Tongsuo 版 openssl，国际用系统 openssl
just test 8.5 musl static amd64               # check + go test（示例模块与仓库根）
just examples-build 8.5 musl static amd64      # 编译全部案例到 build/8-5-0/bin-amd64-musl/
just examples-demo 8.5 musl static amd64       # 普通 TLS vs 国密 TLCP 对比
just certs-generate-go 8.5 musl static amd64   # 改用 go-sdk 生成证书
```

`just examples-demo` 的输出：

```
场景                 协议           套件                             GET /
普通证书(TLS)          TLS 1.3      TLS_AES_128_GCM_SHA256         200 OK
国密双证书(TLCP)        NTLSv1.1     ECC-SM2-SM4-GCM-SM3            200 OK
```

`just examples-build` 会打印等价的单条 `go build` 命令，便于脱离 just 复现。

手工跑：

```bash
export TONGSUO_HOME=/path/to/tongsuo
export CGO_CFLAGS="-I$TONGSUO_HOME/include -Wno-deprecated-declarations"
export CGO_LDFLAGS="-L$TONGSUO_HOME/lib"
go test ./...
go run ./examples/https_server &          # 默认 127.0.0.1:8443，自动生成证书
go run ./examples/https_client
```

## 说明

- 证书由 `just certs-generate` 生成（`script/gen-certs.sh`）：
  **国密证书用 Tongsuo 版 openssl**（校验 version 含 `Tongsuo|BabaSSL`），
  **国际证书用系统 openssl**，产物在 `testdata/gm/` 与 `testdata/intl/`
- 8.4/8.5 上 go-sdk 的证书签发已修复（SM2 走 EVP_PKEY_Q_keygen），可用
  `just certs-generate-go 8.5 musl static amd64`；`just certs-generate` 是命令行方式
- 国密双证书：CA + `server_sign`（只签名）+ `server_enc`（只做密钥交换）
- 普通证书：RSA 自签，仅用于与 TLCP 做对比
- TLCP 要求服务端双证书：签名证书只做签名，加密证书只做密钥交换
- 客户端用自签 CA 校验服务端证书；示例里 `CN=localhost`，因此跳过主机名校验
