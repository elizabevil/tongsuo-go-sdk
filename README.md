# Tongsuo-Go-SDK

Tongsuo-Go-SDK uses Tongsuo to provide cryptographic primitives and secure transport protocols for
golang applications.

## Features

- Hash algorithms: SM3, MD5, SHA1, SHA256
- Symmetric algorithms: SM4
- SM2 keygen, encryption and decryption
- Digital signature algorithm: SM2withSM3
- Message Authentication Code: HMAC
- Support issuing SM2 certificate
- Secure transport protocols: TLCP, TLSv1.0/1.1/1.2/1.3

## Installation

tongsuo-go-sdk is based on Tongsuo, so we must install Tongsuo firstly.
This fork targets Tongsuo 8.4 and 8.5 (OpenSSL 3.x); both versions are covered by CI.
Tongsuo 8.3 can no longer build the SDK. At the protocol layer, peers built with
Tongsuo 8.3 (for example the 8.3-built curl) still interoperate with an SDK server
built against Tongsuo 8.5.0 over TLCP and TLS.
This module requires Go 1.26.0 or newer.
Build and install Tongsuo from source code is as follows:

```bash
git clone https://github.com/Tongsuo-Project/Tongsuo.git
cd Tongsuo

git checkout 8.5.0

./config --prefix=/opt/tongsuo --libdir=/opt/tongsuo/lib enable-ntls threads
make -j
make install
```

Then install tongsuo-go-sdk:

```bash
go get github.com/elizabevil/tongsuo-go-sdk/v2@v2.0.0
```

The v2 module path ends with `/v2`; the root package is imported as
`github.com/elizabevil/tongsuo-go-sdk/v2`.

### Run examples

On Linux:

```bash
TONGSUO_HOME=/opt/tongsuo
LD_LIBRARY_PATH=${TONGSUO_HOME}/lib CGO_CFLAGS="-I${TONGSUO_HOME}/include -Wno-deprecated-declarations" CGO_LDFLAGS="-L${TONGSUO_HOME}/lib" go run examples/sm4/main.go
```

On MacOS:

```bash
TONGSUO_HOME=/opt/tongsuo
DYLD_LIBRARY_PATH=${TONGSUO_HOME}/lib CGO_CFLAGS="-I${TONGSUO_HOME}/include -Wno-deprecated-declarations" CGO_LDFLAGS="-L${TONGSUO_HOME}/lib" go run examples/sm4/main.go
```

### Run tests

On Linux:

```bash
TONGSUO_HOME=/opt/tongsuo
LD_LIBRARY_PATH=${TONGSUO_HOME}/lib CGO_CFLAGS="-I${TONGSUO_HOME}/include -Wno-deprecated-declarations" CGO_LDFLAGS="-L${TONGSUO_HOME}/lib" go test ./...
```

On MacOS:

```bash
TONGSUO_HOME=/opt/tongsuo
DYLD_LIBRARY_PATH=${TONGSUO_HOME}/lib CGO_CFLAGS="-I${TONGSUO_HOME}/include -Wno-deprecated-declarations" CGO_LDFLAGS="-L${TONGSUO_HOME}/lib" go test ./...
```

The repository recipes build a Tongsuo prefix; `check` covers gofmt, `go fix`, vet
and build for both Go modules, and `lint` adds golangci-lint. The test, race,
coverage, benchmark, fuzz and smoke entry points are:

```bash
just check 8.5 musl static amd64
just lint 8.5 musl static amd64
just test 8.5 musl static amd64
just race 8.5 glibc dynamic amd64
just cover 8.5 musl static amd64
just bench 8.5 musl static amd64
just fuzz 8.5 musl static amd64 10s
```

CI runs the same tools directly on Linux and macOS. The fuzz smoke script,
`script/fuzz-smoke.sh`, runs `FuzzSplitPEM`, `FuzzSetSession`,
`FuzzLoadCertificateFromPEM`, and `FuzzLoadPrivateKeyFromPEM`; individual targets
can be run with `go test -run '^$' -fuzz=<name> -fuzztime=10s .` (root package)
or `./crypto` (loaders).

Cross-architecture runs (musl amd64/arm64, glibc arm64 via qemu) and the five-way
interop checks stay local recipes instead of GitHub CI jobs, because they depend
on locally installed cross toolchains and a built Tongsuo-patched curl.

## Repository layout

The repository root is the Go module `github.com/elizabevil/tongsuo-go-sdk/v2`.
The rest of the tree is test and verification code:

- `examples/` holds runnable examples, including the nested demo module
  `examples/tongsuo-go` with its own `justfile` and `testdata`.
- `test/` holds certificate fixtures used by the Go tests and the TLCP examples.
- `script/` and the root `justfile` hold the recipes that build Tongsuo, build
  curl, run the checks and run the tests; `docs/` holds design notes, guides
  and archived analyses.
