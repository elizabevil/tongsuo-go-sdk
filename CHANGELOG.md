## Version 2.0.0 (2026-12-17)

- Module path is now `github.com/elizabevil/tongsuo-go-sdk/v2` (the `/v2` suffix is
  required by Go modules for the new major version).
- Requires Go 1.26.0 or newer.
- Targets Tongsuo 8.4 and 8.5 (OpenSSL 3.x); Tongsuo 8.3 can no longer build the SDK.
  Protocol interop with 8.3-built peers is retained; an 8.3-built curl was verified
  against an 8.5.0 SDK server over both TLCP and standard TLS.
- OpenSSL errors are captured inside the cgo call that failed, so error messages are
  no longer empty under concurrency.
- The OpenSSL error queue is cleared before each wrapper call, so stale errors from
  another goroutine are not attached to a later failure.
- Reads no longer deadlock with Close when the peer closes the connection.
- `utils` moved to `internal/future` and `internal/errgroup`.
- `HMAC.Close` is safe to call more than once, and empty input is handled by the
  MD5/SM3 one-shot helpers, SM2 encrypt/decrypt, and zero-length HMAC keys.
- Tests cover the connection metadata API, error paths, concurrent connections and
  session export, boundary inputs, the examples module, benchmarks, and fuzz targets.
- CI runs `-race` and the tests for both Go modules, builds with Tongsuo 8.4/8.5
  on Linux and macOS, checks `go fix`, and runs the example smoke and fuzz checks.
  Cross-architecture runs and the five-way interop checks remain local `just`
  recipes.
- `just lint`, `just race`, `just cover`, `just fuzz`, and `just bench` mirror the
  CI entry points; the lint configuration defers exported comments and
  complexity limits for tests and runnable examples.

## Version 1.0.0 (2025-01-07)

Initial release based on Tongsuo 8.3-stable.

New Features:

- Support hash algorithms: SM3, MD5, SHA1, SHA256
- Support SM4 symmetric encryption algorithm, including CBC/ECB/CFB/OFB/CTR/GCM/CCM mode
- Support SM2 keygen, encryption and decryption
- Support SM2withSM3 digital signature algorithm
- Support HMAC
- Support issuing SM2 certificate
- Support secure transport protocols, including TLCP, TLSv1.0/1.1/1.2/1.3
