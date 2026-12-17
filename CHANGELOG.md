## Unreleased

Planned as v1.1.0.

- Module path is now `github.com/elizabevil/tongsuo-go-sdk`.
- Requires Tongsuo 8.4 or newer (OpenSSL 3.x); Tongsuo 8.3 is no longer supported.
- OpenSSL errors are captured inside the cgo call that failed, so error messages are
  no longer empty under concurrency.
- Reads no longer deadlock with Close when the peer closes the connection.
- `utils` moved to `internal/future` and `internal/errgroup`.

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
