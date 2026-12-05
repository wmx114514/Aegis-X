# Changelog / 更新日志

All notable project changes are documented here. / 本文件记录项目的重要变更。

## [2.9] - Signed-envelope and recipient binding / 完整信封签名与接收方绑定

### Security changes / 安全改进
- ML-DSA-65 now signs the canonical header, ciphertext length, ciphertext, and GCM tag.
- The envelope carries a SHA-256 fingerprint of the recipient ML-KEM-768 and X25519 public keys; decryption checks it against the loaded recipient key pair.
- Protocol version, algorithm identifier, and HKDF context were advanced for the incompatible 2.9 envelope format.
- Replay prevention is still not implemented; this release does not claim replay protection.
- This release has not received an independent cryptographic audit or broad fuzz testing.

## [2.8] - Initial repository packaging / 初始仓库整理

### Added / 新增
- Bilingual README and platform guides for Windows, macOS, Linux, and Android.
- Security notes describing the experimental status and known limitations.
- Basic shell smoke test for key generation, encryption/decryption round trip, and tamper rejection.
- Git ignore rules for generated binaries, keys, and local test data.

### Changed / 修改
- Repository layout separates source code, documentation, and tests.
- Documentation explicitly states OpenSSL 3.5+ and the 2.7/2.8 envelope incompatibility.

### Security notes / 安全说明
- This packaging does not add new cryptographic functionality or constitute an audit.
- The hybrid construction remains project-specific and is not claimed to be a complete X-Wing implementation.
