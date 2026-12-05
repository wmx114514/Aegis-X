# Changelog / 更新日志

All notable project changes are documented here. / 本文件记录项目的重要变更。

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
