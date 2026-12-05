# Security Notes / 安全说明

## English

### Project status

Aegis-X 2.9 is an experimental reference implementation. It has not completed an independent cryptographic audit or formal protocol verification. Successful compilation or a successful round-trip test is not evidence that the design is secure.

Do not use this project as the sole protection for highly sensitive, safety-critical, regulated, or irreplaceable information.

### Cryptographic components in the source

The source code uses:

- ML-KEM-768 and X25519 for hybrid key establishment.
- A project-specific combiner expression using SHA3-256.
- HKDF-SHA-384 for key derivation.
- AES-256-GCM for authenticated encryption.
- ML-DSA-65 for sender authentication of the complete envelope: canonical header, ciphertext length, ciphertext, and GCM tag.

The project-specific hybrid construction is not claimed to be a standardized or fully interoperable X-Wing implementation. Similarity of a combiner expression is not sufficient to establish conformance.

### Known limitations

1. **Unencrypted private-key files:** Private keys are written as PEM without password-based encryption. POSIX mode `0600` limits ordinary local access but does not protect against malware, administrator/root access, compromised backups, or physical compromise.
2. **Public-key authentication:** The sender's ML-DSA public key and recipient public keys must be authenticated out of band. A filename or download location is not proof of identity.
3. **Recipient-key binding:** Version 2.9 includes a SHA-256 fingerprint of the recipient ML-KEM-768 and X25519 public keys and checks it against the recipient keys loaded for decryption. This binds the envelope to that key pair; it does not establish the real-world identity of the key owner.
4. **No anti-replay mechanism:** The application does not maintain replay state or reject previously accepted valid envelopes.
5. **No key lifecycle system:** There is no built-in key rotation, revocation, expiry, identity directory, or recovery workflow.
6. **No full protocol assurance:** No formal proof, comprehensive fuzzing, broad interoperability suite, or independent cryptographic audit is provided.
7. **Provider dependency:** OpenSSL 3.5+ is a compile-time requirement, but the active provider must also expose the required algorithms and parameters.
8. **Format compatibility:** Version 2.9 is not compatible with version 2.8 or 2.7 envelopes. Retain the old executable and backups for old data.
9. **Platform scope:** The current implementation is POSIX-oriented. Windows users should use WSL2. Android/Termux support depends on the available OpenSSL build.

### Operational guidance

- Keep private keys out of Git repositories, issue trackers, chat logs, and public cloud folders.
- Use separate, access-controlled directories for keys and ciphertext.
- Back up private keys securely and test recovery procedures.
- Verify public-key fingerprints through an independent authenticated channel before use.
- Do not log or publish plaintext, private keys, or sensitive ciphertext.
- Use the latest reviewed source and a trusted OpenSSL distribution.
- Treat errors, crashes, and unexpected output as reasons to stop using the affected build until investigated.

### Reporting a vulnerability

Do not include working private keys, personal data, or confidential plaintext in a public issue. Prefer the repository's private vulnerability reporting feature if enabled. Otherwise contact the maintainers through a trusted private channel and provide a minimal reproducible description.

## 中文

### 项目状态

Aegis-X 2.9 是实验性参考实现，尚未完成独立密码学审计或正式协议验证。成功编译或成功完成一次加解密往返测试，都不能证明设计安全。

不要把本项目作为高度敏感、生命安全相关、受监管或不可替代数据的唯一保护措施。

### 源码使用的密码学组件

源码使用：

- ML-KEM-768 与 X25519 进行混合密钥建立。
- 基于 SHA3-256 的项目自定义组合表达式。
- HKDF-SHA-384 进行密钥派生。
- AES-256-GCM 进行认证加密。
- ML-DSA-65 对完整信封（规范化头部、密文长度、密文和 GCM Tag）进行发送方认证。

本项目的混合构造是项目自定义配置，不宣称是标准化或完全互操作的 X-Wing 实现。组合表达式相似，并不足以证明符合完整规范。

### 已知限制

1. **私钥文件未加密：** 私钥以 PEM 格式保存，没有密码加密。POSIX `0600` 权限只能限制普通本机用户读取，无法防御恶意软件、管理员/root 权限、已泄露的备份或设备被攻陷。
2. **公钥身份核验：** 发送方 ML-DSA 公钥和接收方公钥必须通过带身份认证的独立渠道核验。文件名或下载位置不能证明密钥属于谁。
3. **没有防重放机制：** 程序不维护重放状态，也不会拒绝以前已经成功处理过的有效信封。
4. **没有密钥生命周期系统：** 没有内置密钥轮换、撤销、过期、身份目录或恢复流程。
5. **缺乏完整协议保证：** 未提供形式化证明、全面模糊测试、大范围互操作测试或独立密码学审计。
6. **依赖 OpenSSL provider：** 编译时要求 OpenSSL 3.5+，但当前 provider 还必须实际提供所需算法和参数。
7. **格式兼容性：** 2.9 与 2.8、2.7 信封均不兼容。旧数据请保留旧版程序和备份。
8. **平台范围：** 当前实现面向 POSIX 环境。Windows 用户建议使用 WSL2。Android/Termux 能否运行取决于可用的 OpenSSL 版本和构建配置。

### 使用建议

- 不要把私钥放进 Git 仓库、Issue、聊天记录或公开云盘。
- 为密钥和密文分别建立访问受限的目录。
- 安全备份私钥，并实际测试恢复流程。
- 使用前通过独立且经过身份认证的渠道核验公钥指纹。
- 不要记录或公开明文、私钥或敏感密文。
- 使用经过审查的最新源码和可信 OpenSSL 发行版。
- 如果出现错误、崩溃或异常输出，应停止使用受影响的构建，直到问题得到调查。

### 漏洞报告

不要在公开 Issue 中提供可用私钥、个人数据或机密明文。如果仓库启用了私密漏洞报告功能，请优先使用该功能；否则通过可信的私密渠道联系维护者，并提供最小化的复现说明。
