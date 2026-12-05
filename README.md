# Aegis-X 2.9

**Aegis-X 2.9** is an experimental command-line file-encryption project written in C. This repository contains the source code, bilingual build guides, security notes, and a basic smoke test.

**Status / 状态:** Experimental reference implementation. It has not undergone an independent cryptographic audit. Do not rely on it as the sole protection for sensitive or irreplaceable data.

> **Important:** Aegis-X 2.9 requires **OpenSSL 3.5 or newer**. It is not compatible with Aegis-X 2.7 encrypted envelopes. Keep the 2.8/2.7 executable and backups if you need to decrypt old files.

## Contents / 目录

- `src/aegis_cli_2_9.c` — C source code / C 源码
- `docs/WINDOWS.md`, `docs/MACOS.md`, `docs/LINUX.md`, `docs/ANDROID.md` — platform guides / 平台指南
- `docs/SECURITY.md` — security model and limitations / 安全说明
- `tests/smoke_test.sh` — basic smoke test / 基础冒烟测试
- `CHANGELOG.md` — version history / 版本记录

## Features / 功能概览

- Hybrid key establishment using ML-KEM-768 and X25519.
- HKDF-SHA-384 key derivation.
- AES-256-GCM authenticated encryption.
- ML-DSA-65 signature over the complete envelope (header, ciphertext length, ciphertext, and GCM tag).
- Strict envelope parsing for this release's version, algorithm identifier, and exact length.
- Recipient-key fingerprint binding for the ML-KEM-768 and X25519 public keys.
- Private-key files are created with owner-only permissions (`0600`) on supported POSIX systems and are not overwritten if they already exist.

中文：
- 使用 ML-KEM-768 与 X25519 进行混合密钥建立。
- 使用 HKDF-SHA-384 派生密钥。
- 使用 AES-256-GCM 进行认证加密。
- 使用 ML-DSA-65 对完整信封（头部、密文长度、密文和 GCM Tag）签名。
- 严格检查本版本的信封版本、算法标识和精确长度。
- 将 ML-KEM-768 与 X25519 接收方公钥指纹绑定到信封中。
- 在支持的 POSIX 系统上，私钥文件创建权限为仅所有者可读写（`0600`），并避免覆盖已存在的私钥文件。

**Algorithm naming note / 算法命名说明:** This is an Aegis-X-specific hybrid profile. The source uses an X-Wing-inspired combiner expression, but this project does **not** claim full X-Wing specification compliance or interoperability.

## Requirements / 环境要求

- C11 compiler: Clang or GCC.
- OpenSSL **3.5+**, with ML-KEM-768 and ML-DSA-65 available from the configured provider.
- `pkg-config`.
- POSIX-like environment for the current source implementation.

The compile-time version check alone does not prove that the installed OpenSSL provider exposes every required algorithm. Run the smoke test on the target machine.

## Build / 编译

```sh
clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
  src/aegis_cli_2_9.c $(pkg-config --cflags --libs openssl) \
  -o aegis
```

Verify OpenSSL / 检查 OpenSSL:

```sh
pkg-config --modversion openssl
```

The version must be 3.5 or newer.

## Quick start / 快速开始

```sh
./aegis keygen mykeys
printf 'Aegis-X 2.9 test message\n' > secret.txt

./aegis encrypt \
  mykeys/recipient_mlkem.pub.pem \
  mykeys/recipient_x25519.pub.pem \
  mykeys/sender_mldsa.pem \
  secret.txt secret.ax

./aegis decrypt \
  mykeys/recipient_mlkem.pem \
  mykeys/recipient_x25519.pem \
  mykeys/sender_mldsa.pub.pem \
  secret.ax recovered.txt

cmp secret.txt recovered.txt
```

## Two-party use / 双人使用

1. The recipient generates keys and keeps both recipient private keys secret.
2. The recipient gives the sender the two recipient public keys through an authenticated channel.
3. The sender keeps their ML-DSA signing private key secret and gives the recipient the signing public key through an authenticated channel.
4. The sender encrypts using the recipient's public keys and the sender's signing private key.
5. The recipient decrypts using their private keys and the previously authenticated sender public key.

**Never exchange private keys.** A public-key file must be authenticated; a filename alone does not prove whose key it is.

## Tests / 测试

After building:

```sh
bash tests/smoke_test.sh ./aegis
```

This is a smoke test, not a comprehensive security test.

## Platform support / 平台支持

- Windows: use WSL2.
- macOS: native build may work with suitable OpenSSL 3.5+.
- Linux: Clang/GCC and OpenSSL 3.5+.
- Android: Termux only if OpenSSL 3.5+ and required algorithms are available.
- iOS/iPadOS: no direct native build or app is provided.

See `docs/` for details.

## Security and limitations / 安全边界与限制

- Private PEM files are **not password-encrypted**.
- Public-key authentication is an operational responsibility.
- There is no anti-replay tracking, key rotation/revocation system, or built-in identity directory.
- No formal protocol proof, broad fuzzing, full interoperability testing, or independent audit is provided.
- Version 2.9 envelopes are incompatible with versions 2.8 and 2.7.

Read `docs/SECURITY.md` before using this software. Do not publish private keys, plaintext, or sensitive ciphertext in issues.
