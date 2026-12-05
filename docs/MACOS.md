# macOS Guide / macOS 使用指南

## English

### Requirements

- Clang (normally available with Xcode Command Line Tools).
- OpenSSL 3.5 or newer.
- `pkg-config`.

Install the Xcode Command Line Tools if needed:

```sh
xcode-select --install
```

You may use Homebrew to install dependencies, but verify that the installed OpenSSL is actually version 3.5 or newer. Example:

```sh
brew install openssl@3 pkg-config
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
pkg-config --modversion openssl
```

If the reported version is below 3.5, stop: this source requires 3.5+.

Build from the repository root:

```sh
clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
  src/aegis_cli_2_8.c $(pkg-config --cflags --libs openssl) \
  -o aegis
```

Then follow the root `README.md`.

### Notes

- The OpenSSL provider must expose ML-KEM-768 and ML-DSA-65.
- Do not weaken or remove the source version check to force compilation.
- Protect the key directory and keep private keys out of iCloud/shared folders unless you have assessed the associated risks.

## 中文

### 环境要求

- Clang（通常可通过 Xcode Command Line Tools 获得）。
- OpenSSL 3.5 或更高版本。
- `pkg-config`。

如未安装 Xcode 命令行工具，可执行：

```sh
xcode-select --install
```

可以使用 Homebrew 安装依赖，但必须确认实际安装的 OpenSSL 是 3.5 或更高版本。例如：

```sh
brew install openssl@3 pkg-config
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
pkg-config --modversion openssl
```

如果显示版本低于 3.5，请停止编译：本源码明确要求 3.5+。

在仓库根目录编译：

```sh
clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
  src/aegis_cli_2_8.c $(pkg-config --cflags --libs openssl) \
  -o aegis
```

之后按照根目录 `README.md` 的快速开始部分操作。

### 注意

- OpenSSL provider 必须提供 ML-KEM-768 和 ML-DSA-65。
- 不要为了强行编译而删除或降低源码中的版本检查。
- 请保护密钥目录；除非已经评估相关风险，否则不要把私钥放入 iCloud 或共享文件夹。
