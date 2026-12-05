# Linux Guide / Linux 使用指南

## English

### Requirements

- Clang or GCC with C11 support.
- OpenSSL 3.5 or newer.
- `pkg-config`.
- POSIX-compatible environment.

Install a compiler, Git, and `pkg-config` using your distribution's package manager. Package names and available OpenSSL versions differ by distribution. Verify:

```sh
pkg-config --modversion openssl
```

The version must be 3.5 or newer. If your distribution provides an older version, use a trusted supported package source or build environment; do not remove the source version check.

Build from the repository root:

```sh
clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
  src/aegis_cli_2_8.c $(pkg-config --cflags --libs openssl) \
  -o aegis
```

Or replace `clang` with `gcc`.

Run:

```sh
./aegis
```

Then follow the root `README.md`.

### Notes

- Verify that the active OpenSSL provider supports ML-KEM-768 and ML-DSA-65.
- Run `bash tests/smoke_test.sh ./aegis` before relying on the build.
- Keep private-key directories restricted to the account that owns them.

## 中文

### 环境要求

- 支持 C11 的 Clang 或 GCC。
- OpenSSL 3.5 或更高版本。
- `pkg-config`。
- POSIX 兼容环境。

使用发行版的软件包管理器安装编译器、Git 和 `pkg-config`。不同发行版的软件包名称和 OpenSSL 版本可能不同。检查版本：

```sh
pkg-config --modversion openssl
```

必须为 3.5 或更高版本。如果发行版提供的版本较旧，请使用可信且受支持的软件源或构建环境；不要删除源码中的版本检查。

在仓库根目录编译：

```sh
clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
  src/aegis_cli_2_8.c $(pkg-config --cflags --libs openssl) \
  -o aegis
```

也可以把 `clang` 替换为 `gcc`。

运行：

```sh
./aegis
```

然后按照根目录 `README.md` 的快速开始部分操作。

### 注意

- 确认当前 OpenSSL provider 支持 ML-KEM-768 和 ML-DSA-65。
- 在正式使用前运行 `bash tests/smoke_test.sh ./aegis`。
- 请限制私钥目录的访问权限，只允许密钥所有者访问。
