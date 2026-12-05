# Android Guide (Termux) / Android 使用指南（Termux）

## English

### Important compatibility check

Android support is conditional. The current source requires OpenSSL 3.5+ and POSIX interfaces. A Termux package repository may not provide a sufficiently new OpenSSL on every device or at every time.

Install Termux from a trusted source, open it, and run:

```sh
pkg update
pkg upgrade
pkg install clang openssl pkg-config git
pkg-config --modversion openssl
```

Continue only if OpenSSL is 3.5 or newer and the active provider supports ML-KEM-768 and ML-DSA-65. If not, stop and use a compatible Linux environment. Do not remove the source version check.

Clone the repository and build:

```sh
git clone https://github.com/wmx114514/REPLACE_WITH_REPO.git
cd REPLACE_WITH_REPO

clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
  src/aegis_cli_2_9.c $(pkg-config --cflags --libs openssl) \
  -o aegis
```

Test:

```sh
./aegis
```

To access shared storage, Termux may request permission:

```sh
termux-setup-storage
```

The shared Download directory is usually available at `~/storage/downloads`.

### Security notes

- Prefer storing private keys in Termux's private home directory, not shared storage.
- Android shared storage permissions do not provide the same protection as a private application directory.
- Do not assume a successful compile proves the algorithms are available; run the smoke test.
- Keep a secure backup of private keys. Losing recipient private keys means losing access to data encrypted for them.

## 中文

### 重要兼容性检查

Android 支持是有条件的。当前源码要求 OpenSSL 3.5+ 和 POSIX 接口。Termux 软件源并不保证在所有设备、所有时间都提供足够新的 OpenSSL。

从可信来源安装 Termux，打开后执行：

```sh
pkg update
pkg upgrade
pkg install clang openssl pkg-config git
pkg-config --modversion openssl
```

只有在 OpenSSL 版本为 3.5 或更高，并且当前 provider 支持 ML-KEM-768 和 ML-DSA-65 时，才继续。如果不满足，请停止并改用兼容的 Linux 环境。不要删除源码中的版本检查。

克隆仓库并编译：

```sh
git clone https://github.com/wmx114514/REPLACE_WITH_REPO.git
cd REPLACE_WITH_REPO

clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
  src/aegis_cli_2_9.c $(pkg-config --cflags --libs openssl) \
  -o aegis
```

测试：

```sh
./aegis
```

如需访问 Android 共享存储，Termux 可能需要申请权限：

```sh
termux-setup-storage
```

共享 Download 目录通常位于 `~/storage/downloads`。

### 安全注意事项

- 尽量把私钥保存在 Termux 自己的 home 私有目录中，不要放在共享存储。
- Android 共享存储权限不等同于应用私有目录的保护。
- 编译成功不代表算法一定可用，请运行冒烟测试。
- 请安全备份私钥。接收者私钥丢失后，可能无法再解密为其加密的数据。
