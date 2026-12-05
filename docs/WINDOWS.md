# Windows Guide / Windows 使用指南

## English

### Recommended route: WSL2

The current Aegis-X 2.8 source uses POSIX file APIs and requires OpenSSL 3.5+. The recommended Windows route is WSL2 with a Linux distribution.

1. Install WSL2 from an elevated PowerShell window:

   ```powershell
   wsl --install
   ```

2. Restart if Windows requests it, then open the installed Linux distribution.
3. Install a C compiler, `pkg-config`, Git, and an OpenSSL version **3.5 or newer** using a trusted distribution/package source.
4. Check the version:

   ```sh
   pkg-config --modversion openssl
   ```

5. Clone or extract this repository, enter its root directory, and build:

   ```sh
   clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
     src/aegis_cli_2_8.c $(pkg-config --cflags --libs openssl) \
     -o aegis
   ```

6. Follow the Quick start section in the root `README.md`.

### Notes

- Do not assume the OpenSSL version shipped by a distribution is new enough; verify it.
- The required ML-KEM-768 and ML-DSA-65 algorithms must be available from the active OpenSSL provider.
- Native MSVC/Visual Studio compilation is not currently supported/documented by this repository.
- Keep private keys inside the WSL Linux filesystem, not in a shared Windows folder, when possible.

## 中文

### 推荐方式：WSL2

当前 Aegis-X 2.8 源码使用 POSIX 文件接口，并要求 OpenSSL 3.5 或更高版本。Windows 用户建议通过 WSL2 和 Linux 发行版运行。

1. 使用管理员权限打开 PowerShell，执行：

   ```powershell
   wsl --install
   ```

2. 按提示重启，然后打开安装好的 Linux 发行版。
3. 从可信的软件源安装 C 编译器、`pkg-config`、Git，以及 **3.5 或更高版本**的 OpenSSL。
4. 检查版本：

   ```sh
   pkg-config --modversion openssl
   ```

5. 克隆或解压本仓库，进入仓库根目录并编译：

   ```sh
   clang -std=c11 -O2 -Wall -Wextra -Wpedantic \
     src/aegis_cli_2_8.c $(pkg-config --cflags --libs openssl) \
     -o aegis
   ```

6. 按根目录 `README.md` 的快速开始部分操作。

### 注意

- 不要假设系统自带的 OpenSSL 一定满足要求，必须检查版本。
- 当前 OpenSSL provider 必须提供 ML-KEM-768 和 ML-DSA-65。
- 本仓库目前没有提供原生 MSVC/Visual Studio 编译支持。
- 条件允许时，请把私钥保存在 WSL 的 Linux 文件系统中，而不是 Windows 共享目录。
