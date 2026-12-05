# Tests / 测试

Run after building the CLI:

```sh
bash tests/smoke_test.sh ./aegis
```

The script tests temporary key generation, a binary round trip, and rejection of a modified envelope. It is a smoke test only, not fuzzing, formal verification, interoperability validation, or a security audit.

编译程序后运行上述命令。脚本会在临时目录中生成密钥、执行二进制文件往返加解密，并检查被修改的信封是否会被拒绝。这只是冒烟测试，不等于模糊测试、形式化验证、互操作验证或安全审计。


The 2.9 smoke test also checks that a different recipient key pair is rejected and that modifying a ciphertext byte causes sender-signature verification to fail. These are regression checks, not a substitute for fuzzing or an independent audit.
