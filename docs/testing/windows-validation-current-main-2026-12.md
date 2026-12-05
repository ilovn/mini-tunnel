# Windows 当前主线验证记录

日期：2026-12-01（中国标准时间）  
被测提交：`a60dd65ba7e128828360d201ad4586bec227f338`  
GitHub Actions CI：run `46473296354`，总体成功

## CI Windows runner

Windows runner 已通过以下检查：

- Rust 工作区测试与 Clippy。
- 生成的 Windows 安装脚本 PowerShell 语法解析。
- Wintun 0.14.1 官方压缩包 SHA-256 校验，随后执行 Wintun 数据面包转发和资源清理测试。
- 编译 Windows `mini-tunnel.exe`，执行 Windows SCM 服务生命周期集成测试。

Windows job 用时约 8 分 18 秒，所有必需步骤成功。该验证覆盖 Windows TUN/服务运行机制；它不是个人 VM 上连接实际 Coordinator/peer 的端到端测试。

## 用户 Windows VM

VM 地址 `192.168.196.130:22` 的 TCP 连接和 SSH 密钥交换成功，主机密钥匹配本地 `known_hosts`；但 OpenSSH 在 `ssh-userauth` 服务启动后立即由远端重置连接。用默认身份选择和显式指定 `id_rsa` 重试，现象相同，尚未传输或运行测试包。

当时建议在 VM 的管理员 PowerShell 重启 OpenSSH Server 服务：

```powershell
Restart-Service sshd
```

### 2026-12-05 exact-main Windows binary smoke

- Source: `b63a83753b7ea03ea92fd37b7a6c2ce356ce7023`. Exact-head CI [run 47470033863](https://github.com/ilovn/mini-tunnel/actions/runs/47470033863) passed all jobs, including Windows workspace tests and the privileged Wintun packet round trip.
- The Windows x64 archive came from Release staging [run 47470465560](https://github.com/ilovn/mini-tunnel/actions/runs/47470465560). Its SHA-256 was `092be7318a87d6931033aedca5e91293ff8207287f80bafefae0e496a125e418`; GitHub attestation verification accepted `.github/workflows/release.yml`, `refs/heads/main`, and the exact source digest. The extracted executable SHA-256 was `040add3a6f8220c2d7fbe9ded83e1459e978a06ab522d8727ee0d53b1a62650e`.
- SSH now succeeds as `win-macpro\\win`; `sshd` was Running/Automatic. Windows 10 x64 build `19045` retained its VMware default gateway `192.168.196.2`. `YunShuService` was Stopped/Automatic before and after the smoke; this check did not change VPN or network state.
- The prebuilt executable reported `mini-tunnel 0.3.2+run.47470465560.commit.b63a83753b7ea03ea92fd37b7a6c2ce356ce7023`. Its `--help` command exited successfully, and the SHA-256 computed on Windows matched the local verified artifact. The temporary executable was deleted and its absence confirmed.

This closes the earlier SSH connectivity issue and verifies the exact-main Windows executable can start on the VM. It is a CLI smoke check only; it does not replace a fresh Windows-to-peer data-plane test for this exact source revision. The Release staging publish job was skipped.
