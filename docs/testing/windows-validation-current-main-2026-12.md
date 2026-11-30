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

下一步需要在 VM 的管理员 PowerShell 重启 OpenSSH Server 服务：

```powershell
Restart-Service sshd
```

服务恢复后再远程检查 `whoami`、系统版本、网卡及是否已有 Wintun/隧道服务；随后使用 CI 产物进行带清理回滚的 VM 端到端测试。没有在 VM 上停用 VPN 或改动网络配置。
