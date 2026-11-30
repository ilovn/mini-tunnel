# 国内 NAT 下直连、Relay 降级与恢复验证

日期：2026-12-01（中国标准时间）  
被测提交：`092cdea4e502b1ba3101e763d7698b357855ce72`  
CI 工作流：GitHub Actions Release workflow_dispatch，run `46467186709`

## 结论

在广州 Linux 主机与一台国内 NAT 后 Linux 主机之间，使用该提交对应的 CI Linux x86_64 发布包完成了双向验证。双方开启 ICE 后通过 QUIC/UDP 直连；在 NAT 端对该测试 peer 的 UDP 流量施加定向丢包后，双方转为 TCP/TLS Relay，隧道双向流量继续通过。移除丢包规则后，连接经过健康探测和约 31 秒 probation，恢复 QUIC/UDP 直连。

该结果验证了这两个端点和本次网络路径，不代表所有运营商、NAT 类型或防火墙组合均已覆盖。

## 构建来源

- Linux x86_64 发布包来自上述 GitHub Actions run，构建源为被测提交；未在端点机器上编译。
- SHA-256：`7937ac1c476d34d1bbb4873af75e345ff0b001439c782a6a6e51fb1b51e997d6`
- CI 的 checksum sidecar 和 `deploy/verify-peer-attestation.sh` 均验证通过。

## 验证过程和结果

| 阶段 | 观测 |
| --- | --- |
| 直连基线 | 显式开启 `--ice` 后双方路径为 QUIC/UDP，RTT 约 9 ms，丢包 0%；双向各 20 个 overlay ping 全部成功。 |
| UDP 受损 | 仅在 NAT 测试端增加临时 nftables 规则，匹配指定出口接口、广州测试地址和测试 UDP 端口，以 50% 随机丢弃该 peer 的 UDP 包。计数器观察到入站丢弃 7 包、出站丢弃 4 包。 |
| Relay 降级 | 双方状态切换为 Relay/TLS 且保持在线；广州端状态记录 `transport_failure`。Relay 活跃会话期间指标显示累计转发 240,656 字节；Relay/TLS 下双向各 20 个 overlay ping 全部成功，0% 丢包，RTT 约 14 ms。 |
| 直连恢复 | 删除 nftables 测试表后，候选直连通过健康探测并完成 probation；双方于恢复阶段约 31 秒后切回 QUIC/UDP，切换原因 `healthy_direct_probe`。恢复后双向各 20 个 ping 全部成功，0% 丢包，RTT 约 10 ms。 |

Relay 指标在测试结束采集时显示 0 个活跃连接和会话、0 次容量拒绝、0 次 ticket/identity/pairing 拒绝及 0 次内部失败。累计接受连接数为 7，其中 1 次握手失败；这次失败不影响已建立的隧道连续性。

## 清理核验

- 测试网络成员已撤销；测试进程、systemd 测试单元和自动清理 timer 已停止。
- 临时 nftables 表、测试端口和 `10.249.90.0/24` 测试路由均已不存在。
- 广州主机默认路由未变，原有 `tun0`、`wg0`、`iwan0`、`tun1` 保留；生产 Relay 仍在 TCP `42001`、本地指标 `42002` 和 UDP `42003` 监听，PID 为 `17770`。
- NAT 主机默认路由仍经 `ens33` 到 `172.16.16.172`，未发现测试路由、测试端口、残留 nftables 表或 `mini-tunnel`/EasyTier 进程。测试期间出现的 `tun0` 随测试进程退出而消失。由于没有测试前的 NAT 接口清单，不能用本次记录证明该机此前是否已有同名 TUN；没有手动删除或重建任何 NAT 接口。

原始状态、日志和清理脚本保存在本地 Harness 任务证据目录 `.harness/tasks/complex-33ec90a1ec/evidence/private/field-092cdea/`，其中包含凭据或可识别端点信息，不应提交到仓库。
