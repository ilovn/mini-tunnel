# Windows 与第二台 Linux NAT 验证记录（2026-12-05）

## 结果摘要

Windows 10 VM 与 `172.16.11.231` Linux 主机通过 overlay 完成双向 ICMP 测试；两端客户端状态显示活动数据路径为 `QUIC/UDP`。本次观察到的 UDP 对端为私网地址 `172.16.16.210:64088`，Linux 将它视为 `ens33` 上的直连邻居。因此这是同一私有 underlay/虚拟网络中的直接 UDP 验证，不能据此证明跨公网 NAT 的 ICE 直连。

严格按本轮验收条件，**ICE nomination 未通过**：Linux ICE Agent 收到来自该地址的 STUN 包时记录 `unknown_ice_session`、`active_ice_sessions=0`；最初 ICE checklist 无有效响应。客户端随后仍建立了可用的 QUIC/UDP peer 路径，双向 overlay ping 成功。报告将这两项结果分开，未将 QUIC/UDP 活动路径误报为 ICE nominated。

## 工件来源

- 源码 HEAD：`197cf4ceb94c176e68e20049b2a9170ce55626b0`
- GitHub Actions exact-head release workflow：`47482452785`，结论 success；工件仅供本轮测试，未发布 tag/release。
- Windows 与 Linux x86_64 预构建包 sidecar SHA-256 已匹配；项目 `deploy/verify-peer-attestation.sh` 对两包均验证成功，workflow/ref/commit 与上述 HEAD 一致。
- 两端运行时版本均为 `mini-tunnel 0.3.2+run.47482452785.commit.197cf4ceb94c176e68e20049b2a9170ce55626b0`。没有在端点构建。

## 拓扑与观测

- Windows VM：`192.168.196.130`，Ethernet0 默认网关 `192.168.196.2`；测试 TUN alias `mtun32508`，overlay 地址 `10.247.119.2/24`，路由经该接口。
- Linux：`172.16.11.231/12`，默认网关 `172.16.16.172`；测试 TUN `tun0`，overlay 地址 `10.247.119.1/24`。
- Linux 抓包过滤测试 peer UDP socket `45673`，看到双向 UDP 流量位于 `172.16.11.231:45673` 与 `172.16.16.210:64088` 之间；`172.16.16.210` 在 Linux 的 `/12` on-link 前缀内，邻居解析在 `ens33` 上完成。这个观测证明私网 underlay 可达，但无法单独确定 `.210` 对应的最终物理设备或它后面的 NAT 边界。
- Linux STUN 配置的两个服务均采样成功；该结果只代表映射样本，不构成 NAT 类型判定。Windows 外网 HTTPS 出口曾观测为 `151.243.38.115`；Linux `api.ipify.org` 预检失败。因直接 peer 流量走 RFC1918 邻居地址，本轮没有验证两个独立公网出口之间的 NAT 行为。

## 功能与路径证据

- Windows 客户端 `/status`：peer `10.247.119.1` online，`active_path=QUIC/UDP`，`last_switch_reason=healthy_direct_probe`，健康探测 loss `0%`。
- Linux 客户端 `/status`：peer `10.247.119.2` online，`active_path=QUIC/UDP`，健康探测 loss `0%`。
- Linux → Windows：3 个 ICMP 请求全部收到回复，观测 RTT 约 1.9–3.2 ms。
- Windows → Linux：2 个 ICMP 请求全部收到回复，观测 RTT 约 1 ms。
- 抓包在 Linux `ens33` 观察到 peer UDP 的双向数据包；活动路径状态为直连 `QUIC/UDP`。广州 UDP Relay 同时有 standby session，测试结束读数为 1 个 active session、759 个 forwarded datagrams，因此该计数不能被当成 overlay ping 经过 relay 的证据；其中可能包含 standby 探测/保活，单靠该聚合计数无法归因到具体数据包。本轮活动路径仍按客户端状态与私网 peer UDP 流量分类为 direct QUIC/UDP。
- ICE 日志显示启动时 checklist 重试 3 次；Linux 收到来自 `172.16.16.210:64088` 的 ICE/STUN 报文时无法关联到活动会话（`unknown_ice_session`、`active_ice_sessions=0`）。没有 nominated candidate pair 证据，故 ICE 结论为失败/未建立，而非 ICE 直连成功。

## 清理与基线

- 所有测试主机在变更前已配置有时限的自动清理守卫；本轮结束后手动触发清理。
- Windows 清理断言通过：测试 peer/task、managed UDP firewall rule、overlay 地址/路由、测试程序/目录及清理任务已移除；默认路由与记录基线一致；YunShu 仍为 `Stopped`，`sshd` 仍为 `Running`。
- Linux NAT：peer service、测试 route、systemd timer/service 和临时目录已删除；默认路由仍为 `172.16.16.172 dev ens33`。
- 广州：测试 Coordinator/Relay、测试 systemd units、state/凭据、临时 stage 与测试目录已删除；默认路由仍为 `10.0.20.1 dev eth0`。清理仅触碰本轮独立资源。
- 本机任务目录中临时 invite token、证书、解包 binary、DLL 和脚本已删除；保留的本报告不含凭据或私有 Coordinator state。

## 结论与后续

Windows TUN/route、peer UDP、双向 overlay 转发在这组私有网络拓扑上通过。直接 ICE acceptance **未通过**，公网 NAT traversal **仍未验证**。后续应先用隔离回归定位 ICE session 注册/凭据同步竞态，再选用两个可确认独立公网出口（且不共享 RFC1918 underlay）的端点重复测试；只有看到 nominated ICE pair 与双向 overlay 流量，才计为直接 ICE 成功。
