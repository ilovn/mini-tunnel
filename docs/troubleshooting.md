# Tunnel connection troubleshooting

Use the peer status and the operating system route table together. A successful `ping` alone does not prove that packets used mini-tunnel: the host may have sent them through its normal gateway or another VPN.

## 1. Check both peers

Run the status command on each peer:

```sh
mini-tunnel peer status --url http://127.0.0.1:42003
```

For each other peer, look for `online: true` and note `active_path`. A peer missing from the list or marked offline has not established a usable tunnel path. `network diagnose` checks Coordinator membership and published candidates; it does not prove a data path is connected.

## 2. Verify the route to the overlay IP

On macOS, inspect the route selected for the destination peer:

```sh
route -n get 10.1.2.1
```

The selected interface should be the mini-tunnel `utun` interface. On Linux, use:

```sh
ip route get 10.1.2.1
```

On Windows PowerShell, inspect an exact host route:

```powershell
Get-NetRoute -DestinationPrefix "10.1.2.1/32" -ErrorAction SilentlyContinue
```

If macOS selects `en0` or a physical gateway, or Linux selects the ordinary network interface, that test is not using the tunnel. This can happen when a peer is offline and its host route was never installed. Do not treat a ping reply from that path as proof of tunnel connectivity.

## 3. Check the destination service

On the machine running the service, verify that it listens on the overlay address or a wildcard address, rather than only loopback:

```sh
# macOS
sudo lsof -nP -iTCP:PORT -sTCP:LISTEN

# Linux
sudo ss -lntp | grep ':PORT'
```

Then test from the other peer:

```sh
nc -vz -w 5 OVERLAY_IP PORT
```

If status says the peer is online and the route selects `utun`/the tunnel interface but TCP still fails, inspect the destination service bind address and host firewall. `telnet` and `nc -vz` test TCP; use a UDP-aware client for UDP services.

## 4. Check Coordinator and Relay fallback

The Coordinator provides membership and candidate signaling. A health check confirms HTTPS reachability, but does not show that a peer path is established:

```sh
curl -4fsS --connect-timeout 5 https://COORDINATOR/healthz
```

When direct UDP is blocked or NAT prevents a direct path, both peers need a reachable Relay configured for the same Coordinator and Relay ticket key. Check the TCP Relay listener from each peer:

```sh
nc -vz -w 5 RELAY_HOST 42001
```

For the public Coordinator, the default TCP Relay is `mini-tunnel.szxiot.com:42001`. Self-hosted deployments should set their own matching Relay endpoint. An empty Relay setting disables TCP Relay fallback. Relay payloads stay end-to-end encrypted; the Relay handles pairing metadata and encrypted traffic.

## 5. Compare peer versions

Run `--version` on both endpoints. For a macOS LaunchDaemon instance, use its installed binary path:

```sh
sudo /usr/local/libexec/mini-tunnel/INSTANCE/mini-tunnel --version
```

Large version gaps can produce peer handshake failures such as `unexpected end of file`, while another newer peer in the same network may connect successfully. Upgrade the older endpoint using the generated macOS upgrade script. It reports installed and target versions, replaces only the binary, preserves network and Relay configuration, and rolls back the binary if the status health check fails.

After the upgrade, verify both versions, rerun peer status on each side, confirm the route uses the tunnel interface, then retry the application port.
