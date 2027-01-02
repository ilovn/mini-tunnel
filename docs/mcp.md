# mini-tunnel MCP

The CLI includes a local [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28)
(MCP) server. An MCP client starts
it as a child process and exchanges JSON-RPC messages over stdin/stdout:

```sh
mini-tunnel mcp serve
```

This command does not open a network listener. Use the same signed `mini-tunnel`
binary used by the peer or Coordinator; a new release containing MCP support is
required before configuring an installed release binary.

## Connect an MCP client

Add a server entry to the MCP client's configuration. Replace the command path
with the binary path on that computer. For example, Claude Desktop-style JSON:

```json
{
  "mcpServers": {
    "mini-tunnel": {
      "command": "/usr/local/bin/mini-tunnel",
      "args": ["mcp", "serve"]
    }
  }
}
```

On macOS installations that keep an instance-specific binary, use its path, for
example `/usr/local/libexec/mini-tunnel/macPro/mini-tunnel`. Restart the MCP
client after saving the configuration. Other MCP clients use the same command
and arguments in their own stdio server settings.

## Tools available to the AI client

- `mini_tunnel_peer_status` reads a local peer's live status at
  `http://127.0.0.1:42003/status`. A custom URL must still be HTTP loopback. The
  response contains online/path/RTT/loss/packet counters and no credentials.
- `mini_tunnel_validate_subnet_rules` checks a client's imported routes or a
  gateway's exports against the same parser used by the tunnel agent. It
  verifies canonical RFC1918 prefixes, overlay bounds, and conflicting rules.
- `mini_tunnel_render_peer_config` returns lines to merge into an existing
  Linux `systemd` or `PM2` peer environment file. It does not replace the file,
  install or restart a service, enroll a device, add routes, or modify firewall
  rules. Existing device identity, state, bind, and STUN settings must be kept.

Subnet rules use this syntax:

```text
CIDR=peer-overlay-IP@device-ID
```

For a client route, the peer is the gateway's overlay IP and device ID. For a
gateway export, the peer is the authorized client's overlay IP and device ID.
Apply matching rules at both ends, then configure gateway IPv4 forwarding and
scoped NAT or a LAN return route as described in [subnet routing](subnet-routing.md).

## Example tool input

Client import rule:

```json
{
  "service_manager": "systemd",
  "instance": "edge",
  "network_id": "c9d4ab4c-c5d4-4b40-b611-6d8e0e3fbbc0",
  "coordinator_url": "https://mini-tunnel.example.com",
  "direction": "client_route",
  "local_overlay_ip": "10.1.2.3",
  "overlay_prefix_len": 24,
  "rules": [
    "192.168.50.10/32=10.1.2.2@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  ]
}
```

The generated result marks both `host_modified` and `secrets_included` as
`false`. The device ID must identify the currently enrolled gateway. A wrong or
stale device ID is rejected by the peer's authenticated routing policy.

## Security and current scope

The server exposes only local diagnostics, validation, and text generation. It
does not expose network creation, invite issuance, member revocation, or other
Coordinator admin operations. No token, invitation, Relay ticket key, or
Coordinator database URL is copied into results. MCP runs under the OS user that
starts it; configure only the intended local binary in trusted AI clients.

Subnet routing support in this release is Linux-only. Windows and macOS subnet
client routing and GUI-driven MCP setup are not included yet.
