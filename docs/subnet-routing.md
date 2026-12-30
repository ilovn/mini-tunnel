# Access a LAN through a Linux mesh peer

Subnet routing uses a Linux mesh peer as an IPv4 gateway. For example, set up
client A (`10.1.2.3`) to reach a NAS (`192.168.50.10`) through gateway B
(`10.1.2.2`). The NAS does not need mini-tunnel.

Use each peer's device ID from the network management page or the `identity`
command. Both peers must run a build with subnet routing support. Add the
following to the existing mesh service environment, replacing the device IDs.

On B:

```sh
MINI_TUNNEL_SUBNET_EXPORTS=192.168.50.10/32=10.1.2.3@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

On A:

```sh
MINI_TUNNEL_SUBNET_ROUTES=192.168.50.10/32=10.1.2.2@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

The variables accept comma separated rules. The equivalent mesh flags are
`--subnet-allow` and `--subnet-route`, respectively. Preserve the existing
network, instance, and state settings. Restart the two mesh services to apply
changes. A pre-existing PM2 runner must also export these variables after it
loads its instance environment file. Newly generated PM2 runners export them.

## Gateway forwarding

Configure B's Linux firewall to allow forwarding from the mesh TUN to the
LAN interface only for the approved source and destination. Permit established
or related return packets from the LAN. Enable IPv4 forwarding in B's network
namespace. Use a scoped source NAT rule on B's LAN egress for flows from
`10.1.2.3/32` to `192.168.50.10/32`, or add a return route via B on the LAN's
router. With source NAT, the NAS sees B's LAN IP and does not need a route
change. mini-tunnel leaves host forwarding and NAT configuration to the
administrator so it does not change existing firewall policy.

A installs a route for the imported prefix on its TUN. Startup refuses a
prefix that overlaps an existing explicit IPv4 route. Linux removes these
device routes when the TUN is destroyed. Routes must be canonical RFC1918
prefixes and cannot overlap the mesh overlay or another imported prefix.

The gateway checks both the authenticated client and the target prefix before
injecting a forwarded packet into Linux. A accepts replies from that prefix only
through the configured gateway. An overlay IP that has been reassigned to a
different device cannot inherit the rule.

## Verify and revoke

On A, use `ip route get 192.168.50.10`, then connect to the NAS service using
its LAN address. A third, unapproved mesh peer should fail even if configured
with the same import. Remove the export from B and restart B to withdraw
authorization. Remove the import from A and restart A to remove the client
route. This version applies policy at startup and does not advertise routes
through the Coordinator.

## Acceptance evidence

The signed Linux x86_64 artifact for commit `79292c5` from
[CI run 52677836587](https://github.com/ilovn/mini-tunnel/actions/runs/52677836587)
passed the subnet routing scenario on a Linux host in disposable network
namespaces. The test used an isolated HTTPS Coordinator, two clients, a
gateway with scoped NAT, and an HTTP service on a separate LAN segment.

The approved client received the expected HTTP response. The other client
could ping the gateway but could not open the LAN TCP connection. After
removing the export and restarting the gateway, the approved client's
overlay connection recovered and LAN TCP access was denied. The fixture
publishes explicit UDP and TCP candidates so this policy test does not
depend on an automatic UDP-only reconnection after gateway restart.
