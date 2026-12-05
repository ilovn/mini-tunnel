# Windows to Linux ICE session correlation retest (2026-12-05)

## Scope and artifacts

This isolated retest investigated `unknown_ice_session` using the instrumented main revision `32fd2e7d86f866141ddc3236d3cebfbda47eadb2`. The exact-head Linux x86_64 and Windows x64 CI artifacts came from successful workflow run [47488055237](https://github.com/ilovn/mini-tunnel/actions/runs/47488055237); the release workflow completed without publishing a release. Both artifacts passed the repository attestation and SHA-256 checks before staging. No endpoint was compiled locally.

| Artifact | Archive SHA-256 | Executable SHA-256 |
| --- | --- | --- |
| Linux x86_64 Ubuntu 20.04 | `f1de33a189fd51fa2a14782e1e9a6736ac17be70fe8fa02e63a9ec9c69b63968` | `92a9a22698e39959622c5d1825be22ad4de1323984a72942869eaa4405dc752e` |
| Windows x64 | `ddcf6e01fcd8c007c95db7d9ecb2cd40fa30e8e82002bde745aed8a8be76c592` | `31aa591793a824799b2f96406c855e08d506d31530bec95986d58dba7ab115e2` |

Wintun was the previously verified DLL (`e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`).

## Topology and observations

An isolated HTTPS Coordinator on Guangzhou used a temporary test CA and a fresh `10.247.120.0/24` network. The peers were Windows 10 (`192.168.196.130`, overlay `.2`) and Ubuntu (`172.16.11.231`, overlay `.1`). ICE and QUIC/UDP were enabled; no relay was configured. STUN gathering succeeded against both configured servers on Windows. Its checklist reported two local and three remote candidates, including server-reflexive candidates.

The Windows log emitted ordered ufrag fingerprints `d311223df14c` / `27dd165e4cf6` when starting checks. Linux logged the exact same ordered fingerprints for inbound `unknown_ice_session` datagrams, with `local_ufrag_known=false`, `remote_ufrag_known=false`, and `active_ice_sessions=0`. This confirms the STUN USERNAME reached Linux and its fingerprints match the initiating side; the receiving process had no registered ICE session for those credentials at packet arrival.

Windows sent 48 ICE check requests across the captured checklist runs, received zero check requests and zero responses, and nominated no pair. All six candidate pairs in the later checklist failed. Linux reported no consented path. The Windows status endpoint had no online peer; Linux reported the peer offline, and no overlay ping was attempted because there was no authenticated data path. This run therefore does not demonstrate ICE nomination, direct overlay delivery, or successful fallback.

The initial Linux log also showed a UDP probe before the other peer had advertised candidates. The peers then started at different times and each refreshed membership independently. The evidence is consistent with an ICE-session registration/startup race, but it does not yet establish whether the race is the only cause. The observed source `172.16.16.210` is private and lies within the Linux host's `/12` underlay; this is not an independent public-NAT validation.

## Cleanup and limits

Before starting peers, 45-minute cleanup guards were armed on Windows, Linux, and Guangzhou. Manual cleanup completed before the guards expired.

- Windows test root, peer process, overlay address/route, and scheduled cleanup task were absent afterward. Default route remained Ethernet0 via `192.168.196.2`; `sshd` remained Running and `YunShuService` remained Stopped.
- Linux test service and files were removed; its cleanup check reported no default-route mismatch. Default route remained via `172.16.16.172`, and the test TUN interface was gone.
- Guangzhou test Coordinator, state, certificates, and files were removed; its cleanup check reported no default-route mismatch. Default route remained via `10.0.20.1`. The existing production listeners on ports 9998 and 42001–42003 remained present.
- Temporary cleanup timers and local test credentials/artifacts were removed.

The `unknown_ice_session` diagnostic change is working as intended: it narrows the field symptom to a received STUN USERNAME whose ICE session is not registered at the receiver. The underlying startup/registration behavior remains unresolved. The next implementation task is to make ICE receiver registration and initial credential/candidate synchronization robust to peers starting in either order, then rerun this exact Windows/Linux topology with a direct-path health probation and bidirectional overlay probes.
