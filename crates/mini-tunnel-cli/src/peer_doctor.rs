//! Read-only checks for an installed peer.
use std::{net::IpAddr, time::Duration};

use clap::{Args, ValueEnum};
use mini_tunnel_agent::status::PeerStatus;
use tokio::{net::TcpStream, process::Command, time::timeout};

const LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Manager {
    Systemd,
    Pm2,
    Launchd,
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Installed instance name.
    #[arg(long)]
    instance: String,
    /// Service manager. Run PM2 checks as the account that runs its daemon.
    #[arg(long, value_enum)]
    manager: Manager,
    #[arg(long, default_value = "http://127.0.0.1:42003")]
    url: reqwest::Url,
    /// Coordinator base URL.
    #[arg(long, env = "MINI_TUNNEL_COORDINATOR_URL")]
    coordinator_url: Option<reqwest::Url>,
    /// TCP Relay host and port.
    #[arg(long, env = "MINI_TUNNEL_RELAY_SERVER")]
    relay_server: Option<String>,
    /// Overlay address whose route and session should be inspected.
    #[arg(long)]
    peer: Option<IpAddr>,
}

async fn output(program: &str, args: &[&str]) -> Option<String> {
    let result = timeout(
        LIMIT,
        Command::new(program).args(args).kill_on_drop(true).output(),
    )
    .await
    .ok()?
    .ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}

pub async fn run(args: DoctorArgs) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if args.instance.is_empty()
        || args.instance.len() > 48
        || !args
            .instance
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid instance name".into());
    }
    if args.url.scheme() != "http" || !matches!(args.url.host_str(), Some("127.0.0.1" | "[::1]")) {
        return Err("status URL must use loopback HTTP".into());
    }
    let mut failed = false;
    let mut report = |name: &str, ok: bool, detail: &str| {
        failed |= !ok;
        println!("{} {name}: {detail}", if ok { "OK" } else { "FAIL" });
    };

    let service = format!("mini-tunnel-peer-{}", args.instance);
    let running = match args.manager {
        Manager::Pm2 => {
            let pid = output("pm2", &["pid", &service])
                .await
                .and_then(|value| value.trim().parse::<u32>().ok())
                .filter(|pid| *pid > 0);
            if let Some(pid) = pid {
                let cwd = std::fs::read_link(format!("/proc/{pid}/cwd"));
                if let Ok(path) = cwd {
                    report(
                        "PM2 working directory",
                        path.is_dir(),
                        &path.display().to_string(),
                    );
                }
            }
            pid.is_some()
        }
        Manager::Systemd => output(
            "systemctl",
            &[
                "is-active",
                "--quiet",
                &format!("mini-tunnel-peer@{}.service", args.instance),
            ],
        )
        .await
        .is_some(),
        Manager::Launchd => output(
            "launchctl",
            &[
                "print",
                &format!("system/net.ilovn.mini-tunnel.{}", args.instance),
            ],
        )
        .await
        .is_some_and(|value| value.lines().any(|line| line.trim() == "state = running")),
    };
    report(
        "process",
        running,
        if running {
            "running"
        } else {
            "no running process found"
        },
    );

    let client = reqwest::Client::builder()
        .timeout(LIMIT)
        .no_proxy()
        .build()?;
    let mut status_url = args.url;
    status_url.set_path("/status");
    status_url.set_query(None);
    let peers = async {
        client
            .get(status_url)
            .send()
            .await?
            .error_for_status()?
            .json::<Vec<PeerStatus>>()
            .await
    }
    .await;
    match peers {
        Ok(peers) => {
            report("status", true, &format!("{} peer entries", peers.len()));
            for peer in &peers {
                println!(
                    "  {} online={} path={}",
                    peer.peer, peer.online, peer.active_path
                );
            }
            if let Some(peer) = args.peer {
                let online = peers
                    .iter()
                    .any(|entry| entry.peer.parse::<IpAddr>() == Ok(peer) && entry.online);
                report(
                    "peer session",
                    online,
                    if online {
                        "online"
                    } else {
                        "no active session for target"
                    },
                );
            }
        }
        Err(error) => report(
            "status",
            false,
            if error.is_timeout() {
                "request timed out"
            } else {
                "unavailable or invalid response"
            },
        ),
    }
    if let Some(peer) = args.peer {
        let route = if cfg!(target_os = "linux") {
            output("ip", &["route", "get", &peer.to_string()]).await
        } else {
            output("route", &["-n", "get", &peer.to_string()]).await
        };
        if let Some(route) = route {
            let interface = route
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find(|pair| pair[0] == "dev" || pair[0] == "interface:")
                .map(|pair| pair[1].to_owned());
            let tunnel = interface
                .as_ref()
                .is_some_and(|name| name.starts_with("tun") || name.starts_with("utun"));
            report("overlay route", tunnel, route.trim());
        } else {
            report("overlay route", false, "route lookup failed");
        }
    }
    if let Some(mut coordinator) = args.coordinator_url {
        coordinator.set_path("/healthz");
        coordinator.set_query(None);
        let ok = super::coordinator_http_client(LIMIT, coordinator.as_str())?
            .get(coordinator)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success());
        report(
            "Coordinator health",
            ok,
            if ok {
                "health endpoint reachable"
            } else {
                "health request failed"
            },
        );
    }
    if let Some(relay) = args.relay_server {
        let ok = matches!(timeout(LIMIT, TcpStream::connect(relay)).await, Ok(Ok(_)));
        report(
            "Relay TCP",
            ok,
            if ok {
                "port reachable; pairing requires an active Relay/TLS session"
            } else {
                "connection failed"
            },
        );
    }
    if failed {
        return Err("one or more peer checks failed".into());
    }
    Ok(())
}
