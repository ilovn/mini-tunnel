//! Local, read-only MCP tools for peer status and service configuration.

use std::{net::Ipv4Addr, time::Duration};

use mini_tunnel_agent::subnet::{SubnetPolicy, SubnetRule};
use rmcp::{
    ErrorData, Json, ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const STATUS_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_STATUS_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_STATUS_URL: &str = "http://127.0.0.1:42003/status";

#[derive(Clone, Default)]
struct MiniTunnelMcp;

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum SubnetDirection {
    ClientRoute,
    GatewayExport,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum ServiceManager {
    Systemd,
    Pm2,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ValidateSubnetRulesInput {
    /// `client_route` on the client, or `gateway_export` on the authorized gateway.
    direction: SubnetDirection,
    /// The local peer's virtual IPv4 address, for example `10.1.2.3`.
    local_overlay_ip: String,
    /// Overlay prefix length, commonly 24.
    overlay_prefix_len: u8,
    /// Rules in `CIDR=peer-overlay-IP@32-hex-device-ID` form.
    rules: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct RenderPeerConfigInput {
    /// Linux service manager that will consume the generated configuration.
    service_manager: ServiceManager,
    /// Stable instance name used by systemd or PM2.
    instance: String,
    /// Existing virtual network UUID. This tool does not create networks or invite tokens.
    network_id: String,
    /// Coordinator URL. Remote Coordinators must use HTTPS.
    coordinator_url: String,
    /// `client_route` installs an allowed subnet on this peer; `gateway_export` authorizes a client.
    direction: SubnetDirection,
    /// This peer's virtual IPv4 address.
    local_overlay_ip: String,
    /// Overlay prefix length, commonly 24.
    overlay_prefix_len: u8,
    /// Rules in `CIDR=peer-overlay-IP@32-hex-device-ID` form.
    rules: Vec<String>,
    /// Optional TCP Relay endpoint in `host:port` form.
    relay_server: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PeerStatusInput {
    /// Optional local peer status URL. Must be an HTTP loopback address; defaults to 127.0.0.1:42003.
    status_url: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
struct ValidationResult {
    valid: bool,
    direction: String,
    normalized_rules: Vec<String>,
    errors: Vec<String>,
    next_step: String,
}

#[derive(Debug, Serialize, JsonSchema)]
struct RenderedConfig {
    valid: bool,
    service_manager: String,
    environment_file: String,
    runner_note: String,
    restart_command: String,
    verification: String,
    errors: Vec<String>,
    secrets_included: bool,
    host_modified: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
struct McpPeerStatus {
    peer: String,
    online: bool,
    active_path: String,
    rtt_ms: Option<u64>,
    loss_percent: Option<u8>,
    packets_sent_total: u64,
    packets_received_total: u64,
    packets_dropped_total: u64,
    packets_rejected_total: u64,
    last_switch_reason: Option<String>,
    updated_at_unix_ms: u128,
}

#[derive(Debug, Serialize, JsonSchema)]
struct PeerStatusResult {
    status_url: String,
    peers: Vec<McpPeerStatus>,
}

#[tool_router]
impl MiniTunnelMcp {
    #[tool(
        name = "mini_tunnel_peer_status",
        description = "Read live mini-tunnel peer health from this machine. Only HTTP loopback status URLs are accepted. Returns online state, path, RTT, loss, and packet counters; never returns credentials.",
        annotations(
            title = "Read local peer status",
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn peer_status(
        &self,
        Parameters(input): Parameters<PeerStatusInput>,
    ) -> Result<Json<PeerStatusResult>, ErrorData> {
        let url = input
            .status_url
            .unwrap_or_else(|| DEFAULT_STATUS_URL.to_owned());
        let parsed = reqwest::Url::parse(&url)
            .map_err(|_| invalid_params("status_url must be a valid URL"))?;
        if parsed.scheme() != "http"
            || !parsed.host_str().is_some_and(|host| {
                host.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            })
            || parsed.username() != ""
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !matches!(parsed.path(), "/" | "/status")
        {
            return Err(invalid_params(
                "status_url must target /status on an HTTP loopback address",
            ));
        }
        let mut status_endpoint = parsed;
        status_endpoint.set_path("/status");
        let endpoint = status_endpoint.to_string();
        let response = reqwest::Client::builder()
            .timeout(STATUS_TIMEOUT)
            .no_proxy()
            .build()
            .map_err(|_| internal_error("could not create local status client"))?
            .get(&endpoint)
            .send()
            .await
            .map_err(|_| internal_error("local peer status endpoint is unavailable"))?
            .error_for_status()
            .map_err(|_| internal_error("local peer status endpoint returned an error"))?;
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| internal_error("could not read local peer status"))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_STATUS_BODY_BYTES {
                return Err(internal_error("local peer status response is too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let peers: Vec<mini_tunnel_agent::status::PeerStatus> = serde_json::from_slice(&bytes)
            .map_err(|_| internal_error("local peer status response was invalid"))?;
        Ok(Json(PeerStatusResult {
            status_url: endpoint,
            peers: peers
                .into_iter()
                .map(|peer| McpPeerStatus {
                    peer: peer.peer,
                    online: peer.online,
                    active_path: peer.active_path,
                    rtt_ms: peer.rtt_ms,
                    loss_percent: peer.loss_percent,
                    packets_sent_total: peer.packets_sent_total,
                    packets_received_total: peer.packets_received_total,
                    packets_dropped_total: peer.packets_dropped_total,
                    packets_rejected_total: peer.packets_rejected_total,
                    last_switch_reason: peer.last_switch_reason,
                    updated_at_unix_ms: peer.updated_at_unix_ms,
                })
                .collect(),
        }))
    }

    #[tool(
        name = "mini_tunnel_validate_subnet_rules",
        description = "Validate mini-tunnel's explicitly authorized IPv4 subnet route/export rules with the same parser used by the peer agent. Rules use `CIDR=peer-overlay-IP@32-hex-device-ID`. This tool performs no network or host changes.",
        annotations(
            title = "Validate subnet rules",
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn validate_subnet_rules(
        &self,
        Parameters(input): Parameters<ValidateSubnetRulesInput>,
    ) -> Json<ValidationResult> {
        Json(validate_rules(
            input.direction,
            &input.local_overlay_ip,
            input.overlay_prefix_len,
            input.rules,
        ))
    }

    #[tool(
        name = "mini_tunnel_render_peer_config",
        description = "Generate a safe Linux peer environment-file snippet for explicitly authorized subnet routing. It only returns text: it does not enroll a peer, write files, restart services, change routes/firewall, or include invite/admin/relay signing secrets.",
        annotations(
            title = "Generate peer config",
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn render_peer_config(
        &self,
        Parameters(input): Parameters<RenderPeerConfigInput>,
    ) -> Json<RenderedConfig> {
        Json(render_peer_config(input))
    }
}

#[tool_handler]
impl ServerHandler for MiniTunnelMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("mini-tunnel", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Use mini_tunnel_validate_subnet_rules before mini_tunnel_render_peer_config. For live health use mini_tunnel_peer_status. Config tools return text only and never change the host or include credentials. Subnet access requires matching client route and gateway export rules plus administrator-managed forwarding and return traffic.",
            )
    }
}

pub async fn serve() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = match MiniTunnelMcp.serve(rmcp::transport::stdio()).await {
        Ok(server) => server,
        Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
        Err(error) => return Err(Box::new(error)),
    };
    server.waiting().await?;
    Ok(())
}

fn validate_rules(
    direction: SubnetDirection,
    local_overlay_ip: &str,
    overlay_prefix_len: u8,
    rules: Vec<String>,
) -> ValidationResult {
    let direction_name = match direction {
        SubnetDirection::ClientRoute => "client_route",
        SubnetDirection::GatewayExport => "gateway_export",
    };
    let local = match local_overlay_ip.parse::<Ipv4Addr>() {
        Ok(local) => local,
        Err(_) => {
            return ValidationResult {
                valid: false,
                direction: direction_name.to_owned(),
                normalized_rules: Vec::new(),
                errors: vec!["local_overlay_ip must be an IPv4 address".to_owned()],
                next_step: "Correct local_overlay_ip and run validation again.".to_owned(),
            };
        }
    };
    let mut parsed_rules = Vec::new();
    let mut parse_errors = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        match rule.parse::<SubnetRule>() {
            Ok(parsed) => parsed_rules.push(parsed),
            Err(error) => parse_errors.push(format!("rules[{index}]: {error}")),
        }
    }
    let (mut routes, mut exports) = (Vec::new(), Vec::new());
    let mut errors = parse_errors;
    if errors.is_empty() {
        match direction {
            SubnetDirection::ClientRoute => routes = parsed_rules,
            SubnetDirection::GatewayExport => exports = parsed_rules,
        }
    }
    if errors.is_empty() {
        match SubnetPolicy::new(local, overlay_prefix_len, routes, exports) {
            Ok(policy) => {
                if let Err(error) = policy.peer_pins() {
                    errors.push(error.to_owned());
                }
            }
            Err(error) => errors.push(error.to_owned()),
        }
    }
    let valid = errors.is_empty();
    ValidationResult {
        valid,
        direction: direction_name.to_owned(),
        normalized_rules: if valid { rules } else { Vec::new() },
        errors,
        next_step: if valid {
            "Apply the generated rule to both the client route and the gateway export, then restart both peer services. Configure gateway forwarding and return traffic separately.".to_owned()
        } else {
            "Fix each reported field and validate again before applying the configuration."
                .to_owned()
        },
    }
}

fn render_peer_config(input: RenderPeerConfigInput) -> RenderedConfig {
    let manager = match input.service_manager {
        ServiceManager::Systemd => "systemd",
        ServiceManager::Pm2 => "pm2",
    };
    let mut errors = Vec::new();
    if input.instance.is_empty()
        || input.instance.len() > 48
        || !input
            .instance
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        errors.push("instance must be 1-48 letters, numbers, _ or -".to_owned());
    }
    if Uuid::parse_str(&input.network_id).is_err() {
        errors.push("network_id must be an existing network UUID".to_owned());
    }
    if !valid_coordinator_url(&input.coordinator_url) {
        errors.push("coordinator_url must be HTTPS (HTTP is allowed only for loopback) and contain no credentials, query, or fragment".to_owned());
    }
    let validation = validate_rules(
        input.direction,
        &input.local_overlay_ip,
        input.overlay_prefix_len,
        input.rules.clone(),
    );
    errors.extend(validation.errors);
    if let Some(relay) = &input.relay_server
        && !valid_host_port(relay)
    {
        errors.push("relay_server must be a host:port endpoint".to_owned());
    }
    if !errors.is_empty() {
        return RenderedConfig {
            valid: false,
            service_manager: manager.to_owned(),
            environment_file: String::new(),
            runner_note: String::new(),
            restart_command: String::new(),
            verification: String::new(),
            errors,
            secrets_included: false,
            host_modified: false,
        };
    }
    let key = match input.direction {
        SubnetDirection::ClientRoute => "MINI_TUNNEL_SUBNET_ROUTES",
        SubnetDirection::GatewayExport => "MINI_TUNNEL_SUBNET_EXPORTS",
    };
    let mut lines = vec![
        format!("NETWORK_ID={}", input.network_id),
        format!("MINI_TUNNEL_COORDINATOR_URL={}", input.coordinator_url),
        format!("{key}={}", input.rules.join(",")),
    ];
    if let Some(relay) = &input.relay_server {
        lines.push(format!("MINI_TUNNEL_RELAY_SERVER={relay}"));
    }
    let config_path = if manager == "systemd" {
        format!("/etc/mini-tunnel/peer-{}.env", input.instance)
    } else {
        format!("/etc/mini-tunnel/peer-pm2-{}.env", input.instance)
    };
    let runner_note = if manager == "pm2" {
        "Ensure the PM2 runner exports MINI_TUNNEL_SUBNET_ROUTES and MINI_TUNNEL_SUBNET_EXPORTS after sourcing its environment file. Fresh mini-tunnel PM2 installers already do this.".to_owned()
    } else {
        "The systemd peer template reads this environment file; preserve all existing network and state settings.".to_owned()
    };
    let restart_command = if manager == "systemd" {
        format!(
            "sudo systemctl restart mini-tunnel-peer@{}.service",
            input.instance
        )
    } else {
        format!(
            "pm2 restart mini-tunnel-peer-{} --update-env",
            input.instance
        )
    };
    RenderedConfig {
        valid: true,
        service_manager: manager.to_owned(),
        environment_file: format!("# Add these lines to {config_path}\n{}", lines.join("\n")),
        runner_note,
        restart_command,
        verification: "Run mini-tunnel peer status --url http://127.0.0.1:42003, then check `ip route get <LAN-IP>` from the client. Configure Linux forwarding plus scoped NAT or a LAN return route on the gateway.".to_owned(),
        errors: Vec::new(),
        secrets_included: false,
        host_modified: false,
    }
}

fn valid_coordinator_url(value: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(value) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    matches!(url.scheme(), "http" | "https")
        && (url.scheme() == "https" || loopback)
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
}

fn valid_host_port(value: &str) -> bool {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((host, rest)) = rest.split_once(']') else {
            return false;
        };
        let Some(port) = rest.strip_prefix(':') else {
            return false;
        };
        (host, port)
    } else {
        let Some((host, port)) = value.rsplit_once(':') else {
            return false;
        };
        (host, port)
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn invalid_params(message: &'static str) -> ErrorData {
    ErrorData::invalid_params(message, None)
}

fn internal_error(message: &'static str) -> ErrorData {
    ErrorData::internal_error(message, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn validates_client_route_and_gateway_export_rules() {
        let client = validate_rules(
            SubnetDirection::ClientRoute,
            "10.1.2.3",
            24,
            vec![format!("192.168.50.10/32=10.1.2.2@{DEVICE}")],
        );
        let gateway = validate_rules(
            SubnetDirection::GatewayExport,
            "10.1.2.2",
            24,
            vec![format!("192.168.50.10/32=10.1.2.3@{DEVICE}")],
        );
        assert!(client.valid, "{:?}", client.errors);
        assert!(gateway.valid, "{:?}", gateway.errors);
    }

    #[test]
    fn rejects_invalid_and_conflicting_subnet_rules() {
        let malformed = validate_rules(
            SubnetDirection::ClientRoute,
            "10.1.2.3",
            24,
            vec!["0.0.0.0/0=10.1.2.2@bad".to_owned()],
        );
        assert!(!malformed.valid);
        assert!(malformed.errors[0].starts_with("rules[0]:"));
        let overlap = validate_rules(
            SubnetDirection::ClientRoute,
            "10.1.2.3",
            24,
            vec![
                format!("192.168.50.0/24=10.1.2.2@{DEVICE}"),
                format!("192.168.50.10/32=10.1.2.2@{DEVICE}"),
            ],
        );
        assert!(!overlap.valid);
        assert!(
            overlap
                .errors
                .iter()
                .any(|error| error.contains("overlaps"))
        );
    }

    #[test]
    fn config_generation_is_text_only_and_contains_no_credentials() {
        let result = render_peer_config(RenderPeerConfigInput {
            service_manager: ServiceManager::Systemd,
            instance: "edge".to_owned(),
            network_id: "c9d4ab4c-c5d4-4b40-b611-6d8e0e3fbbc0".to_owned(),
            coordinator_url: "https://coordinator.example".to_owned(),
            direction: SubnetDirection::GatewayExport,
            local_overlay_ip: "10.1.2.2".to_owned(),
            overlay_prefix_len: 24,
            rules: vec![format!("192.168.50.10/32=10.1.2.3@{DEVICE}")],
            relay_server: Some("relay.example:42001".to_owned()),
        });
        assert!(result.valid, "{:?}", result.errors);
        assert!(!result.host_modified);
        assert!(!result.secrets_included);
        assert!(
            result
                .environment_file
                .contains("MINI_TUNNEL_SUBNET_EXPORTS=")
        );
        assert!(
            result
                .environment_file
                .contains("MINI_TUNNEL_RELAY_SERVER=relay.example:42001")
        );
        assert!(!result.environment_file.contains("TOKEN"));
    }

    #[test]
    fn status_url_is_not_exposed_for_non_loopback_targets() {
        let remote = reqwest::Url::parse("http://example.com/status").unwrap();
        let loopback = reqwest::Url::parse("http://127.0.0.1:42003/status").unwrap();
        assert!(
            !remote
                .host_str()
                .unwrap()
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        );
        assert!(
            loopback
                .host_str()
                .unwrap()
                .parse::<std::net::IpAddr>()
                .unwrap()
                .is_loopback()
        );
        assert!(!valid_coordinator_url("http://coordinator.example"));
        assert!(valid_coordinator_url("https://coordinator.example"));
    }

    #[tokio::test]
    async fn server_exposes_documented_tools_over_the_mcp_protocol() {
        use rmcp::{ServiceExt, model::CallToolRequestParams};

        let (server_transport, client_transport) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            MiniTunnelMcp
                .serve(server_transport)
                .await
                .expect("MCP server starts")
                .waiting()
                .await
        });
        let client = ().serve(client_transport).await.expect("MCP client starts");
        let tools = client
            .peer()
            .list_tools(None)
            .await
            .expect("tools/list succeeds");
        let names: Vec<_> = tools.tools.iter().map(|tool| tool.name.as_ref()).collect();
        assert_eq!(
            names,
            [
                "mini_tunnel_peer_status",
                "mini_tunnel_render_peer_config",
                "mini_tunnel_validate_subnet_rules"
            ]
        );
        let render_tool = tools
            .tools
            .iter()
            .find(|tool| tool.name == "mini_tunnel_render_peer_config")
            .expect("render tool is advertised");
        let render_schema = serde_json::to_value(&render_tool.input_schema)
            .expect("render schema is JSON serializable");
        assert_eq!(
            render_schema["$defs"]["ServiceManager"]["enum"],
            serde_json::json!(["systemd", "pm2"])
        );
        assert!(
            render_tool
                .description
                .as_deref()
                .is_some_and(|description| {
                    description.contains("does not") && description.contains("secrets")
                })
        );

        let args = serde_json::json!({
            "direction": "client_route",
            "local_overlay_ip": "10.1.2.3",
            "overlay_prefix_len": 24,
            "rules": [format!("192.168.50.10/32=10.1.2.2@{DEVICE}")]
        });
        let arguments = serde_json::from_value(args).expect("valid JSON object");
        let response = client
            .peer()
            .call_tool(
                CallToolRequestParams::new("mini_tunnel_validate_subnet_rules")
                    .with_arguments(arguments),
            )
            .await
            .expect("tools/call succeeds");
        assert_eq!(response.structured_content.unwrap()["valid"], true);
        let remote_status = serde_json::json!({"status_url": "http://example.com/status"});
        let remote_status = serde_json::from_value(remote_status).expect("valid JSON object");
        assert!(
            client
                .peer()
                .call_tool(
                    CallToolRequestParams::new("mini_tunnel_peer_status")
                        .with_arguments(remote_status),
                )
                .await
                .is_err()
        );
        client.cancel().await.expect("client closes");
        server
            .await
            .expect("server task exits")
            .expect("server exits cleanly");
    }
}
