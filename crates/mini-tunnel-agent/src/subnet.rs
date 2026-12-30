//! Explicit IPv4 subnet policy for a mesh node.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

#[derive(Clone, Debug)]
pub struct SubnetRule {
    pub network: Ipv4Net,
    pub peer: Ipv4Addr,
    device_id: String,
}

impl std::str::FromStr for SubnetRule {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (network, peer) = value
            .split_once('=')
            .ok_or("expected CIDR=peer-overlay-IP@device-ID")?;
        let (peer, device_id) = peer
            .split_once('@')
            .ok_or("expected peer-overlay-IP@device-ID")?;
        if device_id.len() != 32 || !device_id.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return Err("device ID must contain 32 hexadecimal digits".into());
        }
        let network = network.parse::<Ipv4Net>().map_err(|e| e.to_string())?;
        if network.addr() != network.network()
            || !network.network().is_private()
            || !network.broadcast().is_private()
        {
            return Err("subnet must be a canonical RFC1918 IPv4 prefix".into());
        }
        Ok(Self {
            network,
            peer: peer.parse::<Ipv4Addr>().map_err(|e| e.to_string())?,
            device_id: device_id.to_ascii_lowercase(),
        })
    }
}

#[derive(Default)]
pub struct SubnetPolicy {
    routes: Vec<SubnetRule>,
    exports: Vec<SubnetRule>,
}

pub fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

impl SubnetPolicy {
    pub fn new(
        local: Ipv4Addr,
        prefix: u8,
        routes: Vec<SubnetRule>,
        exports: Vec<SubnetRule>,
    ) -> Result<Self, &'static str> {
        let overlay = Ipv4Net::new(local, prefix).map_err(|_| "invalid overlay prefix")?;
        for rule in routes.iter().chain(&exports) {
            if overlaps(overlay, rule.network) {
                return Err("subnet overlaps the overlay network");
            }
            if rule.peer == local || !overlay.contains(&rule.peer) {
                return Err("subnet peer must be another address in the overlay");
            }
        }
        for (index, route) in routes.iter().enumerate() {
            if routes[..index]
                .iter()
                .chain(&exports)
                .any(|other| overlaps(route.network, other.network))
            {
                return Err("subnet route overlaps another imported or exported subnet");
            }
        }
        Ok(Self { routes, exports })
    }

    pub fn peer_pins(&self) -> Result<std::collections::HashMap<Ipv4Addr, String>, &'static str> {
        let mut pins = std::collections::HashMap::new();
        for rule in self.routes.iter().chain(&self.exports) {
            if let Some(previous) = pins.insert(rule.peer, rule.device_id.clone())
                && previous != rule.device_id
            {
                return Err("subnet rules pin the same overlay address to different devices");
            }
        }
        Ok(pins)
    }

    pub fn routes(&self) -> &[SubnetRule] {
        &self.routes
    }

    pub fn route_peer(&self, address: Ipv4Addr) -> Option<Ipv4Addr> {
        self.routes
            .iter()
            .find(|rule| rule.network.contains(&address))
            .map(|rule| rule.peer)
    }

    pub(crate) fn permits_inbound(
        &self,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> bool {
        (source == peer && self.permits_export(destination, peer))
            || (destination == local && self.route_peer(source) == Some(peer))
    }

    pub fn permits_export(&self, address: Ipv4Addr, client: Ipv4Addr) -> bool {
        self.exports
            .iter()
            .any(|rule| rule.peer == client && rule.network.contains(&address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_requests_and_replies_are_bound_to_the_authenticated_overlay_peer() {
        let client = Ipv4Addr::new(10, 1, 2, 3);
        let gateway = Ipv4Addr::new(10, 1, 2, 2);
        let stranger = Ipv4Addr::new(10, 1, 2, 4);
        let nas = Ipv4Addr::new(192, 168, 50, 10);
        let other_host = Ipv4Addr::new(192, 168, 50, 11);
        let export = SubnetPolicy::new(
            gateway,
            24,
            vec![],
            vec![
                "192.168.50.10/32=10.1.2.3@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .parse()
                    .unwrap(),
            ],
        )
        .unwrap();
        let import = SubnetPolicy::new(
            client,
            24,
            vec![
                "192.168.50.10/32=10.1.2.2@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .parse()
                    .unwrap(),
            ],
            vec![],
        )
        .unwrap();

        assert_eq!(import.route_peer(nas), Some(gateway));
        assert!(export.permits_inbound(gateway, client, client, nas));
        assert!(export.permits_export(nas, client));
        assert!(import.permits_inbound(client, gateway, nas, client));

        assert!(!export.permits_inbound(gateway, stranger, stranger, nas));
        assert!(!export.permits_inbound(gateway, stranger, client, nas));
        assert!(!export.permits_inbound(gateway, client, client, other_host));
        assert!(!import.permits_inbound(client, stranger, nas, client));
        assert!(!import.permits_inbound(client, gateway, nas, stranger));
        assert!(!SubnetPolicy::default().permits_inbound(gateway, client, client, nas));
    }

    #[test]
    fn rejects_default_routes_and_conflicting_prefixes() {
        assert!(
            "0.0.0.0/0=10.1.2.2@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .parse::<SubnetRule>()
                .is_err()
        );
        assert!(
            "192.168.50.10/24=10.1.2.2@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .parse::<SubnetRule>()
                .is_err()
        );
        let local = Ipv4Addr::new(10, 1, 2, 1);
        let route = |value: &str| value.parse::<SubnetRule>().unwrap();
        assert!(
            SubnetPolicy::new(
                local,
                24,
                vec![route(
                    "10.1.2.8/32=10.1.2.2@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                )],
                vec![]
            )
            .is_err()
        );
        assert!(
            SubnetPolicy::new(
                local,
                24,
                vec![route(
                    "192.168.50.0/24=10.1.3.2@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                )],
                vec![]
            )
            .is_err()
        );
        assert!(
            SubnetPolicy::new(
                local,
                24,
                vec![
                    route("192.168.50.0/24=10.1.2.2@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    route("192.168.50.10/32=10.1.2.3@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                ],
                vec![]
            )
            .is_err()
        );
    }
}
