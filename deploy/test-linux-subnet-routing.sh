#!/usr/bin/env bash
# Run as root in a disposable mount and network namespace:
# sudo unshare --mount --net --propagation private bash deploy/test-linux-subnet-routing.sh /path/to/mini-tunnel
set -Eeuo pipefail
binary=$(realpath "${1:?provide the mini-tunnel binary}")
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || {
  echo 'Run this test in a separate network namespace.' >&2
  exit 2
}
tag="mt-subnet-$$"
work=$(mktemp -d)
declare -a namespaces=() children=()
cleanup() {
  for pid in "${children[@]}"; do kill "$pid" 2>/dev/null || :; done
  wait || :
  for netns in "${namespaces[@]}"; do ip netns del "$netns" || :; done
  rm -rf "$work"
}
trap cleanup EXIT
trap 'for log in "$work"/*.log; do tail -n 40 "$log" >&2 || :; done' ERR
umask 077
unset MINI_TUNNEL_ADMIN_TOKEN MINI_TUNNEL_INVITE_TOKEN MINI_TUNNEL_SUBNET_ROUTES MINI_TUNNEL_SUBNET_EXPORTS
export NO_PROXY=198.18.58.1,127.0.0.1
export no_proxy="$NO_PROXY"
export MINI_TUNNEL_COORDINATOR_URL=https://198.18.58.1:8443
export MINI_TUNNEL_COORDINATOR_CA_CERT_FILE="$work/ca.pem"
export MINI_TUNNEL_COORDINATOR_TLS_CERT="$work/server.pem"
export MINI_TUNNEL_COORDINATOR_TLS_KEY="$work/server.key"

ip link set lo up
ip link add br-test type bridge
ip addr add 198.18.58.1/24 dev br-test
ip link set br-test up
for endpoint in gateway client stranger; do
  netns="$tag-$endpoint"
  ip netns add "$netns"
  namespaces+=("$netns")
  ip link add "v-$endpoint" type veth peer name underlay netns "$netns"
  ip link set "v-$endpoint" master br-test
  ip link set "v-$endpoint" up
  ip -n "$netns" link set lo up
  ip -n "$netns" link set underlay up
done
ip -n "$tag-gateway" addr add 198.18.58.2/24 dev underlay
ip -n "$tag-client" addr add 198.18.58.3/24 dev underlay
ip -n "$tag-stranger" addr add 198.18.58.4/24 dev underlay
ip netns add "$tag-lan"
namespaces+=("$tag-lan")
ip link add lan0 netns "$tag-gateway" type veth peer name nas0 netns "$tag-lan"
ip -n "$tag-gateway" addr add 192.168.58.1/24 dev lan0
ip -n "$tag-gateway" link set lan0 up
ip -n "$tag-lan" addr add 192.168.58.10/24 dev nas0
ip -n "$tag-lan" link set nas0 up
ip -n "$tag-lan" link set lo up

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Subnet-Test-CA \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=198.18.58.1 \
  -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf '%s\n' 'subjectAltName=IP:198.18.58.1' 'extendedKeyUsage=serverAuth' > "$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -days 1 -extfile "$work/server.ext" -out "$work/server.pem" 2>/dev/null

MINI_TUNNEL_STATE_DIR="$work/coordinator" "$binary" coordinator serve \
  --listen 198.18.58.1:8443 >"$work/coordinator.log" 2>&1 &
children+=("$!")
retry() {
  for attempt in {1..45}; do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  return 1
}
retry curl -fsS --max-time 2 --cacert "$work/ca.pem" "$MINI_TUNNEL_COORDINATOR_URL/healthz"
network=3c5603e4-97cc-4eaf-8efc-82d59987d2e3
created=$("$binary" network create --name subnet-test --network-id "$network" --cidr 10.77.58.0/24)
admin=$(awk '/^Admin token / {print $NF}' <<<"$created")
declare -A addresses devices underlay
underlay=([gateway]=198.18.58.2 [client]=198.18.58.3 [stranger]=198.18.58.4)
for endpoint in gateway client stranger; do
  invite=$(MINI_TUNNEL_ADMIN_TOKEN="$admin" "$binary" network invite --network-id "$network")
  printf '%s\n' "${invite##* }" > "$work/invite"
  joined=$(ip netns exec "$tag-$endpoint" env MINI_TUNNEL_STATE_DIR="$work/$endpoint" \
    "$binary" network join --network-id "$network" --invite-token-file "$work/invite")
  addresses[$endpoint]=$(awk '/^Virtual IPv4:/ {split($3, a, "/"); print a[1]}' <<<"$joined")
  devices[$endpoint]=$(awk '/^Device:/ {print $2}' <<<"$joined")
done
rm "$work/invite"
subnet=192.168.58.10/32
ip netns exec "$tag-gateway" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$tag-gateway" iptables -t nat -A POSTROUTING \
  -s 10.77.58.0/24 -d "$subnet" -o lan0 -j MASQUERADE
mkdir "$work/www"
printf 'subnet-test-ok\n' > "$work/www/index.html"
ip netns exec "$tag-lan" python3 -m http.server 18080 --bind 192.168.58.10 \
  --directory "$work/www" >"$work/http.log" 2>&1 &
children+=("$!")
start_mesh() {
  local endpoint=$1
  shift
  ip netns exec "$tag-$endpoint" env MINI_TUNNEL_STATE_DIR="$work/$endpoint" \
    "$binary" peer tunnel mesh --network-id "$network" --manage-route \
    --candidate "${underlay[$endpoint]}:42000" --tcp-bind 0.0.0.0:42005 \
    --candidate "tcp://${underlay[$endpoint]}:42005" "$@" \
    >"$work/$endpoint.log" 2>&1 &
  mesh_pid=$!
  children+=("$mesh_pid")
}
start_mesh gateway --subnet-allow "$subnet=${addresses[client]}@${devices[client]}"
gateway_pid=$mesh_pid
start_mesh client --subnet-route "$subnet=${addresses[gateway]}@${devices[gateway]}"
start_mesh stranger --subnet-route "$subnet=${addresses[gateway]}@${devices[gateway]}"
url=http://192.168.58.10:18080/
request() {
  local endpoint=$1
  ip netns exec "$tag-$endpoint" curl --noproxy '*' -fsS --max-time 3 "$url"
}
retry request client
[[ $(request client) == subnet-test-ok ]]
retry ip netns exec "$tag-stranger" ping -c 1 -W 2 "${addresses[gateway]}"
if request stranger; then echo 'unapproved client reached the LAN' >&2; exit 1; fi
kill "$gateway_pid"
wait "$gateway_pid" || :
start_mesh gateway
retry ip netns exec "$tag-client" ping -c 1 -W 2 "${addresses[gateway]}"
if request client; then echo 'client reached the LAN after export withdrawal' >&2; exit 1; fi
echo 'Subnet TCP access, unauthorized client rejection, and export withdrawal passed.'
