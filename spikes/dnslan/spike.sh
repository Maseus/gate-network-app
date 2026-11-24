#!/usr/bin/env bash
# Gate spike for decisions 9 (DNS) and 10 (local network), on this machine.
#
# DNS (decision 9): a routed app's lookups are redirected to its route's DNS server
#   D1. a lookup to the systemd-resolved stub (127.0.0.53) is marked and redirected
#       into the app's tunnel, although the stub is a local address
#   D2. a lookup to any other server (the router) is redirected too
#   D3. DNS over TCP is redirected the same way
#   D4. after a route switch, new lookups go to the new route's server
#   D5. unrouted apps keep system DNS
#   D6. a route without a DNS server drops lookups (fail closed)
#   D7. IPv6 lookups from a route without IPv6 DNS are dropped, not leaked
# Local network (decision 10), for an app on a tunnel route:
#   L1. Allow: LAN traffic and mDNS multicast go straight out the uplink
#   L2. Block: they go nowhere, neither out the uplink nor into the tunnel
#
# Tunnels are fake, as in spikes/netroute: a veth pair into a network namespace
# that NATs back out. Each namespace runs a tiny DNS server (dns_server.py) whose
# answer is unique to that tunnel (10.99.<n>.1), so an answer proves which
# server a lookup reached.
#
# Usage:  sudo spikes/dnslan/spike.sh        run every test, then clean up
#         sudo spikes/dnslan/spike.sh down   clean up only (safe to repeat)
#
# Everything it creates is named gate*/gspike* and removed on exit, even on
# failure or Ctrl-C. It temporarily enables IPv4 forwarding (restored after).

set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
HERE=$(cd "$(dirname "$0")" && pwd)
UPLINK=$(ip route show default | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')
GATEWAY=$(ip route show default | awk '{for (i=1;i<NF;i++) if ($i=="via") {print $(i+1); exit}}')
LAN=$(ip -4 route show dev "$UPLINK" scope link | awk '$1 ~ /\// {print $1; exit}')
SYSDNS=$(awk '$1=="nameserver" && $2 !~ /:/ {print $2; exit}' /etc/resolv.conf)
STATE=/run/gate-spike-dns.state
SCOPE=gate-spike-dns-app
STUB=127.0.0.53

pass=0 fail=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '       %s\n' "$*"; }

as_user() {
  runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID \
    DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus "$@"
}

# ---- cleanup -----------------------------------------------------------------

down() {
  pkill -f "$HERE/dns_server.py" 2>/dev/null
  nft delete table inet gate_spike 2>/dev/null
  nft delete table inet gate_spike_dns 2>/dev/null
  nft delete table ip gate_spike_nat 2>/dev/null
  for i in 0 1 2; do
    while ip rule del fwmark 0x10$i table 10$i 2>/dev/null; do :; done
    while ip -6 rule del fwmark 0x10$i table 10$i 2>/dev/null; do :; done
    ip route flush table 10$i 2>/dev/null
    ip -6 route flush table 10$i 2>/dev/null
  done
  for i in 0 1; do
    ip netns del gspike$i 2>/dev/null
    ip link del gate$i 2>/dev/null
  done
  if command -v iptables >/dev/null; then
    while iptables -D FORWARD -i gate+ -j ACCEPT 2>/dev/null; do :; done
    while iptables -D FORWARD -o gate+ -j ACCEPT 2>/dev/null; do :; done
  fi
  as_user systemctl --user stop "$SCOPE.scope" 2>/dev/null
  if [[ -f $STATE ]]; then
    sysctl -qw net.ipv4.ip_forward="$(cat $STATE)"
    rm -f $STATE
  fi
}

if [[ ${1:-} == down ]]; then down; echo "cleaned up"; exit 0; fi
trap down EXIT
trap 'exit 130' INT TERM
down  # start from a clean slate

# ---- helpers -----------------------------------------------------------------

# Start the test app as a transient scope in the user's session, as `gate run`
# would, and print its cgroup path (no leading slash).
start_app() {
  as_user systemctl --user stop "$SCOPE.scope" 2>/dev/null
  as_user systemd-run --user --scope --quiet --unit="$SCOPE" -- sleep 900 >/dev/null 2>&1 &
  for _ in $(seq 50); do
    local cg; cg=$(as_user systemctl --user show -P ControlGroup "$SCOPE.scope" 2>/dev/null)
    [[ -n $cg && -d /sys/fs/cgroup$cg ]] && { echo "${cg#/}"; return; }
    sleep 0.1
  done
  echo "could not start $SCOPE" >&2; exit 1
}

# Run a command inside the app's cgroup.
in_app() { ( echo $BASHPID > "/sys/fs/cgroup/$APP_CG/cgroup.procs" && "$@" ); }

# One A query; prints the answer address, or noanswer/timeout/error:...
query() { python3 -I "$HERE/dns_query.py" "$@"; }

# Puts the app on a route mark, atomically (one nft transaction). `destroy`
# doesn't fail when the element is missing; `add` fails if it exists with
# another value, which would abort the whole transaction.
route_app() {
  nft -f - <<EOF || { echo "route_app $1 failed" >&2; exit 1; }
destroy element inet gate_spike app_route { "$APP_CG" }
add element inet gate_spike app_route { "$APP_CG" : $1 }
EOF
  # nft prints marks zero-padded (0x00000100), so compare as numbers.
  local got; got=$(nft get element inet gate_spike app_route "{ \"$APP_CG\" }" 2>/dev/null | grep -o ': 0x[0-9a-f]*' | tr -d ': ')
  [[ -n $got ]] && (( got == $1 )) || { echo "app is on '$got', expected $1" >&2; exit 1; }
}
unroute_app() { nft delete element inet gate_spike app_route "{ \"$APP_CG\" }" 2>/dev/null; }

packets() { nft list counter inet gate_spike "$1" | awk '/packets/ {for (i=1;i<NF;i++) if ($i=="packets") print $(i+1)}'; }
reset_counters() { nft reset counters table inet gate_spike >/dev/null; }

make_tunnel() {
  local i=$1 ns=gspike$1
  ip netns add $ns
  ip link add gate$i type veth peer name eth0 netns $ns
  ip addr add 10.200.$i.1/30 dev gate$i
  ip link set gate$i up
  sysctl -qw net.ipv4.conf.gate$i.rp_filter=2
  ip -n $ns addr add 10.200.$i.2/30 dev eth0
  ip -n $ns link set lo up
  ip -n $ns link set eth0 up
  ip -n $ns route add default via 10.200.$i.1
  ip netns exec $ns sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
  ip netns exec $ns nft -f - <<'NFT'
table ip nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "eth0" masquerade
  }
}
NFT
  # The tunnel's own DNS server, answering 10.99.<i>.1 to everything.
  ip netns exec $ns python3 -I "$HERE/dns_server.py" 10.200.$i.2 10.99.$i.1 &
}

# Route table for a mark: via a tunnel, else blackhole. Never the main table.
make_table() {
  local mark=$1 table=$2 via=$3
  ip route add default via 10.200.$via.2 dev gate$via table $table
  ip route add blackhole default metric 4000 table $table
  ip -6 route add blackhole default table $table
  ip rule add fwmark $mark table $table priority 100
  ip -6 rule add fwmark $mark table $table priority 100
}

# ---- setup -------------------------------------------------------------------

say "Setup"
for v in UPLINK GATEWAY LAN SYSDNS; do
  [[ -n ${!v} ]] || { echo "couldn't work out $v from this machine's network config" >&2; exit 1; }
done
info "uplink $UPLINK, LAN $LAN, gateway $GATEWAY, system DNS $SYSDNS"
info "systemd-resolved: $(systemctl is-active systemd-resolved 2>/dev/null) (the stub tests send to $STUB either way)"

APP_CG=$(start_app)
LEVEL=$(awk -F/ '{print NF}' <<<"$APP_CG")
info "test app cgroup (level $LEVEL): $APP_CG"

cat /proc/sys/net/ipv4/ip_forward > $STATE
sysctl -qw net.ipv4.ip_forward=1
if command -v iptables >/dev/null; then   # ufw's FORWARD policy is DROP
  iptables -I FORWARD 1 -i gate+ -j ACCEPT
  iptables -I FORWARD 1 -o gate+ -j ACCEPT
fi
make_tunnel 0
make_tunnel 1
make_table 0x100 100 0
make_table 0x101 101 1
make_table 0x102 102 0   # a route whose tunnel provides no DNS server
sleep 0.5                # let the DNS servers bind

nft -f - <<EOF
table inet gate_spike {
  map app_route { typeof socket cgroupv2 level $LEVEL : meta mark; }
  counter dns_gate0 {}
  counter dns_gate1 {}
  counter dns_leak {}
  counter dns_dropped {}
  counter lan_direct {}
  counter lan_tunnel {}
  counter mdns_direct {}
  counter mdns_tunnel {}
  counter leak {}
  counter guard_dropped {}
  counter mcast_dropped {}
  counter bcast_out {}

  chain output {
    type route hook output priority mangle; policy accept;
    ct mark != 0 meta mark set ct mark return   # existing flows keep the route they started on
    # DNS is marked BEFORE the local-destination return, so lookups to the
    # resolved stub (a local address) are caught too. (Decision 9.)
    meta l4proto { tcp, udp } th dport 53 meta mark set socket cgroupv2 level $LEVEL map @app_route ct mark set meta mark return
    fib daddr type local return                 # other loopback / own-address traffic stays local
    meta mark set socket cgroupv2 level $LEVEL map @app_route ct mark set meta mark
  }
  # Runs after nat output (-100), so it sees lookups that were not redirected.
  chain dns_policy {
    type filter hook output priority 0; policy accept;
    meta mark 0x102 meta l4proto { tcp, udp } th dport 53 counter name dns_dropped drop          # no server: fail closed
    meta mark { 0x100, 0x101 } meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 counter name dns_dropped drop  # no IPv6 DNS in these tunnels
  }
  chain count {
    type filter hook postrouting priority 0; policy accept;
    meta mark 0x100 oifname "gate0" meta l4proto { tcp, udp } th dport 53 counter name dns_gate0
    meta mark 0x101 oifname "gate1" meta l4proto { tcp, udp } th dport 53 counter name dns_gate1
    meta mark { 0x100, 0x101, 0x102 } oifname != { "gate0", "gate1", "lo" } meta l4proto { tcp, udp } th dport 53 counter name dns_leak
    meta mark 0x100 oifname "$UPLINK" ip daddr $LAN counter name lan_direct
    meta mark 0x100 oifname "gate0" ip daddr $LAN counter name lan_tunnel
    meta mark 0x100 oifname "$UPLINK" ip daddr 224.0.0.251 counter name mdns_direct
    meta mark 0x100 oifname "gate0" ip daddr 224.0.0.251 counter name mdns_tunnel
    meta mark 0x100 oifname != "lo" ip daddr 255.255.255.255 counter name bcast_out
    # Routed traffic leaving by the uplink that isn't for the LAN: a leak.
    meta mark { 0x100, 0x101, 0x102 } oifname "$UPLINK" ip daddr != $LAN ip daddr != 224.0.0.0/24 counter name leak
    meta mark { 0x100, 0x101, 0x102 } oifname "$UPLINK" meta nfproto ipv6 counter name leak
  }
  # With route_localnet=1 a tunnel peer could reach services listening on
  # 127.0.0.0/8. Drop such packets before conntrack: replies to our redirected
  # lookups still carry the tunnel's address here, so they aren't affected.
  chain guard {
    type filter hook prerouting priority raw; policy accept;
  }
  chain forward_filter {
    type filter hook forward priority 0; policy drop;
    iifname "gate*" accept
    oifname "gate*" accept
  }
}
# Decision 9's redirect: each route's lookups go to its tunnel's DNS server.
table inet gate_spike_dns {
  chain out {
    type nat hook output priority -100; policy accept;
    meta mark 0x100 meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to 10.200.0.2:53
    meta mark 0x101 meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to 10.200.1.2:53
  }
}
table ip gate_spike_nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "gate*" masquerade
    oifname "$UPLINK" ip saddr 10.200.0.0/16 masquerade
  }
}
EOF
[[ $? -eq 0 ]] || { echo "nft ruleset failed to load" >&2; exit 1; }

# ---- DNS tests ---------------------------------------------------------------

say "0. Baseline, before the app has a route"
a=$(in_app query "$SYSDNS" udp speed.cloudflare.com)
[[ $a =~ ^[0-9.]+$ && $a != 10.99.* ]] && ok "app resolves through system DNS ($SYSDNS -> $a)" \
  || bad "baseline lookup via $SYSDNS failed ($a), so later results mean nothing"
a=$(query 10.200.0.2 udp)
[[ $a == 10.99.0.1 ]] && ok "tunnel 0's DNS server answers ($a)" || bad "tunnel 0's DNS server doesn't answer ($a)"

say "D1. Lookup to the resolved stub ($STUB) is redirected into the tunnel"
route_app 0x100
reset_counters
a=$(in_app query $STUB udp)
LOCALNET=0
if [[ $a == 10.99.0.1 ]]; then
  ok "answered by tunnel 0's server ($a)"
else
  info "plain DNAT failed ($a). Likely cause: the packet keeps its loopback source"
  info "(127.0.0.1), which the kernel won't send out a non-loopback device. Retrying"
  info "with route_localnet=1 on the tunnel interfaces:"
  sysctl -qw net.ipv4.conf.gate0.route_localnet=1 net.ipv4.conf.gate1.route_localnet=1
  LOCALNET=1
  a=$(in_app query $STUB udp)
  [[ $a == 10.99.0.1 ]] && ok "answered by tunnel 0's server with route_localnet=1 ($a)" \
    || bad "stub lookup not redirected even with route_localnet=1 ($a)"
fi
n=$(packets dns_gate0)
[[ $n -gt 0 ]] && ok "it left through gate0 ($n packets)" || bad "nothing counted leaving gate0"
[[ $(packets dns_leak) -eq 0 ]] && ok "no DNS leaked out $UPLINK" || bad "$(packets dns_leak) DNS packets leaked"

say "D1b. route_localnet hardening: a tunnel peer can't reach loopback services"
if [[ $LOCALNET -eq 1 ]]; then
  # Listen on a loopback address, then play a malicious tunnel peer that sends
  # a forged packet addressed to it across the tunnel link.
  forged() {
    python3 -I -c 'import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.99",9999)); s.settimeout(2)
try: s.recv(100); print("received")
except socket.timeout: print("nothing")' &
    local l=$!; sleep 0.3
    ip netns exec gspike0 python3 -I "$HERE/inject.py" eth0 "$(cat /sys/class/net/gate0/address)" 10.200.0.2 127.0.0.99 9999
    wait $l
  }
  r=$(forged)
  info "without the guard rule: forged packet $r (a host firewall such as ufw may already drop it; Gate can't rely on one)"
  nft add rule inet gate_spike guard iifname '"gate*"' ip daddr 127.0.0.0/8 counter name guard_dropped drop
  reset_counters
  r=$(forged)
  [[ $r == nothing && $(packets guard_dropped) -gt 0 ]] && ok "with the guard rule the forged packet is dropped" \
    || bad "guard rule: forged packet $r, $(packets guard_dropped) dropped"
  a=$(in_app query $STUB udp)
  [[ $a == 10.99.0.1 ]] && ok "stub lookups still work with the guard in place ($a)" || bad "guard broke stub lookups ($a)"
  a=$(in_app query $STUB tcp)
  [[ $a == 10.99.0.1 ]] && ok "TCP stub lookups too ($a)" || bad "guard broke TCP stub lookups ($a)"
else
  info "not needed: the stub redirect worked without route_localnet"
fi

say "D2. Lookup to another server (the router, $SYSDNS) is redirected too"
reset_counters
a=$(in_app query "$SYSDNS" udp)
[[ $a == 10.99.0.1 ]] && ok "answered by tunnel 0's server, not the router ($a)" || bad "not redirected ($a)"
[[ $(packets dns_leak) -eq 0 ]] && ok "no DNS leaked out $UPLINK" || bad "$(packets dns_leak) DNS packets leaked"

say "D3. DNS over TCP is redirected"
a=$(in_app query $STUB tcp)
[[ $a == 10.99.0.1 ]] && ok "TCP lookup to the stub answered by tunnel 0 ($a)" || bad "TCP stub lookup failed ($a)"
a=$(in_app query "$SYSDNS" tcp)
[[ $a == 10.99.0.1 ]] && ok "TCP lookup to the router answered by tunnel 0 ($a)" || bad "TCP router lookup failed ($a)"

say "D4. After a route switch, new lookups use the new route's server"
route_app 0x101
reset_counters
a=$(in_app query $STUB udp)
[[ $a == 10.99.1.1 ]] && ok "answered by tunnel 1's server ($a)" || bad "expected tunnel 1's answer, got $a"
[[ $(packets dns_gate1) -gt 0 ]] && ok "it left through gate1" || bad "nothing counted leaving gate1"

say "D5. Unrouted apps keep system DNS"
unroute_app
reset_counters
a=$(in_app query "$SYSDNS" udp speed.cloudflare.com)
[[ $a =~ ^[0-9.]+$ && $a != 10.99.* ]] && ok "resolved by the system resolver ($a)" || bad "unrouted lookup broke or was redirected ($a)"
[[ $(( $(packets dns_gate0) + $(packets dns_gate1) )) -eq 0 ]] && ok "nothing went into a tunnel" || bad "unrouted lookup went into a tunnel"

say "D6. A route without a DNS server drops lookups (fail closed)"
route_app 0x102
reset_counters
a1=$(in_app query $STUB udp); a2=$(in_app query "$SYSDNS" udp)
[[ $a1 != 10.99.* && ! $a1 =~ ^[0-9.]+$ ]] && ok "stub lookup got no answer ($a1)" || bad "stub lookup was answered ($a1)"
[[ $a2 != 10.99.* && ! $a2 =~ ^[0-9.]+$ ]] && ok "router lookup got no answer ($a2)" || bad "router lookup was answered ($a2)"
[[ $(packets dns_dropped) -gt 0 ]] && ok "dropped by the policy rule ($(packets dns_dropped) packets)" || bad "nothing counted as dropped"
[[ $(packets dns_leak) -eq 0 ]] && ok "no DNS leaked out $UPLINK" || bad "$(packets dns_leak) DNS packets leaked"

say "D7. IPv6 lookups from a route without IPv6 DNS are dropped"
route_app 0x100
reset_counters
a=$(in_app query 2606:4700:4700::1111 udp)
[[ ! $a =~ ^[0-9.]+$ ]] && ok "no answer ($a)" || bad "IPv6 lookup was answered ($a)"
[[ $(packets dns_leak) -eq 0 && $(packets leak) -eq 0 ]] && ok "nothing leaked out $UPLINK" || bad "IPv6 DNS leaked"
ip -6 route show default 2>/dev/null | grep -q . || info "(this machine has no IPv6 route anyway, so this one is weak evidence)"

# ---- Local network tests -----------------------------------------------------

mdns() { python3 -I -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"gate-spike", ("224.0.0.251", 5353))'; }
bcast() { python3 -I -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1); s.sendto(b"gate-spike", ("255.255.255.255", 9))'; }

say "L0. Baseline: the gateway answers ping"
LAN_OK=1
if ping -c1 -W2 "$GATEWAY" >/dev/null 2>&1; then
  ok "unrouted ping to $GATEWAY works"
else
  info "the gateway doesn't answer ping, so the LAN tests are skipped"
  LAN_OK=0
fi

if [[ $LAN_OK -eq 1 ]]; then
  say "L1. Local network: Allow"
  route_app 0x100
  ip route add "$LAN" dev "$UPLINK" table 100
  ip route add 224.0.0.0/24 dev "$UPLINK" table 100
  reset_counters
  in_app ping -c1 -W2 "$GATEWAY" >/dev/null 2>&1 && ok "app on tunnel 0 pings $GATEWAY" || bad "app can't reach the LAN"
  [[ $(packets lan_direct) -gt 0 ]] && ok "straight out $UPLINK ($(packets lan_direct) packets)" || bad "nothing counted going out $UPLINK"
  [[ $(packets lan_tunnel) -eq 0 ]] && ok "none of it went into the tunnel" || bad "$(packets lan_tunnel) LAN packets went into the tunnel"
  in_app mdns
  [[ $(packets mdns_direct) -gt 0 ]] && ok "mDNS multicast went out $UPLINK" || bad "mDNS multicast didn't go out $UPLINK"
  in_app bcast
  [[ $(packets bcast_out) -gt 0 ]] && ok "limited broadcast went out" || bad "limited broadcast didn't go out"

  say "L2. Local network: Block"
  ip route replace blackhole "$LAN" table 100
  ip route replace blackhole 224.0.0.0/24 table 100
  sleep 1
  reset_counters
  in_app ping -c1 -W2 "$GATEWAY" >/dev/null 2>&1 && bad "app still reached $GATEWAY" || ok "app can't reach $GATEWAY"
  [[ $(( $(packets lan_direct) + $(packets lan_tunnel) )) -eq 0 ]] && ok "no LAN packets left by either the uplink or the tunnel" \
    || bad "LAN packets left ($(packets lan_direct) via $UPLINK, $(packets lan_tunnel) via the tunnel)"
  # A blackhole route doesn't stop multicast or broadcast: when the mark
  # re-routes a packet that already has a source address, the kernel picks the
  # device from that address and skips the route table (the "special hack" in
  # ip_route_output_key_hash_rcu). So Block needs an nftables drop rule.
  in_app mdns 2>/dev/null
  m=$(( $(packets mdns_direct) + $(packets mdns_tunnel) ))
  [[ $m -gt 0 ]] && info "with only a blackhole route, mDNS multicast still left ($m packets): routes can't block it" \
                 || info "with only a blackhole route, mDNS multicast didn't leave (unexpected; the drop rule is tested anyway)"
  nft add rule inet gate_spike dns_policy meta mark 0x100 ip daddr '{ 224.0.0.0/4, 255.255.255.255 }' counter name mcast_dropped drop
  reset_counters
  in_app mdns 2>/dev/null; in_app bcast 2>/dev/null
  [[ $(( $(packets mdns_direct) + $(packets mdns_tunnel) + $(packets bcast_out) )) -eq 0 ]] \
    && ok "with the drop rule, mDNS multicast and limited broadcast went nowhere" \
    || bad "multicast/broadcast still left ($(packets mdns_direct) mDNS, $(packets bcast_out) broadcast)"
  [[ $(packets mcast_dropped) -ge 2 ]] && ok "both were dropped by the rule ($(packets mcast_dropped) packets)" \
    || bad "the rule dropped $(packets mcast_dropped) packets, expected 2"
fi

[[ $LOCALNET -eq 1 ]] && { say "Note"; info "the stub redirect needed route_localnet=1 on the tunnel interfaces"; }

say "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
