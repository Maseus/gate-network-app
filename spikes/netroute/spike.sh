#!/usr/bin/env bash
# Gate networking spike: per-app routing by cgroup, on this machine.
#
# Proves, with real kernel plumbing (nftables + policy routing + conntrack):
#   1. an app's cgroup can be sent down a "tunnel" while it keeps working
#   2. other apps are unaffected
#   3. a restarted app gets a new cgroup, so its old rule no longer matches
#   4. switching an app's route pins existing connections and moves new ones
#   5. killing the tunnel blocks the app instead of leaking it out direct
#
# A "tunnel" here is a veth pair into a private network namespace that NATs back
# out through the normal uplink: the same marks, tables and NAT that a WireGuard
# tunnel uses, minus the encryption.
#
# Usage:  sudo spikes/netroute/spike.sh        run every test, then clean up
#         sudo spikes/netroute/spike.sh down   clean up only (safe to repeat)
#
# Everything it creates is named gate*/gspike* and removed on exit, even on
# failure or Ctrl-C. It temporarily enables IPv4 forwarding (restored after).

set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
UPLINK=$(ip route show default | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')
STATE=/run/gate-spike.state
SCOPE=gate-spike-app
TIMEOUT=6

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
  nft delete table inet gate_spike 2>/dev/null
  nft delete table ip gate_spike_nat 2>/dev/null
  for i in 0 1; do
    while ip rule del fwmark 0x10$i table 10$i 2>/dev/null; do :; done
    while ip -6 rule del fwmark 0x10$i table 10$i 2>/dev/null; do :; done
    ip route flush table 10$i 2>/dev/null
    ip -6 route flush table 10$i 2>/dev/null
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

# Start (or restart) the test app as a transient scope in the user's session,
# exactly how `gate run` would, and print its cgroup path (no leading slash).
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

# HTTPS request to an IP literal (no DNS, so DNS can't confuse the result).
fetch() { curl -s -o /dev/null -m $TIMEOUT -w '%{http_code}' --resolve "$HOST:443:$IP" "https://$HOST/cdn-cgi/trace"; }

# Packets seen by a named counter.
packets() { nft list counter inet gate_spike "$1" | awk '/packets/ {for (i=1;i<NF;i++) if ($i=="packets") print $(i+1)}'; }
counter() { nft list counter inet gate_spike "$1" | awk '/packets/ {for (i=1;i<NF;i++) if ($i=="bytes") print $(i+1)}'; }
reset_counters() {
  nft reset counters table inet gate_spike >/dev/null
  for ns in gspike0 gspike1; do ip netns exec $ns nft reset counters table ip nat >/dev/null 2>&1; done
}
# Bytes of app traffic that arrived inside tunnel $1's namespace.
ns_seen() { ip netns exec gspike$1 nft list counter ip nat seen | awk '/packets/ {for (i=1;i<NF;i++) if ($i=="bytes") print $(i+1)}'; }

make_tunnel() {
  local i=$1 ns=gspike$1
  ip netns add $ns
  ip link add gate$i type veth peer name eth0 netns $ns
  ip addr add 10.200.$i.1/30 dev gate$i
  ip link set gate$i up
  sysctl -qw net.ipv4.conf.gate$i.rp_filter=2   # replies arrive from the internet via gate$i
  ip -n $ns addr add 10.200.$i.2/30 dev eth0
  ip -n $ns link set lo up
  ip -n $ns link set eth0 up
  ip -n $ns route add default via 10.200.$i.1
  ip netns exec $ns sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
  ip netns exec $ns nft -f - <<'NFT'
table ip nat {
  counter seen {}
  chain pre {   # independent proof from inside the tunnel: app traffic arriving here
    type filter hook prerouting priority 0; policy accept;
    iifname "eth0" ip daddr != 10.200.0.0/16 counter name seen
  }
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "eth0" masquerade
  }
}
NFT
  # Route table for this tunnel: via the tunnel, else blackhole. Never the main table.
  ip route add default via 10.200.$i.2 dev gate$i table 10$i
  ip route add blackhole default metric 4000 table 10$i
  ip -6 route add blackhole default table 10$i              # no IPv6 through tunnels: block, don't leak
  ip rule add fwmark 0x10$i table 10$i priority 100
  ip -6 rule add fwmark 0x10$i table 10$i priority 100
}

# ---- setup -------------------------------------------------------------------

say "Setup"
HOST=speed.cloudflare.com
IP=$(getent ahostsv4 $HOST | awk 'NR==1 {print $1}')
[[ -n $IP ]] || { echo "can't resolve $HOST; are you online?" >&2; exit 1; }
info "uplink $UPLINK, test host $HOST ($IP)"
info "existing nft tables: $(nft list tables | awk '{print $2"/"$3}' | paste -sd' ')"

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

nft -f - <<EOF
table inet gate_spike {
  # app cgroup -> route mark. This is what gated would maintain.
  map app_route { typeof socket cgroupv2 level $LEVEL : meta mark; }
  counter via_gate0 {}
  counter via_gate1 {}
  counter new_gate0 {}   # first packet of each new connection only, so
  counter new_gate1 {}   # closing packets of older pinned flows don't count
  counter leak {}

  chain output {
    type route hook output priority mangle; policy accept;
    fib daddr type local return                 # loopback / own addresses stay local
    ct mark != 0 meta mark set ct mark return   # existing flows keep the route they started on
    meta mark set socket cgroupv2 level $LEVEL map @app_route ct mark set meta mark
  }
  # Count in postrouting, where the interface is final. (In the output hook, oifname is
  # still the device chosen *before* the mark re-routed the packet, and the socket
  # expression isn't allowed in postrouting, so these count by route mark.)
  # Only local traffic Gate routed carries a mark; forwarded packets have mark 0.
  chain count {
    type filter hook postrouting priority 0; policy accept;
    ct state new meta mark 0x100 oifname "gate0" counter name new_gate0
    ct state new meta mark 0x101 oifname "gate1" counter name new_gate1
    meta mark 0x100 oifname "gate0" counter name via_gate0
    meta mark 0x101 oifname "gate1" counter name via_gate1
    meta mark { 0x100, 0x101 } oifname != { "gate0", "gate1" } counter name leak  # routed, but left by the wrong door
  }
  chain forward_filter {   # "fwd" is an nft keyword
    type filter hook forward priority 0; policy drop;
    iifname "gate*" accept
    oifname "gate*" accept
  }
}
table ip gate_spike_nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "gate*" masquerade                         # app traffic takes the tunnel's address
    oifname "$UPLINK" ip saddr 10.200.0.0/16 masquerade # the fake VPN exit leaves via the uplink
  }
}
EOF
[[ $? -eq 0 ]] || { echo "nft ruleset failed to load" >&2; exit 1; }

# ---- tests -------------------------------------------------------------------

say "0. Baseline: the test app works before it has a route"
code=$(in_app fetch)
[[ $code == 200 ]] && ok "app reaches $HOST directly (HTTP $code)" || bad "baseline fetch failed (HTTP $code), so later results mean nothing"
reset_counters

say "1. App routed through tunnel 0"
nft add element inet gate_spike app_route "{ \"$APP_CG\" : 0x100 }"
code=$(in_app fetch)
[[ $code == 200 ]] && ok "app still works through the tunnel (HTTP $code)" || bad "app fetch through tunnel failed (HTTP $code)"
v=$(counter via_gate0); l=$(counter leak)
[[ $v -gt 0 ]] && ok "its traffic went out gate0 ($v bytes)" || bad "nothing counted on gate0"
s=$(ns_seen 0)
[[ $s -gt 0 ]] && ok "and arrived inside the tunnel's namespace ($s bytes)" || bad "nothing arrived inside the tunnel namespace"
[[ $l -eq 0 ]] && ok "nothing leaked out $UPLINK" || bad "$l bytes leaked out $UPLINK"

say "2. Other apps are unaffected"
sleep 1   # let test 1's connection finish closing
reset_counters
code=$(fetch)
[[ $code == 200 ]] && ok "an unrouted process still works (HTTP $code)" || bad "unrouted process failed (HTTP $code)"
n=$(packets new_gate0); v=$(counter via_gate0)
[[ $n -eq 0 ]] && ok "and none of its connections went into the tunnel" || bad "$n new connection(s) of other traffic went into the tunnel"
[[ $v -gt 0 ]] && info "($v bytes on gate0 were closing packets of the app's earlier, pinned connection)"

say "3. Restarted app gets a new cgroup"
OLD_ID=$(stat -c %i "/sys/fs/cgroup/$APP_CG")
APP_CG=$(start_app)
NEW_ID=$(stat -c %i "/sys/fs/cgroup/$APP_CG")
info "cgroup id $OLD_ID -> $NEW_ID (same path)"
sleep 1   # let the previous connections finish closing
reset_counters
code=$(in_app fetch)
n=$(packets new_gate0); v=$(counter via_gate0)
if [[ $n -eq 0 ]]; then
  ok "old rule no longer matches the restarted app (gated must re-add on every UnitNew)"
  info "it went out direct (HTTP $code); under the Block policy this is where it would be dropped"
else
  bad "old rule still matched the new cgroup: $n new connection(s), $v bytes via gate0"
fi
info "map holds $(nft list map inet gate_spike app_route | grep -o ' : 0x' | wc -l) element(s); the old cgroup's id is stale and can't be deleted by path any more"
nft add element inet gate_spike app_route "{ \"$APP_CG\" : 0x100 }"
reset_counters
code=$(in_app fetch); n=$(packets new_gate0)
[[ $code == 200 && $n -gt 0 ]] && ok "re-adding the element routes it again" || bad "re-added element didn't route (HTTP $code, $n new connections via gate0)"

say "4. Switching route pins existing connections, moves new ones"
reset_counters
in_app curl -s -o /dev/null -m 40 --limit-rate 150k --resolve "$HOST:443:$IP" "https://$HOST/__down?bytes=8000000" &
DL=$!
sleep 3
# Atomic switch (one nft transaction): no window where new flows are unmarked.
nft -f - <<EOF
delete element inet gate_spike app_route { "$APP_CG" }
add element inet gate_spike app_route { "$APP_CG" : 0x101 }
EOF
a0=$(counter via_gate0); sleep 3; b0=$(counter via_gate0)
code=$(in_app fetch); n1=$(packets new_gate1)
[[ $b0 -gt $a0 ]] && ok "running download kept flowing on gate0 after the switch (+$((b0-a0)) bytes in 3 s)" \
                  || bad "running download stopped on gate0 after the switch"
[[ $code == 200 && $n1 -gt 0 ]] && ok "a new connection used gate1 (HTTP $code)" || bad "new connection didn't use gate1 (HTTP $code, $n1 new connections)"

say "5. Killing the tunnel blocks instead of leaking"
reset_counters
ip netns del gspike1   # tunnel 1 dies; its veth (gate1) goes with it
sleep 0.5
info "table 101 now: $(ip route show table 101 | paste -sd';')"
code=$(in_app fetch)
[[ $code != 200 ]] && ok "app on the dead route is blocked (curl: ${code:-none})" || bad "app still got out after its tunnel died"
l=$(counter leak)
[[ $l -eq 0 ]] && ok "zero bytes leaked out $UPLINK" || bad "$l bytes leaked out $UPLINK"
code=$(fetch)
[[ $code == 200 ]] && ok "other apps still work (HTTP $code)" || bad "other apps broke (HTTP $code)"
a0=$(counter via_gate0); sleep 2; b0=$(counter via_gate0)
if kill -0 $DL 2>/dev/null && [[ $b0 -gt $a0 ]]; then
  ok "the download pinned to tunnel 0 is still running"
else
  info "(the pinned download had already finished or stopped)"
fi
kill $DL 2>/dev/null; wait $DL 2>/dev/null

say "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
