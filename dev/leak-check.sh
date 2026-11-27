#!/usr/bin/env bash
# Roadmap 5.4: the end-to-end leak check, with you at the browser. Puts only
# Firefox on a real WireGuard route (your .conf), counts every Firefox
# packet that leaves *not* through the tunnel while you go through
# docs/leak-checklist.md, cuts the tunnel during a download, and reports.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   (start Firefox from the launcher)
#   sudo dev/leak-check.sh ~/Downloads/your-config.conf
#
# Everything else stays on Allow direct. While it runs: its own gated (temp
# state and socket), Gate's nftables table and rules, a gate-* interface,
# and a table `inet gate_leakwatch` with the counters. All removed on exit,
# even on failure or Ctrl-C; Firefox goes back to its normal connection
# (reload tabs). The config is read as you and kept root-only in the temp
# state. Nothing printed contains a key.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
CONF=${1:?usage: sudo dev/leak-check.sh PATH/TO/CONFIG.conf}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
runuser -u "$USER_NAME" -- test -r "$CONF" || { echo "$CONF isn't readable by $USER_NAME" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }
grep -q ': gate-' <<<"$(ip -o link)" && { echo "gate-* interfaces already exist; not touching them" >&2; exit 1; }

APPS=/sys/fs/cgroup/user.slice/user-$USER_ID.slice/user@$USER_ID.service/app.slice
TMP=$(mktemp -d /tmp/gate-leak.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }
pause() { printf '\n  \033[1m%s\033[0m ' "$*"; read -r _; }

cleanup() {
  say "Cleaning up"
  nft delete table inet gate_leakwatch 2>/dev/null
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there" || ok "no gate-* interface left; Firefox is back on your normal connection (reload its tabs)"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
snap() { as_user "$GATECTL" json; }
route() { snap | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); v=r.get(sys.argv[2]); print("" if v is None else v)' "$ID" "$1"; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
route_is() { [[ $(route status) == "$1" ]]; }
firefox_cgroups() { find "$APPS" -maxdepth 1 -type d \( -name 'app-firefox*' -o -name 'app-flatpak-org.mozilla.firefox*' \) -printf '%P\n' 2>/dev/null | sort; }
# What leaked, grouped: interface, packet mark, connection mark, protocol, port.
leaks() { nft -j list set inet gate_leakwatch leaks 2>/dev/null | python3 -I -c '
import json, sys
def mark(m):
    if m == 0: return "unmarked"
    if m == 0x4761ffff: return "blocked"
    if m == 0x47620000: return "tunnel-own"
    if m >> 16 == 0x4761: return "route-%04x" % (m & 0xffff)
    return hex(m)
rows = []
for o in json.load(sys.stdin)["nftables"]:
    for e in o.get("set", {}).get("elem", []):
        iface, m, ct, proto, port = e["elem"]["val"]["concat"]
        rows.append((e["elem"]["counter"]["packets"], iface, mark(m), mark(ct), proto, port))
for n, iface, m, ct, proto, port in sorted(rows, reverse=True)[:15]:
    print("    %6d packets  out %-8s  mark %-11s  connection %-11s  %s %s" % (n, iface, m, ct, proto, port))'; }
counter() { nft -j list counter inet gate_leakwatch "$1" 2>/dev/null | python3 -I -c 'import json,sys; c=[o["counter"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0]; print(c["packets"], c["bytes"])'; }

say "Setting up"
if [[ -z $(firefox_cgroups) ]]; then
  info "Firefox doesn't seem to be running in its own app (start it from the launcher, not a terminal)."
  pause "Start Firefox from the launcher, then press Enter."
fi
CGS=$(firefox_cgroups)
[[ -n $CGS ]] || { bad "no Firefox app found under $APPS"; exit 1; }
info "Firefox runs in: $(echo $CGS)"
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }

REPLY=$(as_user python3 -I -c '
import json, os, sys
path = sys.argv[1]
print(json.dumps({"cmd": "addRoute", "kind": "wg", "name": "", "config": {"fileName": os.path.basename(path), "text": open(path).read()}}))
' "$CONF" | as_user "$GATECTL" send - 2>&1)
ID=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
[[ -n $ID ]] || { bad "import refused: $REPLY"; exit 1; }
as_user "$GATECTL" send "{\"cmd\":\"setConnectMode\",\"id\":\"$ID\",\"mode\":\"always\"}" >/dev/null
wait_until 30 route_is up || { bad "the route didn't come up: $(route error)"; exit 1; }
IFACE=$(python3 -I -c 'import json,sys; print("gate-%04x" % json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$ID")
ok "route $ID is up on $IFACE ($(route latency) ms)"

# Firefox, as gated lists it (detected from its cgroup, 4.4).
ffid() { snap | python3 -I -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["apps"] if a["appId"] in ("firefox", "org.mozilla.firefox")), ""))'; }
# A function, so wait_until checks it again on every try.
has_ff() { [[ -n $(ffid) ]]; }
wait_until 20 has_ff || { bad "gated doesn't list Firefox"; exit 1; }
FF=$(ffid)

# The leak watch. Two steps, because nftables can't do it in one: only
# output chains can tell which cgroup a packet comes from, but there the
# outgoing interface is still the one chosen *before* Gate's mark
# re-routes the packet (the first run counted every tunnelled packet as
# leaked). So an output chain tags Firefox's connections with a conntrack
# label (Gate doesn't use labels), after Gate's own rules (priority 300:
# what Gate drops is never tagged), and a postrouting chain counts tagged
# packets by where they really leave: through the tunnel, out any other
# interface (leaked), or DNS to the local resolver (a lookup that went
# around the tunnel; resolved would forward it the normal way).
# WireGuard encrypts a packet in place, so the encrypted packet still points
# at Firefox's socket: it gets the label too. Those carry the tunnel's own
# mark and go to the server's UDP port, the way they should, so they're
# counted apart, as "encrypted" (the third run found that).
LABEL=101
TUNNEL_MARK=0x47620000  # ruleset::TUNNEL_MARK
{
  echo "table inet gate_leakwatch {"
  echo "  counter via_tunnel {}"
  echo "  counter leaked {}"
  echo "  counter dns_local {}"
  echo "  counter encrypted {}"
  # Each leaked packet by (interface, its mark, its connection's mark,
  # protocol, port), to tell what it was.
  echo "  set leaks {"
  echo "    type iface_index . mark . mark . inet_proto . inet_service"
  echo "    size 65535"
  echo "    flags dynamic"
  echo "    counter"
  echo "  }"
  echo "  chain tag {"
  echo "    type filter hook output priority 300; policy accept;"
  for cg in $CGS; do
    echo "    socket cgroupv2 level 5 \"user.slice/user-$USER_ID.slice/user@$USER_ID.service/app.slice/$cg\" ct label set $LABEL"
  done
  echo "  }"
  echo "  chain count {"
  echo "    type filter hook postrouting priority 300; policy accept;"
  echo "    ct label $LABEL meta mark $TUNNEL_MARK counter name encrypted return"
  echo "    ct label $LABEL oifname \"$IFACE\" counter name via_tunnel"
  echo "    ct label $LABEL oifname \"lo\" th dport 53 counter name dns_local"
  echo "    ct label $LABEL oifname != { \"lo\", \"$IFACE\" } add @leaks { meta oif . meta mark . ct mark . meta l4proto . th dport } counter name leaked"
  echo "  }"
  echo "}"
} > "$TMP/leakwatch.nft"
as_user "$GATECTL" send "{\"cmd\":\"moveApp\",\"appId\":\"$FF\",\"routeId\":\"$ID\"}" >/dev/null
sleep 2  # packets already on their way when it moved
nft -f "$TMP/leakwatch.nft" || { bad "couldn't load the leak watch"; exit 1; }
ok "Firefox is on the route; the leak watch is counting"
info "(Watch it in the app if you like: GATE_SOCKET=$GATE_SOCKET npm run tauri dev)"

say "Checks 1-5 (docs/leak-checklist.md)"
cat <<EOF
  In Firefox (reload any open tabs first):
    1. https://ipleak.net             the tunnel's exit, never your own address
    2. https://www.dnsleaktest.com    Extended test: only the provider's resolvers
    3. https://browserleaks.com/webrtc  public address = the tunnel's
    4. https://test-ipv6.com          no IPv6 (blocked on tunnel routes until 7.7)
  In a terminal:
    5. curl -s https://ifconfig.me    still your own address (only Firefox is routed)
EOF
pause "Press Enter when you've done 1-5."
read -r tp tb < <(counter via_tunnel)
read -r lp lb < <(counter leaked)
read -r dp db < <(counter dns_local)
info "so far: through the tunnel $tp packets ($tb bytes), leaked $lp, DNS to the local resolver $dp"

say "Check 6: the tunnel is cut during a download"
info "Start a big download in Firefox, e.g. https://nbg1-speed.hetzner.com/1GB.bin"
pause "Press Enter once it's running, to cut the tunnel."
before_l=$(counter leaked | cut -d' ' -f1)
run ip link del "$IFACE"
info "The download should stall. The route notices, retries, and comes back"
info "(Always on); the download may then resume. It must never carry on at"
info "your normal speed while the tunnel is gone."
if wait_until 30 route_is failed; then info "route: down ($(route error))"; fi
if wait_until 60 route_is up; then info "route: back up on a new $IFACE"; else info "route: still $(route status)"; fi
pause "Press Enter when you've watched the download (stalled, then maybe resumed)."
after_l=$(counter leaked | cut -d' ' -f1)
(( after_l == before_l )) && ok "nothing leaked while the tunnel was cut" || { bad "$((after_l - before_l)) packets leaked while the tunnel was cut:"; leaks; }

say "Check 7: the report"
[[ $(firefox_cgroups) == "$CGS" ]] || info "NOTE: Firefox's cgroups changed while this ran (restarted?); packets from the new one weren't counted"
read -r tp tb < <(counter via_tunnel)
read -r lp lb < <(counter leaked)
read -r dp db < <(counter dns_local)
read -r ep eb < <(counter encrypted)
info "encrypted tunnel packets to the server: $ep ($eb bytes); fine, that's the tunnel itself"
(( tp > 0 )) && ok "through the tunnel: $tp packets ($tb bytes)" || bad "nothing went through the tunnel: was Firefox used?"
(( lp == 0 )) && ok "leaked: 0 packets" || { bad "leaked: $lp packets ($lb bytes) left Firefox other than through the tunnel:"; leaks; }
(( dp == 0 )) && ok "DNS to the local resolver: 0" || bad "DNS to the local resolver: $dp packets (lookups went around the tunnel)"
info "Now fill in the Results table in docs/leak-checklist.md with what the sites showed."
[[ $fail -eq 0 ]]
