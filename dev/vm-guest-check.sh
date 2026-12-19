#!/usr/bin/env bash
# Roadmap 8.5: the checks inside a throwaway VM, one phase at a time.
# dev/vm-check.sh copies this in and runs it; it isn't meant for a machine
# you use (phases change the bootloader and remove packages).
#
#   sudo vm-guest-check.sh installed       the package is in, nothing started
#   sudo vm-guest-check.sh enable          turn Gate on, as its message says
#   vm-guest-check.sh routing              as the login user: an app is seen,
#                                          Allow direct passes, Block blocks
#   vm-guest-check.sh openvpn              as the login user: an OpenVPN route with the
#                                          distribution's openvpn, to a server in the VM
#   vm-guest-check.sh tor                  as the login user: a Tor route with the
#                                          distribution's tor, through the Tor network
#   sudo vm-guest-check.sh rebooted        after a reboot: the boot lock, then gated
#   sudo vm-guest-check.sh set-ipv6-off    adds ipv6.disable=1 to the kernel's command line
#   sudo vm-guest-check.sh ipv6-off        after that boot: the ruleset loaded (8.0d)
#   sudo vm-guest-check.sh kernel-current  exits 1 if the running kernel's modules are gone
#   sudo vm-guest-check.sh removed         the package is gone: nothing of Gate's left
#
# Prints PASS/FAIL/NOTE lines; exits non-zero if anything failed.
set -uo pipefail
PHASE=${1:?phase}
pass=0 fail=0
ok()   { echo "  PASS $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL $*"; fail=$((fail+1)); }
info() { echo "  NOTE $*"; }
# A failed check shows the last line the command printed.
check() { local what=$1 out; shift; if out=$("$@" 2>&1); then ok "$what"; else out=$(tail -1 <<<"$out"); bad "$what${out:+: $out}"; fi; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
finish() { echo "  ($PHASE: $pass passed, $fail failed)"; [[ $fail -eq 0 ]]; exit $?; }

table_in() { nft list table inet gate; }
no_table() { ! grep -qx 'table inet gate' <<<"$(nft list tables inet 2>/dev/null)"; }
socket_up() { [[ -S /run/gate/gated.sock ]] && systemctl is-active --quiet gated; }
# An HTTP status from the internet, or 000.
fetch() { curl -s -o /dev/null -m 10 -w '%{http_code}' https://example.com 2>/dev/null || true; }
reaches() { [[ $1 =~ ^[23] ]]; }

# A route ($ID) and the apps, as gated sees them, for the login user.
json() { gatectl json 2>/dev/null; }
field() { json | python3 -I -c 'import json,sys; r=next((r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]), {}); v=r.get(sys.argv[2]); print("" if v is None else v)' "$ID" "$1"; }
send() { gatectl send "$1" 2>&1; }
# Gate's own id for an app (commands take that, not `cli:curl`).
record() { json | python3 -I -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["apps"] if a["appId"] == sys.argv[1]), ""))' "$1"; }
known() { [[ -n $(record cli:curl) && -n $(record cli:python3) ]]; }
settled() { [[ $(field status) =~ ^(up|failed)$ ]]; }
is_up() { [[ $(field status) == up ]]; }
# After a failure, a route carries traffic once it has been up for 10 s
# (decision 3); its apps are blocked until then.
in_use() { [[ $(field status) == up && $(field settling) == False ]]; }
not_up() { [[ $(field status) =~ ^(failed|connecting)$ ]]; }

case $PHASE in
installed)
  for f in /usr/bin/gate-app /usr/bin/gated /usr/bin/gatectl /usr/bin/gate \
           /usr/lib/systemd/system/gated.service /usr/lib/systemd/system/gate-lock.service \
           /usr/share/polkit-1/actions/app.gate.policy /usr/share/applications/gate-app.desktop \
           /usr/share/doc/gate/recovery.md /usr/lib/gate/package-hook; do
    check "installed: $f" test -e "$f"
  done
  check "gated isn't enabled (decision 21)" bash -c '[[ $(systemctl is-enabled gated) == disabled ]]'
  check "the boot lock isn't enabled" bash -c '[[ $(systemctl is-enabled gate-lock) == disabled ]]'
  check "gated isn't running" bash -c '! systemctl is-active --quiet gated'
  check "no Gate rules in the kernel" no_table
  missing=$(ldd /usr/bin/gate-app /usr/bin/gated | grep 'not found' || true)
  check "every library the app and gated need is there${missing:+: $missing}" test -z "$missing"
  check "gated runs (--help)" /usr/bin/gated --help
  if command -v pkaction >/dev/null; then
    check "polkit knows the app's action (app.gate.dns-fix)" pkaction --action-id app.gate.dns-fix
  else
    bad "no pkaction: polkit isn't installed"
  fi
  if command -v desktop-file-validate >/dev/null; then
    check "the desktop entry is valid" desktop-file-validate /usr/share/applications/gate-app.desktop
  fi
  check "the network works before Gate is on" reaches "$(fetch)"
  ;;
enable)
  check "systemctl enable --now gated gate-lock" systemctl enable --now gated gate-lock
  check "gated is up, its socket there" wait_until 30 socket_up
  check "Gate's rules are in" wait_until 20 table_in
  ;;
routing)
  [[ $EUID -ne 0 ]] || { bad "routing runs as the login user, not root"; finish; }
  check "gatectl reaches gated as $(id -un) (uid $(id -u))" gatectl status
  check "policy Allow direct" gatectl send '{"cmd":"setPolicy","policy":"direct"}'
  code=$(gate run curl -s -o /dev/null -m 10 -w '%{http_code}' https://example.com || true)
  check "under Allow direct, an app reaches the internet ($code)" reaches "$code"
  seen() { grep -q '"cli:curl"' <<<"$(json)"; }
  check "gated saw it as an app (cli:curl)" wait_until 10 seen
  check "policy Block" gatectl send '{"cmd":"setPolicy","policy":"block"}'
  sleep 2
  code=$(gate run curl -s -o /dev/null -m 8 -w '%{http_code}' https://example.com || true)
  check "under Block, an app with no route has no network ($code)" test "${code:-000}" = 000
  code=$(fetch)
  check "nor this login session ($code; this SSH connection itself still works)" test "${code:-000}" = 000
  check "back to Allow direct" gatectl send '{"cmd":"setPolicy","policy":"direct"}'
  sleep 2
  code=$(gate run curl -s -o /dev/null -m 10 -w '%{http_code}' https://example.com || true)
  check "and the app reaches the internet again ($code)" reaches "$code"
  ;;
openvpn)
  # The server runs in this VM, in a network namespace of its own: no
  # account or outside server needed. Behind it, reachable only through
  # the tunnel, are a web server (198.51.100.7, says who asked) and a DNS
  # server that gives that address for every name.
  [[ $EUID -ne 0 ]] || { bad "openvpn runs as the login user, not root"; finish; }
  D=$(mktemp -d /tmp/gate-vpn.XXXX) NS=gatevpn ID=
  chmod 755 "$D"
  # The tunnel carries IPv6 too (7.7), unless this boot has none.
  V6=; [[ -e /proc/sys/net/ipv6 ]] && V6=1
  SITE6=2001:db8:c6::7
  v6_last_resort() { grep -q '^33000:' <<<"$(ip -6 rule)"; }
  auth_failed() { [[ $(field status) == failed && $(field errorKind) == auth ]]; }
  gate_openvpn() { pgrep -f -- '--dev gate-' | head -1; }
  vpn_start() { sudo ip netns exec $NS "$D/ovpn-server" --config "$D/server.conf" >>"$D/server.log" 2>&1 </dev/null & }
  vpn_stop() { sudo pkill -f -- "^$D/ovpn-server"; }
  server_up() { grep -q 'inet 10\.8\.0\.1/' <<<"$(sudo ip -n $NS -o addr show 2>/dev/null)"; }
  system_dns() { sha256sum /etc/resolv.conf; resolvectl dns 2>/dev/null | grep -v gate; }
  tidy() {
    for app in cli:curl cli:python3; do send "{\"cmd\":\"moveApp\",\"appId\":\"$(record "$app")\",\"routeId\":null}" >/dev/null; done
    [[ -n $ID ]] && send "{\"cmd\":\"deleteRoute\",\"id\":\"$ID\"}" >/dev/null
    sudo ip netns pids $NS 2>/dev/null | xargs -r sudo kill 2>/dev/null
    sleep 1
    sudo ip netns del $NS 2>/dev/null
    sudo rm -rf "$D"
  }
  trap tidy EXIT

  BIN=$(PATH=$PATH:/usr/sbin command -v openvpn) || { bad "openvpn isn't installed"; finish; }
  info "$("$BIN" --version | sed -n '1s/^\(OpenVPN [0-9.]*\).*/\1/p') ($BIN)"

  # A CA, the server's certificate, a tls-crypt key, and both ends' files.
  make_files() (
    set -e
    cd "$D"
    umask 022
    ec="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    openssl req -x509 $ec -keyout ca.key -out ca.crt -days 2 -subj /CN=gate-vm-ca
    openssl req $ec -keyout srv.key -out srv.csr -subj /CN=server
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' >ext
    openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out srv.crt -days 2 -extfile ext
    "$BIN" --genkey tls-crypt tc.key
    # A copy under another name: SELinux (Fedora) may confine the packaged
    # one. Gate's end runs the packaged one, confined as it comes.
    cp "$BIN" ovpn-server
    printf '#!/bin/sh\n{ read -r u; read -r p; } <"$1"\n[ "$u" = alice ] && [ "$p" = right-password ]\n' >check-pass
    chmod 755 check-pass ovpn-server
    cat >server.conf <<EOF
dev tun0
proto udp
port 1194
topology subnet
server 10.8.0.0 255.255.255.0
${V6:+server-ipv6 fd00:8::/64}
ca $D/ca.crt
cert $D/srv.crt
key $D/srv.key
dh none
tls-crypt $D/tc.key
verify-client-cert none
script-security 2
auth-user-pass-verify $D/check-pass via-file
username-as-common-name
push "dhcp-option DNS 10.8.0.1"
push "redirect-gateway def1"
push "route 198.51.100.0 255.255.255.0"
keepalive 1 4
disable-dco
verb 3
EOF
    {
      printf 'client\ndev tun\nproto udp\nremote 192.0.2.1 1194\nnobind\nremote-cert-tls server\nauth-user-pass\n'
      echo '<ca>'; cat ca.crt; echo '</ca>'
      echo '<tls-crypt>'; cat tc.key; echo '</tls-crypt>'
    } >client.ovpn
    cat >behind.py <<'EOF'
import http.server, socket, sys, threading
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        q, who = s.recvfrom(512)
        end = q.index(0, 12) + 5
        a = q[end - 4:end - 2] == b"\0\1"
        r = q[:2] + b"\x81\x80\0\1" + (b"\0\1" if a else b"\0\0") + b"\0\0\0\0" + q[12:end]
        if a:
            r += b"\xc0\x0c\0\1\0\1\0\0\0\x05\0\4" + socket.inet_aton("198.51.100.7")
        s.sendto(r, who)
class Who(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("from " + self.client_address[0]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
class V6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
threading.Thread(target=dns, daemon=True).start()
if len(sys.argv) > 1:
    threading.Thread(target=V6((sys.argv[1], 80), Who).serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("198.51.100.7", 80), Who).serve_forever()
EOF
    # What an app does with a plain DNS lookup: ask resolv.conf's server.
    cat >lookup.py <<'EOF'
import socket
ns = next(l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver"))
s = socket.socket(socket.AF_INET6 if ":" in ns else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(b"\x47\x61\1\0\0\1\0\0\0\0\0\0\x0agate-check\4test\0\0\1\0\1", (ns, 53))
print(socket.inet_ntoa(s.recv(512)[-4:]))
EOF
  )
  make_files >"$D/setup.log" 2>&1
  [[ -s $D/lookup.py ]] || { bad "couldn't make the test server's files: $(tail -3 "$D/setup.log")"; finish; }

  sudo ip netns add $NS
  sudo ip link add gatevpn0 type veth peer name eth0 netns $NS
  sudo ip addr add 192.0.2.2/24 dev gatevpn0
  sudo ip link set gatevpn0 up
  sudo ip -n $NS link set lo up
  sudo ip -n $NS addr add 198.51.100.7/32 dev lo
  [[ -z $V6 ]] || sudo ip -n $NS addr add $SITE6/128 dev lo nodad
  sudo ip -n $NS addr add 192.0.2.1/24 dev eth0
  sudo ip -n $NS link set eth0 up
  vpn_start
  sudo ip netns exec $NS python3 "$D/behind.py" ${V6:+$SITE6} >"$D/behind.log" 2>&1 </dev/null &
  wait_until 20 server_up || { bad "the check's own VPN server didn't start: $(tail -3 "$D/server.log")"; finish; }

  MAIN=$(ip -4 route show table main)
  DNS_BEFORE=$(system_dns)
  app() { gate run curl -s -m 6 "$@" 2>/dev/null; }
  check "policy Allow direct" gatectl send '{"cmd":"setPolicy","policy":"direct"}'
  # Both apps have to be known before they can be moved.
  app -o /dev/null https://example.com
  gate run python3 -c 'import time; time.sleep(3)' >/dev/null 2>&1
  check "gated knows both apps the check uses" wait_until 10 known
  got=$(app http://198.51.100.7/)
  check "without the route, what's behind the server can't be reached${got:+ ($got)}" test -z "$got"

  reply=$(python3 -I -c 'import json,sys; print(json.dumps({"cmd": "addRoute", "kind": "ovpn", "name": "VM check", "config": {"fileName": "client.ovpn", "text": open(sys.argv[1]).read()}}))' "$D/client.ovpn" | gatectl send - 2>&1)
  ID=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$reply")
  [[ -n $ID ]] && ok "the profile was imported" || { bad "the import was refused: $reply"; finish; }
  creds() { send "{\"cmd\":\"setCredentials\",\"id\":\"$ID\",\"credentials\":{\"username\":\"alice\",\"password\":\"$1\"}}" >/dev/null; }
  # Kept up, and retried, whether or not an app on it is running (a new
  # route connects on demand).
  check "set to Always" gatectl send "{\"cmd\":\"setConnectMode\",\"id\":\"$ID\",\"mode\":\"always\"}"
  creds wrong-password
  send "{\"cmd\":\"connect\",\"id\":\"$ID\"}" >/dev/null
  sleep 1
  wait_until 80 settled
  auth_failed && ok "a wrong password is a sign-in error" || bad "a wrong password gave $(field status) / $(field errorKind): $(field error)"
  creds right-password
  send "{\"cmd\":\"connect\",\"id\":\"$ID\"}" >/dev/null
  wait_until 80 is_up && ok "the route is up with the right one" \
    || { bad "the route isn't up: $(field status) / $(field errorKind): $(field error)"; finish; }

  P=$(gate_openvpn)
  if [[ -n $P ]]; then
    want=$(getent passwd openvpn >/dev/null && echo openvpn || echo nobody)
    who=$(ps -o user= -p "$P")
    check "openvpn runs as $want (is: $who)" test "$who" = "$want"
    check "openvpn holds CAP_NET_ADMIN alone" test "$(awk '/^CapEff/{print $2}' "/proc/$P/status")" = 0000000000001000
  else
    bad "no openvpn process of Gate's found"
  fi
  check "the main routing table is unchanged (pushed routes ignored)" test "$(ip -4 route show table main)" = "$MAIN"
  check "the system's DNS is unchanged" test "$(system_dns)" = "$DNS_BEFORE"

  for app in cli:curl cli:python3; do
    check "$app moved to the route" gatectl send "{\"cmd\":\"moveApp\",\"appId\":\"$(record "$app")\",\"routeId\":\"$ID\"}"
  done
  check "in use after its 10 stable seconds (decision 3)" wait_until 40 in_use
  sleep 1
  got=$(app http://198.51.100.7/)
  check "the app's traffic goes through the tunnel (${got:-no answer})" grep -q '^from 10\.8\.0\.' <<<"$got"
  if [[ -n $V6 ]]; then
    info "this network's own IPv6: $(ip -6 route show default | grep . || echo none)"
    check "the last-resort IPv6 route is there (decision 23)" v6_last_resort
    got=$(app "http://[$SITE6]/")
    check "its IPv6 goes through the tunnel (${got:-no answer})" grep -q '^from fd00:8::' <<<"$got"
    # The case that needs the last resort: a network without IPv6.
    # (Deleting it as printed fails where that ends in "expires 1674sec".)
    while sudo ip -6 route del default 2>/dev/null; do :; done
    no_v6_uplink() { [[ -z $(ip -6 route show default) ]]; }
    check "this network's IPv6 default route removed" no_v6_uplink
    got=$(app "http://[$SITE6]/")
    check "also without IPv6 on this network (${got:-no answer})" grep -q '^from fd00:8::' <<<"$got"
    t=$SECONDS
    got=$(curl -s -m 10 "http://[$SITE6]/")
    check "and still removed after those (no new router advertisement)" no_v6_uplink
    check "an app not on the route has no IPv6 there, and learns it at once ($((SECONDS - t)) s)" test -z "$got" -a $((SECONDS - t)) -le 1
  else
    check "no IPv6 in this kernel: no last-resort route" test ! -e /proc/sys/net/ipv6
  fi
  got=$(gate run python3 "$D/lookup.py" 2>&1 | tail -1)
  check "its DNS lookups go to the VPN's server ($got)" test "$got" = 198.51.100.7
  # Where names are looked up through systemd-resolved, not port 53:
  # decision 16's fix, as the app offers it.
  fixed=
  if grep -Eq '^hosts:.*\bresolve\b' /etc/nsswitch.conf; then
    check "gated --dns-fix apply (this system's lookups go through systemd-resolved)" sudo gated --dns-fix apply
    fixed=1
  fi
  got=$(app http://gate-check.test/)
  check "it opens a site by name (${got:-no answer})" grep -q '^from 10\.8\.0\.' <<<"$got"
  [[ -z $fixed ]] || check "gated --dns-fix undo" sudo gated --dns-fix undo
  code=$(fetch)
  check "apps not on the route still go out directly ($code)" reaches "$code"
  sleep 6
  check "still up after the first health checks ($(field latency) ms)" is_up

  vpn_stop
  wait_until 60 not_up && ok "the server stopped: the route is down" || bad "the server stopped, but the route is $(field status)"
  code=$(app -o /dev/null -w '%{http_code}' https://1.1.1.1)
  check "the app on it has no network, rather than going out directly ($code)" test "${code:-000}" = 000
  code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' https://1.1.1.1)
  check "an app not on it reaches the same address ($code)" reaches "$code"
  vpn_start
  wait_until 180 is_up && ok "the server is back: the route reconnected by itself" || bad "no reconnect: $(field status): $(field error)"
  check "in use again after 10 stable seconds" wait_until 40 in_use
  sleep 1
  got=$(app http://198.51.100.7/)
  check "the app's traffic goes through it again (${got:-no answer})" grep -q '^from 10\.8\.0\.' <<<"$got"

  send "{\"cmd\":\"disconnect\",\"id\":\"$ID\"}" >/dev/null
  gone() { [[ -z $(gate_openvpn) ]] && ! grep -q ': gate-' <<<"$(ip -o link)"; }
  check "disconnecting leaves no openvpn and no gate- interface" wait_until 20 gone
  if [[ -n $V6 ]]; then
    v6_gone() { ! v6_last_resort && ! grep -q fd47:6174 <<<"$(ip -6 addr show dev lo)"; }
    check "nor the last-resort IPv6 route or its address" wait_until 10 v6_gone
  fi
  ;;
tor)
  # Through the real Tor network: needs the internet, as the rest does.
  [[ $EUID -ne 0 ]] || { bad "tor runs as the login user, not root"; finish; }
  ID= FIXED=
  # The distribution's own tor.service may run too (Debian starts it).
  gate_tor() { pgrep -f -- '-f /run/gate/tor/' | head -1; }
  app() { gate run curl -s -m 30 "$@" 2>/dev/null; }
  # check.torproject.org's verdict: true, false or nothing. Exits are
  # sometimes slow or refused, so a few tries.
  through_tor() {
    local v
    for _ in 1 2 3 4; do
      v=$("$@" https://check.torproject.org/api/ip | grep -o '"IsTor":[a-z]*' | cut -d: -f2)
      [[ -n $v ]] && break
      sleep 3
    done
    echo "$v"
  }
  tidy() {
    [[ -n $FIXED ]] && sudo gated --dns-fix undo >/dev/null 2>&1
    send "{\"cmd\":\"moveApp\",\"appId\":\"$(record cli:curl)\",\"routeId\":null}" >/dev/null
    [[ -n $ID ]] && send "{\"cmd\":\"deleteRoute\",\"id\":\"$ID\"}" >/dev/null
  }
  trap tidy EXIT
  info "$(PATH=$PATH:/usr/sbin tor --version | head -1), installed with gated running"
  check "policy Allow direct" gatectl send '{"cmd":"setPolicy","policy":"direct"}'
  app -o /dev/null https://example.com
  if grep -Eq '^hosts:.*\bresolve\b' /etc/nsswitch.conf; then
    check "gated --dns-fix apply" sudo gated --dns-fix apply
    FIXED=1
  fi
  reply=$(send '{"cmd":"addRoute","kind":"tor","name":"VM Tor"}')
  ID=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$reply")
  [[ -n $ID ]] || { bad "adding a Tor route: $reply"; finish; }
  check "set to Always" gatectl send "{\"cmd\":\"setConnectMode\",\"id\":\"$ID\",\"mode\":\"always\"}"
  wait_until 240 is_up && ok "the Tor route is up" \
    || { bad "the Tor route isn't up: $(field status) / $(field errorKind): $(field error)"; finish; }
  P=$(gate_tor)
  who=$(ps -o user:32= -p "${P:-0}")
  check "tor runs as its own user (is: ${who:-not found})" grep -Eqx 'tor|debian-tor|toranon' <<<"$who"
  check "tor holds no capabilities" test "$(awk '/^CapEff/{print $2}' "/proc/${P:-0}/status")" = 0000000000000000
  # (Not `nft | grep -q`: grep leaves early, nft's pipe breaks, pipefail fails it.)
  exempt() { grep -Eq "meta skuid (\"?$who\"?|$(id -u "$who")) return" <<<"$(sudo nft list chain inet gate mark_out)"; }
  check "Gate's rules leave tor's own connections alone" wait_until 10 exempt
  check "cli:curl moved to the route" gatectl send "{\"cmd\":\"moveApp\",\"appId\":\"$(record cli:curl)\",\"routeId\":\"$ID\"}"
  wait_until 40 in_use; sleep 1
  v=$(through_tor app)
  check "the app goes through Tor (check.torproject.org: ${v:-no answer})" test "$v" = true
  v=$(through_tor curl -s -m 30)
  check "other apps don't (${v:-no answer})" test "$v" = false
  [[ -n $P ]] && sudo kill -9 "$P"
  wait_until 20 not_up && ok "tor killed: the route is down" || bad "tor killed, but the route is $(field status)"
  code=$(app -m 8 -o /dev/null -w '%{http_code}' https://1.1.1.1)
  check "the app on it has no network, rather than going out directly ($code)" test "${code:-000}" = 000
  wait_until 240 in_use && ok "the route came back by itself" || bad "no reconnect: $(field status): $(field error)"
  sleep 1
  v=$(through_tor app)
  check "the app goes through Tor again (${v:-no answer})" test "$v" = true
  send "{\"cmd\":\"disconnect\",\"id\":\"$ID\"}" >/dev/null
  gone() { [[ -z $(gate_tor) ]]; }
  check "disconnecting stops tor" wait_until 20 gone
  ;;
rebooted)
  check "gate-lock ran this boot" bash -c '[[ $(systemctl show -P ActiveState gate-lock) == active ]]'
  check "gated is up" wait_until 30 socket_up
  check "Gate's rules are in" table_in
  no_lock() { ! grep -q boot_lock <<<"$(nft list table inet gate)"; }
  check "gated replaced the boot lock" wait_until 20 no_lock
  lock_first() {
    local l g
    l=$(journalctl -b -o short-monotonic -u gate-lock -q | head -1 | sed 's/^\[ *\([0-9.]*\)\].*/\1/')
    g=$(journalctl -b -o short-monotonic -u gated -q | head -1 | sed 's/^\[ *\([0-9.]*\)\].*/\1/')
    [[ -n $l && -n $g ]] && awk -v l="$l" -v g="$g" 'BEGIN { exit !(l <= g) }'
  }
  check "the lock was in before gated started" lock_first
  ;;
set-ipv6-off)
  if command -v grubby >/dev/null; then
    check "grubby: ipv6.disable=1 on every kernel" grubby --update-kernel=ALL --args=ipv6.disable=1
  elif command -v update-grub >/dev/null; then
    mkdir -p /etc/default/grub.d
    echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ipv6.disable=1"' >/etc/default/grub.d/99-gate-vm-check.cfg
    check "update-grub with ipv6.disable=1" update-grub
  elif [[ -f /etc/default/grub ]] && command -v grub-mkconfig >/dev/null; then
    echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ipv6.disable=1"' >>/etc/default/grub
    check "grub-mkconfig with ipv6.disable=1" grub-mkconfig -o /boot/grub/grub.cfg
  else
    bad "no bootloader tool found to add ipv6.disable=1"
  fi
  ;;
ipv6-off)
  check "booted with ipv6.disable=1" grep -qw ipv6.disable=1 /proc/cmdline
  check "the kernel has no IPv6 (/proc/sys/net/ipv6 absent)" test ! -e /proc/sys/net/ipv6
  check "gated is up" wait_until 30 socket_up
  check "Gate's rules loaded (its inet table, with ip6 rules in it)" table_in
  refused=$(journalctl -b -u gated -u gate-lock -q --no-pager | grep -iE 'error|refus|can.t|fail' | head -5 || true)
  check "no errors from gated or the boot lock this boot${refused:+: $refused}" test -z "$refused"
  ;;
kernel-current)
  [[ -d /usr/lib/modules/$(uname -r) ]] && ok "the running kernel's modules are there" || { info "the running kernel's modules are gone (updated): reboot first"; exit 1; }
  ;;
removed)
  for f in /usr/bin/gated /usr/bin/gatectl /usr/bin/gate /usr/bin/gate-app /usr/lib/systemd/system/gated.service \
           /usr/lib/systemd/system/gate-lock.service /usr/share/polkit-1/actions/app.gate.policy /usr/lib/gate; do
    check "gone: $f" test ! -e "$f"
  done
  check "gated isn't running" bash -c '! systemctl is-active --quiet gated'
  check "no Gate table in the kernel" no_table
  no_rules() { ! grep -qi 'fwmark 0x4761' <<<"$(ip -4 rule show; ip -6 rule show 2>/dev/null)"; }
  check "no routing rules with Gate's marks" no_rules
  no_links() { ! grep -q '^gate-' <<<"$(ip -o link show | awk -F': ' '{print $2}')"; }
  check "no gate- interfaces" no_links
  check "nsswitch.conf has no Gate backup left" test ! -e /etc/nsswitch.conf.gate-backup
  check "the network works (as root)" reaches "$(fetch)"
  if [[ -d /var/lib/gate ]]; then info "saved settings kept in /var/lib/gate"; else info "no /var/lib/gate (purged)"; fi
  ;;
*)
  echo "unknown phase $PHASE" >&2
  exit 2
  ;;
esac
finish
