#!/usr/bin/env bash
# Roadmap 5.5 / decision 16, the manual check of the fix itself: Gate's
# "Fix it" and "Undo" run `gated --dns-fix apply|undo` through pkexec. This
# runs both the same way (your desktop asks for the password twice) and
# checks /etc/nsswitch.conf comes back byte for byte.
#
#   cargo build -p gated
#   dev/dns-fix-check.sh                  # as yourself, not with sudo
#
# Harmless where systemd-resolved isn't running (as on the dev machine):
# glibc then skips `resolve` anyway, so lookups work the same with or
# without it. Undo runs even if something fails in between.
set -uo pipefail
[[ $EUID -ne 0 ]] || { echo "run as yourself (pkexec asks for the password)" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
[[ -x $GATED ]] || { echo "build first: cargo build -p gated" >&2; exit 1; }
command -v pkexec >/dev/null || { echo "pkexec isn't installed (polkit)" >&2; exit 1; }
grep -q '^hosts:.*\bresolve\b' /etc/nsswitch.conf || { echo "your hosts line has no resolve; nothing for the fix to do" >&2; exit 1; }
[[ -e /etc/nsswitch.conf.gate-backup ]] && { echo "/etc/nsswitch.conf.gate-backup exists (fix already applied?); run: pkexec $GATED --dns-fix undo" >&2; exit 1; }

SP=$(mktemp -d)
cp /etc/nsswitch.conf "$SP/before"
stat -c '%a %U:%G' /etc/nsswitch.conf > "$SP/before.mode"
pass=0 fail=0 applied=
ok()  { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
cleanup() {
  if [[ -n $applied && -e /etc/nsswitch.conf.gate-backup ]]; then
    echo "  undoing (asks for the password)"
    pkexec "$GATED" --dns-fix undo
  fi
  rm -rf "$SP"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

printf '\n\033[1m== Before\033[0m\n'
grep '^hosts:' /etc/nsswitch.conf | sed 's/^/    /'
if getent hosts example.com >/dev/null; then ok "lookups work"; else bad "lookups don't work even before"; fi

printf '\n\033[1m== Fix it (pkexec asks for your password)\033[0m\n'
if pkexec "$GATED" --dns-fix apply; then
  applied=1
  grep '^hosts:' /etc/nsswitch.conf | sed 's/^/    /'
  grep -q '^hosts:.*\bresolve\b' /etc/nsswitch.conf && bad "resolve is still in the hosts line" || ok "resolve is out of the hosts line"
  [[ $(stat -c '%a %U:%G' /etc/nsswitch.conf) == "$(cat "$SP/before.mode")" ]] && ok "permissions and owner kept ($(cat "$SP/before.mode"))" || bad "permissions changed: $(stat -c '%a %U:%G' /etc/nsswitch.conf)"
  [[ -e /etc/nsswitch.conf.gate-backup ]] && ok "the original line is saved in /etc/nsswitch.conf.gate-backup" || bad "no backup"
  diff <(grep -v '^hosts:' "$SP/before") <(grep -v '^hosts:' /etc/nsswitch.conf) >/dev/null && ok "nothing else in the file changed" || bad "other lines changed"
  getent hosts example.com >/dev/null && ok "lookups still work" || bad "lookups broke"
else
  bad "the fix didn't run (cancelled or refused?)"
  exit 1
fi

printf '\n\033[1m== Undo (pkexec asks again)\033[0m\n'
if pkexec "$GATED" --dns-fix undo; then
  applied=
  cmp -s "$SP/before" /etc/nsswitch.conf && ok "/etc/nsswitch.conf is back, byte for byte" || { bad "the file differs from before:"; diff "$SP/before" /etc/nsswitch.conf | sed 's/^/    /'; }
  [[ ! -e /etc/nsswitch.conf.gate-backup ]] && ok "backup removed" || bad "backup still there"
else
  bad "undo didn't run; cleanup will try again"
fi
[[ $fail -eq 0 ]]
