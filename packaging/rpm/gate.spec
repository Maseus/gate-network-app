# Gate's .rpm (roadmap 8.5, decision 21), from release builds already made
# in this repository: packaging/rpm/build-rpm.sh builds them and runs
# rpmbuild with gate_root, gate_version and gate_release defined.

%global debug_package %{nil}
%global _build_id_links none

Name:           gate
Version:        %{gate_version}
Release:        %{gate_release}%{?dist}
Summary:        Per-app traffic router
License:        GPL-3.0-or-later
URL:            https://github.com/Maseus/gate-network-app
ExclusiveArch:  x86_64

# The app's libraries (WebKitGTK, GTK, libsoup) are found from its ELF
# dependencies; these are the programs it and gated run.
Requires:       nftables
Requires:       systemd
Requires:       polkit
Suggests:       openvpn
Suggests:       tor

%description
Choose, per app, which way its traffic leaves this computer: directly,
through WireGuard, OpenVPN or Proton, or through Tor. Fails closed: an app
whose route is down has no network rather than a leak.

Installing starts nothing: see /usr/share/doc/gate/recovery.md and the
message shown at install.

%install
TARGET_DIR=%{gate_root}/target %{gate_root}/packaging/stage.sh %{buildroot}

%post
# $1: 1 on a first install, 2 or more on an upgrade.
if [ "$1" -eq 1 ]; then
  /usr/lib/gate/package-hook installed
else
  /usr/lib/gate/package-hook upgraded
fi

%preun
# $1: 0 when the package is being removed (not upgraded). A failure here
# stops the removal: better than a blocked machine.
if [ "$1" -eq 0 ]; then
  /usr/lib/gate/package-hook removing
fi

%files
/usr/bin/gate
/usr/bin/gate-app
/usr/bin/gatectl
/usr/bin/gated
/usr/lib/gate/
/usr/lib/systemd/system/gated.service
/usr/lib/systemd/system/gate-lock.service
/usr/share/polkit-1/actions/app.gate.policy
/usr/share/applications/gate-app.desktop
/usr/share/icons/hicolor/*/apps/gate-app.png
/usr/share/doc/gate/
/usr/share/licenses/gate/
