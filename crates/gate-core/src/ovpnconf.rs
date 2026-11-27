//! OpenVPN profiles (roadmap 7.2): the `.ovpn` files providers hand out.
//!
//! gated runs `openvpn` as root for an unprivileged user, so a profile is
//! untrusted input: `up /bin/sh`, `plugin`, `config /etc/shadow` and the
//! like would be a way to root. So a profile is never handed to openvpn as
//! written. It's parsed here into options Gate knows, and gated gives
//! openvpn a profile rebuilt from those ([`Profile::render`]), quoted by
//! Gate, plus options of its own on the command line.
//!
//! Every option falls into one of three kinds:
//!
//! - **Kept:** what the connection itself needs (servers, ciphers, TLS
//!   checks, MTU, timers), passed on as is.
//! - **Ignored, with a note:** things Gate does itself or doesn't want:
//!   routes and DNS (gated routes per app and sets DNS per route), scripts
//!   (providers ship `up update-resolv-conf` for DNS, which Gate does
//!   already), logging, `persist-tun` (a route that drops goes Down and
//!   reconnects from scratch, decision 3). Dropping them can only make the
//!   tunnel do less.
//! - **Refused:** anything else, including options Gate doesn't know. An
//!   unknown option could be one that weakens a check, so it isn't silently
//!   dropped.
//!
//! Certificates and keys must be inline (`<ca>…</ca>`): gated never opens a
//! path a profile names (decision 11). `auth-user-pass` means the server
//! wants a username and password; gated sends them over openvpn's
//! management interface, never in a file openvpn reads.
//!
//! The syntax follows openvpn(8): one option per line, an optional `--`,
//! `#` or `;` starts a comment line, arguments may be quoted with `"…"` or
//! `'…'`, and `\` escapes the next character outside single quotes.

use crate::wgconf::{ParseError, Summary};
use std::fmt;

/// Largest profile accepted. Real ones are a few KB (inline certificates).
pub const MAX_LEN: usize = 64 * 1024;

/// Options passed on as written.
const KEEP: &[&str] = &[
    "client",
    "tls-client",
    "pull",
    "nobind",
    "float",
    "remote-random",
    "remote-random-hostname",
    "port",
    "rport",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "ncp-ciphers",
    "auth",
    "tun-mtu",
    "tun-mtu-extra",
    "link-mtu",
    "mssfix",
    "fragment",
    "mtu-disc",
    "reneg-sec",
    "reneg-bytes",
    "reneg-pkts",
    "remote-cert-tls",
    "remote-cert-ku",
    "remote-cert-eku",
    "verify-x509-name",
    "tls-version-min",
    "tls-version-max",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-groups",
    "tls-cert-profile",
    "key-direction",
    "ping",
    "ping-restart",
    "keepalive",
    "comp-lzo",
    "compress",
    "allow-compression",
    "fast-io",
    "explicit-exit-notify",
    "mute-replay-warnings",
    "replay-window",
    "auth-nocache",
    "sndbuf",
    "rcvbuf",
    "txqueuelen",
    "hand-window",
    "tran-window",
    "tls-timeout",
    "server-poll-timeout",
    "push-peer-info",
    "tls-exit",
];

/// Options that take a certificate or key: inline only.
const INLINE: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12", "peer-fingerprint", "crl-verify"];

/// Options dropped, and why (shown as a note, once per reason).
const IGNORE: &[(&str, &str)] = &[
    ("redirect-gateway", ROUTES),
    ("redirect-private", ROUTES),
    ("route", ROUTES),
    ("route-ipv6", ROUTES),
    ("route-gateway", ROUTES),
    ("route-delay", ROUTES),
    ("route-method", ROUTES),
    ("route-metric", ROUTES),
    ("route-nopull", ROUTES),
    ("block-ipv6", ROUTES),
    ("dhcp-option", DNS),
    ("dns", DNS),
    ("block-outside-dns", DNS),
    ("register-dns", DNS),
    ("dns-updown", DNS),
    ("script-security", SCRIPTS),
    ("up", SCRIPTS),
    ("down", SCRIPTS),
    ("up-delay", SCRIPTS),
    ("up-restart", SCRIPTS),
    ("down-pre", SCRIPTS),
    ("route-up", SCRIPTS),
    ("route-pre-down", SCRIPTS),
    ("ipchange", SCRIPTS),
    ("setenv", SCRIPTS),
    ("setenv-safe", SCRIPTS),
    ("persist-tun", RECONNECT),
    ("persist-key", RECONNECT),
    ("persist-remote-ip", RECONNECT),
    ("persist-local-ip", RECONNECT),
    ("resolv-retry", RECONNECT),
    ("connect-retry", RECONNECT),
    ("connect-retry-max", RECONNECT),
    ("connect-timeout", RECONNECT),
    ("auth-retry", RECONNECT),
    ("ping-exit", RECONNECT),
    ("verb", LOGGING),
    ("mute", LOGGING),
    ("log", LOGGING),
    ("log-append", LOGGING),
    ("status", LOGGING),
    ("status-version", LOGGING),
    ("writepid", LOGGING),
    ("suppress-timestamps", LOGGING),
    ("daemon", LOGGING),
    ("dev-node", DEVICE),
    ("lport", DEVICE),
    ("bind", DEVICE),
    ("mark", DEVICE),
    ("disable-dco", DEVICE),
];

const ROUTES: &str = "Routes in the profile are ignored: Gate routes each app itself.";
const DNS: &str = "DNS settings in the profile are ignored: Gate uses the DNS server the VPN sends when it connects.";
const SCRIPTS: &str = "Scripts in the profile are ignored: Gate never runs them (it sets DNS itself).";
const RECONNECT: &str = "Reconnect settings in the profile are ignored: Gate retries a route that drops (with backoff).";
const LOGGING: &str = "Logging settings in the profile are ignored.";
const DEVICE: &str = "Device settings in the profile are ignored: Gate names and marks the tunnel itself.";

/// Why some options are refused outright, for a clearer message.
fn refusal(name: &str) -> Option<&'static str> {
    Some(match name {
        "config" => "includes another file, which Gate can't read",
        "plugin" | "tls-verify" | "auth-user-pass-verify" | "client-connect" | "client-disconnect" | "learn-address" | "tls-crypt-v2-verify" => "runs a program",
        "cd" | "chroot" | "tmp-dir" | "askpass" | "auth-gen-token-secret" | "secret" => "names a file, which Gate can't read",
        "http-proxy" | "socks-proxy" | "http-proxy-option" => "uses a proxy, which Gate doesn't support yet",
        "management" | "management-client" | "management-hold" | "management-query-passwords" => "is for Gate to set",
        "ifconfig" | "ifconfig-ipv6" | "ifconfig-noexec" | "ifconfig-nowarn" | "topology" => "sets the tunnel address itself; Gate takes it from the server",
        "user" | "group" | "iproute" => "is for Gate to set",
        "pkcs11-providers" | "pkcs11-id" | "cryptoapicert" | "providers" => "needs a smart card or key store, which Gate doesn't support",
        "ignore-unknown-option" => "would let unknown options through",
        "server" | "mode" | "tls-server" | "client-to-client" | "push" => "is a server option",
        _ => return None,
    })
}

/// A parsed profile, ready to rebuild for openvpn.
#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    /// Kept options, in order, as (name, arguments).
    pub options: Vec<(String, Vec<String>)>,
    /// Inline certificates and keys, as (tag, contents).
    pub blocks: Vec<(String, String)>,
    /// The servers, in order, as `host`, `host:port` or `host:port/proto`.
    pub remotes: Vec<Remote>,
    /// `udp` or `tcp`, from `proto` (openvpn's default is udp).
    pub proto: String,
    /// The server asks for a username and password (`auth-user-pass`).
    pub needs_auth: bool,
    /// What the user should know: ignored options. The profile still works.
    pub notes: Vec<String>,
}

/// `remote host [port] [proto]`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Remote {
    pub host: String,
    pub port: Option<String>,
    pub proto: Option<String>,
}

impl fmt::Display for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.host)?;
        if let Some(p) = &self.port {
            write!(f, ":{p}")?;
        }
        Ok(())
    }
}

/// Inline blocks hold certificates and keys: `Debug` shows only their tags.
impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("options", &self.options)
            .field("blocks", &self.blocks.iter().map(|(t, _)| t).collect::<Vec<_>>())
            .field("remotes", &self.remotes)
            .field("needs_auth", &self.needs_auth)
            .finish()
    }
}

fn err(line: usize, msg: impl Into<String>) -> ParseError {
    ParseError { line: Some(line), msg: msg.into() }
}

/// Splits a line into words the way openvpn does.
fn words(line: &str, n: usize) -> Result<Vec<String>, ParseError> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        None => return Err(err(n, "a quote isn't closed")),
                        Some('"') => break,
                        Some('\\') => cur.push(chars.next().ok_or_else(|| err(n, "a line ends in \\"))?),
                        Some(c) => cur.push(c),
                    }
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        None => return Err(err(n, "a quote isn't closed")),
                        Some('\'') => break,
                        Some(c) => cur.push(c),
                    }
                }
            }
            '\\' => {
                in_word = true;
                cur.push(chars.next().ok_or_else(|| err(n, "a line ends in \\"))?);
            }
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    Ok(out)
}

fn ignore_reason(name: &str) -> Option<&'static str> {
    IGNORE.iter().find(|(n, _)| *n == name).map(|(_, why)| *why)
}

/// Parses and checks a profile.
pub fn parse(text: &str) -> Result<Profile, ParseError> {
    let whole = |msg: &str| ParseError { line: None, msg: msg.into() };
    if text.len() > MAX_LEN {
        return Err(whole("the file is too big to be an OpenVPN profile"));
    }
    if text.contains('\0') {
        return Err(whole("this isn't a text file"));
    }
    let mut p = Profile { options: vec![], blocks: vec![], remotes: vec![], proto: "udp".into(), needs_auth: false, notes: vec![] };
    let mut client = false;
    let mut tls_client = false;
    let mut pull = false;
    let mut inline_refs: Vec<(usize, String)> = vec![];
    let mut lines = text.lines().enumerate().map(|(i, l)| (i + 1, l));
    while let Some((n, raw)) = lines.next() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        // An inline block: <tag> … </tag>.
        if let Some(tag) = line.strip_prefix('<').and_then(|l| l.strip_suffix('>')) {
            if tag.starts_with('/') {
                return Err(err(n, format!("<{tag}> closes a block that wasn't opened")));
            }
            if tag == "connection" {
                return Err(err(n, "<connection> blocks aren't supported yet: use plain remote lines"));
            }
            if tag == "auth-user-pass" || tag == "http-proxy-user-pass" {
                return Err(err(n, "the profile holds a password: remove it, Gate asks for the username and password itself"));
            }
            if !INLINE.contains(&tag) {
                return Err(err(n, format!("<{tag}> isn't a block Gate knows")));
            }
            if p.blocks.iter().any(|(t, _)| t == tag) {
                return Err(err(n, format!("<{tag}> appears twice")));
            }
            let mut body = String::new();
            loop {
                let Some((_, l)) = lines.next() else { return Err(err(n, format!("<{tag}> isn't closed"))) };
                if l.trim() == format!("</{tag}>") {
                    break;
                }
                // Another tag before this one closed: a broken file (PEM
                // and key files never have lines like that).
                if l.trim().starts_with('<') && l.trim().ends_with('>') {
                    return Err(err(n, format!("<{tag}> isn't closed")));
                }
                body.push_str(l);
                body.push('\n');
            }
            if body.trim().is_empty() {
                return Err(err(n, format!("<{tag}> is empty")));
            }
            p.blocks.push((tag.to_string(), body));
            continue;
        }
        let w = words(line, n)?;
        let Some((name, args)) = w.split_first() else { continue };
        let name = name.strip_prefix("--").unwrap_or(name).to_string();
        let args = args.to_vec();
        if args.iter().any(|a| a.chars().any(|c| c.is_control())) {
            return Err(err(n, format!("{name}: an argument holds a control character")));
        }
        match name.as_str() {
            "remote" => {
                let host = args.first().ok_or_else(|| err(n, "remote needs a server"))?;
                if host.is_empty() || host.starts_with('-') || !host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:_".contains(c)) {
                    return Err(err(n, format!("\"{host}\" isn't a server name or address")));
                }
                if args.len() > 3 {
                    return Err(err(n, "remote takes a server, a port and a protocol at most"));
                }
                if let Some(port) = args.get(1) {
                    if port.parse::<u16>().map_or(true, |p| p == 0) {
                        return Err(err(n, format!("\"{port}\" isn't a port")));
                    }
                }
                if let Some(proto) = args.get(2) {
                    check_proto(proto).map_err(|e| err(n, e))?;
                }
                p.remotes.push(Remote { host: host.clone(), port: args.get(1).cloned(), proto: args.get(2).cloned() });
                p.options.push((name, args));
            }
            "proto" => {
                let v = args.first().ok_or_else(|| err(n, "proto needs a protocol"))?;
                check_proto(v).map_err(|e| err(n, e))?;
                p.proto = if v.starts_with("tcp") { "tcp".into() } else { "udp".into() };
                p.options.push((name, args));
            }
            "dev" => {
                let v = args.first().map(String::as_str).unwrap_or("");
                if !v.starts_with("tun") {
                    return Err(err(n, format!("\"dev {v}\": only tun profiles are supported (not tap)")));
                }
                // Gate names the device itself.
            }
            "dev-type" => {
                if args.first().map(String::as_str) != Some("tun") {
                    return Err(err(n, "only tun profiles are supported (not tap)"));
                }
            }
            "auth-user-pass" => {
                // A file argument can't be read (decision 11): Gate asks instead.
                if !args.is_empty() {
                    note(&mut p.notes, "The profile names a password file; Gate asks for the username and password instead.");
                }
                p.needs_auth = true;
                p.options.push((name, vec![]));
            }
            "client" => {
                client = true;
                p.options.push((name, args));
            }
            "tls-client" => {
                tls_client = true;
                p.options.push((name, args));
            }
            "pull" => {
                pull = true;
                p.options.push((name, args));
            }
            n2 if INLINE.contains(&n2) => {
                match args.first().map(String::as_str) {
                    Some("[inline]") => {}
                    Some(_) if n2 == "peer-fingerprint" => {}
                    Some(_) => return Err(err(n, format!("{name} names a file: Gate needs it inline (<{name}>…</{name}>)"))),
                    None => return Err(err(n, format!("{name} needs its contents inline (<{name}>…</{name}>)"))),
                }
                if n2 != "peer-fingerprint" {
                    inline_refs.push((n, n2.to_string()));
                }
                p.options.push((name, args));
            }
            n2 if KEEP.contains(&n2) => p.options.push((name, args)),
            n2 => {
                if let Some(why) = ignore_reason(n2) {
                    note(&mut p.notes, why);
                } else if let Some(why) = refusal(n2) {
                    return Err(err(n, format!("\"{name}\" {why}")));
                } else {
                    return Err(err(n, format!("\"{name}\" isn't an option Gate supports")));
                }
            }
        }
    }
    for (n, tag) in inline_refs {
        if !p.blocks.iter().any(|(t, _)| *t == tag) {
            return Err(err(n, format!("{tag} [inline] has no <{tag}> block")));
        }
    }
    if p.remotes.is_empty() {
        return Err(whole("the profile names no server (no remote line)"));
    }
    if !(client || (tls_client && pull)) {
        return Err(whole("this isn't a client profile (no client line)"));
    }
    if !p.blocks.iter().any(|(t, _)| t == "ca" || t == "pkcs12") && !p.options.iter().any(|(o, _)| o == "peer-fingerprint") {
        return Err(whole("the profile has no <ca> certificate, so the server couldn't be checked"));
    }
    Ok(p)
}

fn check_proto(v: &str) -> Result<(), String> {
    match v {
        "udp" | "udp4" | "udp6" | "tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client" => Ok(()),
        _ => Err(format!("\"{v}\" isn't a protocol Gate supports (udp or tcp)")),
    }
}

fn note(notes: &mut Vec<String>, why: &str) {
    if !notes.iter().any(|n| n == why) {
        notes.push(why.to_string());
    }
}

/// Quotes an argument for openvpn: `"…"` with `\` and `"` escaped.
fn quote(a: &str) -> String {
    let mut s = String::with_capacity(a.len() + 2);
    s.push('"');
    for c in a.chars() {
        if c == '\\' || c == '"' {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('"');
    s
}

impl Profile {
    /// The profile openvpn is given: kept options only, every argument
    /// quoted by Gate, then the inline blocks.
    pub fn render(&self) -> String {
        let mut s = String::from("# Rebuilt by Gate from an imported profile. Gate's own options are on openvpn's command line.\n");
        for (name, args) in &self.options {
            s.push_str(name);
            for a in args {
                s.push(' ');
                s.push_str(&quote(a));
            }
            s.push('\n');
        }
        for (tag, body) in &self.blocks {
            s.push_str(&format!("<{tag}>\n{body}</{tag}>\n"));
        }
        s
    }

    /// The first server, for the route card.
    pub fn server(&self) -> String {
        self.remotes[0].to_string()
    }

    /// What the add-route dialog shows. No keys.
    pub fn summary(&self) -> Summary {
        let mut notes = vec![];
        if self.remotes.len() > 1 {
            notes.push(format!("{} servers; openvpn tries the next one if a server doesn't answer.", self.remotes.len()));
        }
        if self.needs_auth {
            notes.push("Needs a username and password: Gate asks for them when it first connects.".into());
        }
        notes.extend(self.notes.iter().cloned());
        Summary { server: self.server(), addresses: vec![], dns: vec![], peers: 1, notes, proton: None }
    }
}

// ---- What openvpn reports --------------------------------------------------------

/// What the server pushed, from openvpn's `PUSH: Received control message:
/// 'PUSH_REPLY,…'` log line (seen in 7.2's spike with openvpn 2.7): its DNS
/// servers and the tunnel MTU. With `route-nopull`, openvpn itself ignores
/// the DNS options, so this is the only place Gate learns them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pushed {
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
}

/// Reads a log line; `None` unless it's the push reply.
pub fn pushed(log_line: &str) -> Option<Pushed> {
    let start = log_line.find("PUSH_REPLY,")? + "PUSH_REPLY,".len();
    let body = &log_line[start..];
    let body = body.strip_suffix('\'').unwrap_or(body);
    let mut p = Pushed::default();
    for opt in body.split(',') {
        let w: Vec<&str> = opt.split_whitespace().collect();
        match w.as_slice() {
            ["dhcp-option", "DNS" | "DNS6", addr, ..] => push_dns(&mut p.dns, addr),
            // openvpn 2.6+'s own form: `dns server 0 address 10.8.0.1 [more]`.
            ["dns", "server", _, "address", addrs @ ..] => addrs.iter().for_each(|a| push_dns(&mut p.dns, a)),
            // The last one wins, as in openvpn (servers append their own).
            ["tun-mtu", v] => p.mtu = v.parse().ok().or(p.mtu),
            _ => {}
        }
    }
    Some(p)
}

fn push_dns(dns: &mut Vec<String>, addr: &str) {
    // `10.8.0.1`, `10.8.0.1:53`, `[fd00::1]:53`, or a bare IPv6 address.
    let ok = addr.parse::<std::net::IpAddr>().is_ok() || addr.parse::<std::net::SocketAddr>().is_ok();
    if ok && !dns.iter().any(|d| d == addr) {
        dns.push(addr.to_string());
    }
}

/// A `>STATE:` line from the management interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// `CONNECTING`, `WAIT`, `AUTH`, `GET_CONFIG`, `ASSIGN_IP`, `CONNECTED`,
    /// `RECONNECTING`, `EXITING`, …
    pub name: String,
    /// Why (`SUCCESS`, `ping-restart`, `auth-failure`, `SIGTERM`, …).
    pub reason: String,
    /// The tunnel's own address, once connected.
    pub local: Option<std::net::Ipv4Addr>,
    pub local6: Option<std::net::Ipv6Addr>,
    /// The server's address.
    pub remote: Option<String>,
}

/// `>STATE:1795691508,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,` (time,
/// state, reason, local IPv4, remote, remote port, local address, local
/// port, local IPv6).
pub fn state(line: &str) -> Option<State> {
    let f: Vec<&str> = line.strip_prefix(">STATE:")?.split(',').collect();
    let get = |i: usize| f.get(i).copied().filter(|s| !s.is_empty());
    Some(State {
        name: get(1)?.to_string(),
        reason: get(2).unwrap_or("").to_string(),
        local: get(3).and_then(|s| s.parse().ok()),
        local6: get(8).and_then(|s| s.parse().ok()),
        remote: get(4).map(|r| match get(5) {
            Some(port) => format!("{r}:{port}"),
            None => r.to_string(),
        }),
    })
}

/// Quotes a username or password for the management interface's
/// `username "Auth" …` and `password "Auth" …`. A newline would end the
/// command early (and start another), so it's refused.
pub fn management_quote(v: &str) -> Option<String> {
    (!v.contains(['\n', '\r', '\0'])).then(|| quote(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape of Proton's profiles (their certificate and key replaced).
    fn proton() -> String {
        "# ==============================================================================\n\
         # Copyright (c) 2016-2020 Proton Technologies AG (Switzerland)\n\
         client\ndev tun\nproto udp\n\n\
         remote 185.159.157.1 80\nremote 185.159.157.1 51820\nremote 185.159.157.1 4569\n\
         remote-random\nresolv-retry infinite\nnobind\ncipher AES-256-GCM\n\
         setenv CLIENT_CERT 0\ntun-mtu 1500\nmssfix 0\npersist-key\npersist-tun\n\
         reneg-sec 0\nremote-cert-tls server\nauth-user-pass\npull\nfast-io\n\
         script-security 2\nup /etc/openvpn/update-resolv-conf\ndown /etc/openvpn/update-resolv-conf\n\
         <ca>\n-----BEGIN CERTIFICATE-----\nMIIF\n-----END CERTIFICATE-----\n</ca>\n\
         <tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n"
            .to_string()
    }

    #[test]
    fn a_proton_profile() {
        let p = parse(&proton()).unwrap();
        assert!(p.needs_auth);
        assert_eq!(p.remotes.len(), 3);
        assert_eq!(p.server(), "185.159.157.1:80");
        assert_eq!(p.proto, "udp");
        let names: Vec<&str> = p.options.iter().map(|(n, _)| n.as_str()).collect();
        for gone in ["dev", "up", "down", "script-security", "setenv", "persist-tun", "persist-key", "resolv-retry"] {
            assert!(!names.contains(&gone), "{gone} was passed on");
        }
        assert_eq!(p.blocks.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), ["ca", "tls-crypt"]);
        assert!(p.notes.contains(&SCRIPTS.to_string()) && p.notes.contains(&RECONNECT.to_string()));
        let s = p.summary();
        assert_eq!(s.server, "185.159.157.1:80");
        assert!(s.notes.iter().any(|n| n.starts_with("3 servers")));
    }

    #[test]
    fn rendered_profiles_parse_to_the_same() {
        let p = parse(&proton()).unwrap();
        let again = parse(&p.render()).unwrap();
        assert_eq!(again.options, p.options);
        assert_eq!(again.blocks, p.blocks);
        assert!(again.notes.is_empty(), "nothing left to ignore: {:?}", again.notes);
        let r = p.render();
        for gone in ["update-resolv-conf", "script-security", "\nup ", "\ndev "] {
            assert!(!r.contains(gone), "{gone:?} in\n{r}");
        }
    }

    #[test]
    fn quoting_survives_a_round_trip() {
        let text = proton().replace("cipher AES-256-GCM", "verify-x509-name 'CN=a \"b\" \\c' name");
        let p = parse(&text).unwrap();
        let v = p.options.iter().find(|(n, _)| n == "verify-x509-name").unwrap();
        assert_eq!(v.1, ["CN=a \"b\" \\c", "name"]);
        assert_eq!(parse(&p.render()).unwrap().options, p.options);
        assert_eq!(words(r#"a "b c" d\ e 'f\g'"#, 1).unwrap(), ["a", "b c", "d e", "f\\g"]);
        assert_eq!(management_quote("p\"w\\x").unwrap(), r#""p\"w\\x""#);
        assert_eq!(management_quote("a\nb"), None);
    }

    #[test]
    fn dangerous_options_never_get_through() {
        let p = proton();
        for (line, why) in [
            ("plugin /tmp/evil.so", "runs a program"),
            ("tls-verify /bin/sh", "runs a program"),
            ("config /etc/shadow", "includes another file"),
            ("ca /etc/shadow", "names a file"),
            ("tls-auth /root/ta.key 1", "names a file"),
            ("cd /root", "names a file"),
            ("management 0.0.0.0 7505", "is for Gate to set"),
            ("ifconfig 10.0.0.2 10.0.0.1", "sets the tunnel address"),
            ("user nobody", "is for Gate to set"),
            ("frobnicate yes", "isn't an option Gate supports"),
            ("ignore-unknown-option up", "would let unknown"),
            ("dev tap0", "only tun"),
            ("dev-type tap", "only tun"),
            ("remote -evil 1194", "isn't a server name"),
            ("remote a.example 99999", "isn't a port"),
            ("proto sctp", "isn't a protocol"),
        ] {
            let e = parse(&p.replace("nobind", line)).unwrap_err();
            assert!(e.msg.contains(why), "{line}: {e}");
            assert_eq!(e.line, Some(12), "{line}");
        }
        // Scripts are dropped, never refused (providers ship them for DNS).
        for line in ["up /bin/sh", "route-up '/bin/sh -c id'", "--down /bin/sh", "ipchange /bin/sh"] {
            let r = parse(&p.replace("nobind", line)).unwrap().render();
            assert!(!r.contains("/bin/sh"), "{line}: {r}");
        }
    }

    #[test]
    fn broken_profiles() {
        let p = proton();
        let cases = [
            (p.replace("remote ", "# remote "), "no server"),
            (p.replace("client\n", "").replace("pull\n", ""), "isn't a client profile"),
            (p.replace("<ca>", "<cx>"), "isn't a block"),
            (p.replace("</tls-crypt>\n", ""), "isn't closed"),
            (p.replace("</ca>", ""), "isn't closed"),
            (p.replace("<ca>\n-----BEGIN CERTIFICATE-----\nMIIF\n-----END CERTIFICATE-----\n</ca>\n", ""), "no <ca>"),
            (p.replace("nobind", "tls-auth [inline] 1"), "no <tls-auth> block"),
            (p.replace("nobind", "<auth-user-pass>\nme\npw\n</auth-user-pass>"), "holds a password"),
            (p.replace("nobind", "<connection>\nremote a 1\n</connection>"), "<connection>"),
            (p.replace("nobind", "verify-x509-name \"open"), "quote isn't closed"),
            (format!("{p}\0"), "isn't a text file"),
            ("x".repeat(MAX_LEN + 1), "too big"),
        ];
        for (text, why) in cases {
            let e = parse(&text).unwrap_err();
            assert!(e.to_string().contains(why), "wanted {why:?}, got {e}");
        }
        // The password file is never read; the profile still works.
        let ok = parse(&p.replace("auth-user-pass\n", "auth-user-pass /root/pass.txt\n")).unwrap();
        assert!(ok.needs_auth && ok.render().lines().any(|l| l == "auth-user-pass"));
        assert!(!ok.render().contains("pass.txt"));
    }

    #[test]
    fn debug_shows_no_keys() {
        let d = format!("{:?}", parse(&proton()).unwrap());
        assert!(!d.contains("MIIF") && !d.contains("abcd") && d.contains("tls-crypt"), "{d}");
    }

    #[test]
    fn push_replies_and_states() {
        // As openvpn 2.7 logged it in the spike.
        let line = ">LOG:1795691508,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,redirect-gateway def1,route 198.51.100.0 255.255.255.0,tun-mtu 1400,route-gateway 10.8.0.1,topology subnet,ping 2,ping-restart 6,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM,tun-mtu 1500'";
        assert_eq!(pushed(line), Some(Pushed { dns: vec!["10.8.0.1".into()], mtu: Some(1500) }));
        let both = "PUSH_REPLY,dns server 0 address 10.2.0.1 fd00::1,dhcp-option DNS 10.2.0.1,dhcp-option DNS6 fd00::1,dhcp-option DOMAIN x";
        assert_eq!(pushed(both).unwrap().dns, ["10.2.0.1", "fd00::1"]);
        assert_eq!(pushed("PUSH_REPLY,dhcp-option DNS evil.example").unwrap().dns, Vec::<String>::new());
        assert_eq!(pushed(">LOG:1,,Initialization Sequence Completed"), None);

        let s = state(">STATE:1795691508,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,").unwrap();
        assert_eq!((s.name.as_str(), s.reason.as_str()), ("CONNECTED", "SUCCESS"));
        assert_eq!(s.local, Some("10.8.0.2".parse().unwrap()));
        assert_eq!(s.remote.as_deref(), Some("192.0.2.1:1194"));
        let s = state(">STATE:1795691509,EXITING,auth-failure,,,,,").unwrap();
        assert_eq!((s.name.as_str(), s.reason.as_str(), s.local), ("EXITING", "auth-failure", None));
        assert_eq!(state(">LOG:1,,x"), None);
    }
}
