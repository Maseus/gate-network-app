//! WireGuard's configuration interface (roadmap 5.2): generic netlink, family
//! "wireguard", as in the kernel's `include/uapi/linux/wireguard.h`. This is
//! what `wg set` and `wg show` speak; gated talks it directly, so it needs
//! no wireguard-tools.
//!
//! A small hand-rolled codec: netlink header, generic netlink header, then
//! attributes (length, type, payload, padded to 4 bytes). Header fields are
//! in host byte order; ports inside socket addresses are big-endian.
//!
//! Private and preshared keys only ever go *to* the kernel. The kernel
//! never returns them to us unless asked for the device as root, and
//! [`Device`] doesn't keep them.

use netlink_sys::{protocols::NETLINK_GENERIC, Socket, SocketAddr};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr as IpSocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_GENL_NAME: &str = "wireguard";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("wireguard netlink: {}", msg.into()))
}

// ---- Attributes ----------------------------------------------------------------

/// Attributes being built.
#[derive(Default)]
struct Attrs(Vec<u8>);

impl Attrs {
    fn put(&mut self, ty: u16, data: &[u8]) {
        let len = 4 + data.len();
        self.0.extend_from_slice(&(len as u16).to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }

    fn u16(&mut self, ty: u16, v: u16) {
        self.put(ty, &v.to_ne_bytes());
    }

    fn u32(&mut self, ty: u16, v: u32) {
        self.put(ty, &v.to_ne_bytes());
    }

    fn nested(&mut self, ty: u16, f: impl FnOnce(&mut Attrs)) {
        let mut inner = Attrs::default();
        f(&mut inner);
        self.put(ty | NLA_F_NESTED, &inner.0);
    }
}

/// Splits a run of attributes into (type, payload), refusing truncated ones.
fn attrs(mut buf: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut out = vec![];
    while buf.len() >= 4 {
        let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        let ty = u16::from_ne_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > buf.len() {
            return Err(bad("truncated attribute"));
        }
        out.push((ty, &buf[4..len]));
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    Ok(out)
}

fn get_u16(v: &[u8]) -> io::Result<u16> {
    Ok(u16::from_ne_bytes(v.get(..2).ok_or_else(|| bad("short u16"))?.try_into().unwrap()))
}

fn get_u32(v: &[u8]) -> io::Result<u32> {
    Ok(u32::from_ne_bytes(v.get(..4).ok_or_else(|| bad("short u32"))?.try_into().unwrap()))
}

fn get_u64(v: &[u8]) -> io::Result<u64> {
    Ok(u64::from_ne_bytes(v.get(..8).ok_or_else(|| bad("short u64"))?.try_into().unwrap()))
}

fn key(v: &[u8]) -> io::Result<[u8; 32]> {
    v.try_into().map_err(|_| bad("key isn't 32 bytes"))
}

/// `struct sockaddr_in` / `sockaddr_in6`, as the kernel lays them out.
fn sockaddr(a: &IpSocketAddr) -> Vec<u8> {
    let mut out = vec![];
    match a {
        IpSocketAddr::V4(a) => {
            out.extend_from_slice(&AF_INET.to_ne_bytes());
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&[0; 8]);
        }
        IpSocketAddr::V6(a) => {
            out.extend_from_slice(&AF_INET6.to_ne_bytes());
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.flowinfo().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.scope_id().to_ne_bytes());
        }
    }
    out
}

fn parse_sockaddr(v: &[u8]) -> io::Result<IpSocketAddr> {
    let family = get_u16(v)?;
    let port = u16::from_be_bytes(v.get(2..4).ok_or_else(|| bad("short sockaddr"))?.try_into().unwrap());
    match family {
        AF_INET if v.len() >= 8 => Ok(SocketAddrV4::new(Ipv4Addr::from(<[u8; 4]>::try_from(&v[4..8]).unwrap()), port).into()),
        AF_INET6 if v.len() >= 28 => {
            let flow = u32::from_be_bytes(v[4..8].try_into().unwrap());
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&v[8..24]).unwrap());
            let scope = u32::from_ne_bytes(v[24..28].try_into().unwrap());
            Ok(SocketAddrV6::new(ip, port, flow, scope).into())
        }
        _ => Err(bad(format!("unknown endpoint family {family}"))),
    }
}

// ---- What gets set and read -----------------------------------------------------

/// A peer to configure. Keys are raw bytes; see `wgconf::Key`.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<IpSocketAddr>,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    /// Seconds; 0 is off.
    pub keepalive: u16,
}

/// The whole device: replaces whatever peers it had.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceConfig {
    pub private_key: [u8; 32],
    pub listen_port: Option<u16>,
    /// The mark on the tunnel's own UDP packets; 0 for none.
    pub fwmark: u32,
    pub peers: Vec<PeerConfig>,
}

/// A peer as the kernel reports it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeerInfo {
    pub public_key: [u8; 32],
    pub endpoint: Option<IpSocketAddr>,
    /// `None` until the first handshake.
    pub last_handshake: Option<SystemTime>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    pub keepalive: u16,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Device {
    pub public_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub fwmark: u32,
    pub peers: Vec<PeerInfo>,
}

fn encode_set(ifindex: u32, cfg: &DeviceConfig) -> Vec<u8> {
    let mut a = Attrs::default();
    a.u32(WGDEVICE_A_IFINDEX, ifindex);
    a.put(WGDEVICE_A_PRIVATE_KEY, &cfg.private_key);
    a.u32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    if let Some(p) = cfg.listen_port {
        a.u16(WGDEVICE_A_LISTEN_PORT, p);
    }
    a.u32(WGDEVICE_A_FWMARK, cfg.fwmark);
    a.nested(WGDEVICE_A_PEERS, |peers| {
        for (i, p) in cfg.peers.iter().enumerate() {
            peers.nested(i as u16, |a| {
                a.put(WGPEER_A_PUBLIC_KEY, &p.public_key);
                if let Some(k) = &p.preshared_key {
                    a.put(WGPEER_A_PRESHARED_KEY, k);
                }
                a.u32(WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS);
                if let Some(e) = &p.endpoint {
                    a.put(WGPEER_A_ENDPOINT, &sockaddr(e));
                }
                a.u16(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, p.keepalive);
                a.nested(WGPEER_A_ALLOWEDIPS, |ips| {
                    for (j, (ip, cidr)) in p.allowed_ips.iter().enumerate() {
                        ips.nested(j as u16, |a| {
                            match ip {
                                IpAddr::V4(v) => {
                                    a.u16(WGALLOWEDIP_A_FAMILY, AF_INET);
                                    a.put(WGALLOWEDIP_A_IPADDR, &v.octets());
                                }
                                IpAddr::V6(v) => {
                                    a.u16(WGALLOWEDIP_A_FAMILY, AF_INET6);
                                    a.put(WGALLOWEDIP_A_IPADDR, &v.octets());
                                }
                            }
                            a.put(WGALLOWEDIP_A_CIDR_MASK, &[*cidr]);
                        });
                    }
                });
            });
        }
    });
    a.0
}

fn decode_allowed_ip(v: &[u8]) -> io::Result<(IpAddr, u8)> {
    let (mut family, mut ip, mut cidr) = (None, None, None);
    for (t, v) in attrs(v)? {
        match t {
            WGALLOWEDIP_A_FAMILY => family = Some(get_u16(v)?),
            WGALLOWEDIP_A_IPADDR => ip = Some(v),
            WGALLOWEDIP_A_CIDR_MASK => cidr = v.first().copied(),
            _ => {}
        }
    }
    let ip = match (family, ip) {
        (Some(AF_INET), Some(v)) if v.len() == 4 => IpAddr::from(<[u8; 4]>::try_from(v).unwrap()),
        (Some(AF_INET6), Some(v)) if v.len() == 16 => IpAddr::from(<[u8; 16]>::try_from(v).unwrap()),
        _ => return Err(bad("bad allowed IP")),
    };
    Ok((ip, cidr.ok_or_else(|| bad("allowed IP without a mask"))?))
}

fn decode_peer(v: &[u8]) -> io::Result<PeerInfo> {
    let mut p = PeerInfo { public_key: [0; 32], endpoint: None, last_handshake: None, rx_bytes: 0, tx_bytes: 0, allowed_ips: vec![], keepalive: 0 };
    let mut has_key = false;
    for (t, v) in attrs(v)? {
        match t {
            WGPEER_A_PUBLIC_KEY => {
                p.public_key = key(v)?;
                has_key = true;
            }
            WGPEER_A_ENDPOINT => p.endpoint = Some(parse_sockaddr(v)?),
            WGPEER_A_LAST_HANDSHAKE_TIME => {
                // struct __kernel_timespec: i64 seconds, i64 nanoseconds.
                let secs = get_u64(v)?;
                let nanos = get_u64(v.get(8..).unwrap_or(&[]))?;
                if secs != 0 || nanos != 0 {
                    p.last_handshake = Some(UNIX_EPOCH + Duration::new(secs, nanos.min(999_999_999) as u32));
                }
            }
            WGPEER_A_RX_BYTES => p.rx_bytes = get_u64(v)?,
            WGPEER_A_TX_BYTES => p.tx_bytes = get_u64(v)?,
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => p.keepalive = get_u16(v)?,
            WGPEER_A_ALLOWEDIPS => {
                for (_, ip) in attrs(v)? {
                    p.allowed_ips.push(decode_allowed_ip(ip)?);
                }
            }
            _ => {}
        }
    }
    if !has_key {
        return Err(bad("peer without a public key"));
    }
    Ok(p)
}

/// Adds one GET_DEVICE reply to `dev`. Big devices come in several
/// messages, and a peer with many allowed IPs may continue in the next.
fn decode_device_part(payload: &[u8], dev: &mut Device) -> io::Result<()> {
    for (t, v) in attrs(payload)? {
        match t {
            WGDEVICE_A_PUBLIC_KEY => dev.public_key = Some(key(v)?),
            WGDEVICE_A_LISTEN_PORT => dev.listen_port = get_u16(v)?,
            WGDEVICE_A_FWMARK => dev.fwmark = get_u32(v)?,
            WGDEVICE_A_PEERS => {
                for (_, peer) in attrs(v)? {
                    let p = decode_peer(peer)?;
                    match dev.peers.last_mut() {
                        Some(last) if last.public_key == p.public_key => last.allowed_ips.extend(p.allowed_ips),
                        _ => dev.peers.push(p),
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// ---- The socket ----------------------------------------------------------------

/// A generic netlink socket bound to the wireguard family, in the calling
/// thread's network namespace.
pub struct Wg {
    sock: Socket,
    family: u16,
    seq: u32,
    buf: Vec<u8>,
}

impl Wg {
    pub fn open() -> io::Result<Wg> {
        let mut sock = Socket::new(NETLINK_GENERIC)?;
        sock.bind_auto()?;
        sock.connect(&SocketAddr::new(0, 0))?;
        let mut wg = Wg { sock, family: GENL_ID_CTRL, seq: 0, buf: vec![0; 64 * 1024] };
        let mut a = Attrs::default();
        let mut name = WG_GENL_NAME.as_bytes().to_vec();
        name.push(0);
        a.put(CTRL_ATTR_FAMILY_NAME, &name);
        let replies = wg.exchange(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, 0, &a.0).map_err(|e| match e.raw_os_error() {
            Some(2) => io::Error::new(io::ErrorKind::NotFound, "the kernel has no WireGuard (modprobe wireguard)"),
            _ => e,
        })?;
        let id = replies
            .iter()
            .find_map(|r| attrs(r).ok()?.into_iter().find(|(t, _)| *t == CTRL_ATTR_FAMILY_ID).and_then(|(_, v)| get_u16(v).ok()))
            .ok_or_else(|| bad("no family id"))?;
        wg.family = id;
        Ok(wg)
    }

    /// Sends one request; returns the payloads (after the genl header) of
    /// its replies. Waits for the ACK, or for DONE on a dump.
    fn exchange(&mut self, family: u16, cmd: u8, version: u8, flags: u16, attrs: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let flags = NLM_F_REQUEST | NLM_F_ACK | flags;
        let len = 16 + 4 + attrs.len();
        let mut msg = Vec::with_capacity(len);
        msg.extend_from_slice(&(len as u32).to_ne_bytes());
        msg.extend_from_slice(&family.to_ne_bytes());
        msg.extend_from_slice(&flags.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&[cmd, version, 0, 0]);
        msg.extend_from_slice(attrs);
        self.sock.send(&msg, 0)?;
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        let mut out = vec![];
        loop {
            let n = self.sock.recv(&mut &mut self.buf[..], 0)?;
            let mut off = 0;
            while off + 16 <= n {
                let b = &self.buf[off..n];
                let mlen = u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize;
                let mtype = u16::from_ne_bytes(b[4..6].try_into().unwrap());
                let mseq = u32::from_ne_bytes(b[8..12].try_into().unwrap());
                if mlen < 16 || mlen > b.len() {
                    return Err(bad("truncated message"));
                }
                off += mlen.next_multiple_of(4);
                if mseq != seq {
                    continue;
                }
                match mtype {
                    NLMSG_ERROR => {
                        let code = i32::from_ne_bytes(b.get(16..20).ok_or_else(|| bad("short error"))?.try_into().unwrap());
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        if !dump {
                            return Ok(out);
                        }
                    }
                    NLMSG_DONE => return Ok(out),
                    _ => out.push(b.get(20..mlen).ok_or_else(|| bad("short reply"))?.to_vec()),
                }
            }
        }
    }

    /// Configures interface `ifindex` (which must be a WireGuard link).
    pub fn set_device(&mut self, ifindex: u32, cfg: &DeviceConfig) -> io::Result<()> {
        let attrs = encode_set(ifindex, cfg);
        self.exchange(self.family, WG_CMD_SET_DEVICE, WG_GENL_VERSION, 0, &attrs).map(drop)
    }

    pub fn get_device(&mut self, ifindex: u32) -> io::Result<Device> {
        let mut a = Attrs::default();
        a.u32(WGDEVICE_A_IFINDEX, ifindex);
        let parts = self.exchange(self.family, WG_CMD_GET_DEVICE, WG_GENL_VERSION, NLM_F_DUMP, &a.0)?;
        let mut dev = Device::default();
        for p in &parts {
            decode_device_part(p, &mut dev)?;
        }
        Ok(dev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> DeviceConfig {
        DeviceConfig {
            private_key: [7; 32],
            listen_port: Some(51820),
            fwmark: 0x4762_0000,
            peers: vec![PeerConfig {
                public_key: [9; 32],
                preshared_key: None,
                endpoint: Some("192.0.2.1:51820".parse().unwrap()),
                allowed_ips: vec![("0.0.0.0".parse().unwrap(), 0), ("::".parse().unwrap(), 0)],
                keepalive: 25,
            }],
        }
    }

    #[test]
    fn attributes_are_padded_and_nested() {
        let mut a = Attrs::default();
        a.put(1, &[1, 2, 3]);
        a.nested(2, |n| n.u16(3, 0xabcd));
        assert_eq!(a.0.len(), 8 + 4 + 8);
        let top = attrs(&a.0).unwrap();
        assert_eq!(top[0], (1, &[1u8, 2, 3][..]));
        assert_eq!(top[1].0, 2, "the nested flag is masked off");
        assert_eq!(attrs(top[1].1).unwrap(), [(3, &0xabcdu16.to_ne_bytes()[..])]);
    }

    #[test]
    fn truncated_attributes_are_refused() {
        assert!(attrs(&[8, 0, 1, 0, 1]).is_err(), "claims 8 bytes, has 5");
        assert!(attrs(&[2, 0, 1, 0]).is_err(), "shorter than its header");
        assert_eq!(attrs(&[]).unwrap(), []);
    }

    #[test]
    fn socket_addresses_match_the_kernels_layout() {
        let v4: IpSocketAddr = "192.0.2.1:51820".parse().unwrap();
        let b = sockaddr(&v4);
        assert_eq!(b.len(), 16);
        assert_eq!(&b[2..4], &51820u16.to_be_bytes(), "port in network order");
        assert_eq!(&b[4..8], &[192, 0, 2, 1]);
        assert_eq!(parse_sockaddr(&b).unwrap(), v4);
        let v6: IpSocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let b = sockaddr(&v6);
        assert_eq!(b.len(), 28);
        assert_eq!(parse_sockaddr(&b).unwrap(), v6);
        assert!(parse_sockaddr(&[99, 0, 0, 0]).is_err());
    }

    /// What we'd send decodes back to the same peers: the encoder and the
    /// decoder agree on the layout (the sandbox test checks the kernel does).
    #[test]
    fn a_set_request_reads_back_as_the_same_peers() {
        let c = cfg();
        let all = encode_set(5, &c);
        let top = attrs(&all).unwrap();
        assert!(top.iter().any(|(t, v)| *t == WGDEVICE_A_IFINDEX && *v == 5u32.to_ne_bytes()));
        assert!(top.iter().any(|(t, v)| *t == WGDEVICE_A_FLAGS && *v == WGDEVICE_F_REPLACE_PEERS.to_ne_bytes()));
        let mut dev = Device::default();
        decode_device_part(&all, &mut dev).unwrap();
        assert_eq!((dev.listen_port, dev.fwmark), (51820, 0x4762_0000));
        let p = &dev.peers[0];
        assert_eq!((p.public_key, p.endpoint, p.keepalive), ([9; 32], c.peers[0].endpoint, 25));
        assert_eq!(p.allowed_ips, c.peers[0].allowed_ips);
        assert_eq!(p.last_handshake, None);
    }

    #[test]
    fn handshake_times() {
        let peer = |secs: u64, nanos: u64| {
            let mut a = Attrs::default();
            a.put(WGPEER_A_PUBLIC_KEY, &[1; 32]);
            let mut ts = secs.to_ne_bytes().to_vec();
            ts.extend_from_slice(&nanos.to_ne_bytes());
            a.put(WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
            decode_peer(&a.0).unwrap().last_handshake
        };
        assert_eq!(peer(0, 0), None, "the kernel's \"never\"");
        assert_eq!(peer(1_700_000_000, 5), Some(UNIX_EPOCH + Duration::new(1_700_000_000, 5)));
        let mut no_key = Attrs::default();
        no_key.u16(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, 25);
        assert!(decode_peer(&no_key.0).is_err());
    }

    #[test]
    fn a_peer_split_across_messages_is_joined() {
        let mut c = cfg();
        let mut dev = Device::default();
        decode_device_part(&encode_set(5, &c), &mut dev).unwrap();
        c.peers[0].allowed_ips = vec![("10.0.0.0".parse().unwrap(), 8)];
        decode_device_part(&encode_set(5, &c), &mut dev).unwrap();
        assert_eq!(dev.peers.len(), 1);
        assert_eq!(dev.peers[0].allowed_ips.len(), 3);
    }
}
