//! A small synchronous rtnetlink client: requests that wait for the kernel's
//! ACK, and dumps. gated runs on plain threads, so this avoids an async
//! runtime just to talk to the kernel.

use netlink_packet_core::{NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use std::io;

pub struct Netlink {
    sock: Socket,
    seq: u32,
    buf: Vec<u8>,
}

fn bad_data(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("netlink: {e}"))
}

impl Netlink {
    /// A socket in the calling thread's network namespace.
    pub fn open() -> io::Result<Self> {
        let mut sock = Socket::new(NETLINK_ROUTE)?;
        sock.bind_auto()?;
        sock.connect(&SocketAddr::new(0, 0))?;
        Ok(Netlink { sock, seq: 0, buf: vec![0; 64 * 1024] })
    }

    fn send(&mut self, msg: RouteNetlinkMessage, flags: u16) -> io::Result<u32> {
        self.seq = self.seq.wrapping_add(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.seq;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(msg));
        packet.finalize();
        let mut out = vec![0; packet.buffer_len()];
        packet.serialize(&mut out);
        self.sock.send(&out, 0)?;
        Ok(self.seq)
    }

    /// Hands each reply to `seq` to `f` until `f` returns `Some`.
    fn replies<T>(
        &mut self,
        seq: u32,
        mut f: impl FnMut(NetlinkPayload<RouteNetlinkMessage>) -> Option<io::Result<T>>,
    ) -> io::Result<T> {
        loop {
            let n = self.sock.recv(&mut &mut self.buf[..], 0)?;
            let mut off = 0;
            while off < n {
                let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&self.buf[off..n]).map_err(bad_data)?;
                let len = msg.header.length as usize;
                if len == 0 {
                    return Err(bad_data("zero-length message"));
                }
                off += (len + 3) & !3;
                if msg.header.sequence_number != seq {
                    continue; // a late reply to an earlier request
                }
                if let Some(done) = f(msg.payload) {
                    return done;
                }
            }
        }
    }

    /// Sends a change and waits for the kernel to accept or refuse it.
    pub fn request(&mut self, msg: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        let seq = self.send(msg, flags | NLM_F_ACK)?;
        self.replies(seq, |p| match p {
            NetlinkPayload::Error(e) => Some(match e.code {
                None => Ok(()),
                Some(code) => Err(io::Error::from_raw_os_error(-code.get())),
            }),
            _ => None,
        })
    }

    /// Calls `f` on a thread of its own whenever a network interface
    /// appears, goes or changes state, an address comes or goes, or a route
    /// changes (rtnetlink's link, address and route groups), so routing can
    /// follow at once: a re-created tunnel has a new index (5.2), and a new
    /// Wi-Fi network brings new local networks (5.6).
    pub fn watch_network(f: impl Fn() + Send + 'static) -> io::Result<()> {
        const RTMGRP_LINK: u32 = 0x1;
        const RTMGRP_IPV4_IFADDR: u32 = 0x10;
        const RTMGRP_IPV4_ROUTE: u32 = 0x40;
        const RTMGRP_IPV6_IFADDR: u32 = 0x100;
        const RTMGRP_IPV6_ROUTE: u32 = 0x400;
        let groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE;
        let mut sock = Socket::new(NETLINK_ROUTE)?;
        sock.bind(&SocketAddr::new(0, groups))?;
        std::thread::spawn(move || {
            let mut buf = vec![0; 64 * 1024];
            loop {
                match sock.recv(&mut &mut buf[..], 0) {
                    Ok(_) => f(),
                    // ENOBUFS: events were lost; a sync catches up on all of them.
                    Err(e) if e.raw_os_error() == Some(nix::libc::ENOBUFS) => f(),
                    Err(e) => {
                        eprintln!("gated: stopped watching network interfaces: {e}");
                        return;
                    }
                }
            }
        });
        Ok(())
    }

    /// Calls `f` whenever anything in nftables changes (roadmap 8.0b):
    /// tables, chains, rules, sets, elements. gated's own changes too; the
    /// caller only uses it as a cue to check that Gate's table is still
    /// there, so something else flushing the ruleset (`systemctl restart
    /// nftables`, a firewall reload) is noticed at once, not at the next
    /// periodic look. Needs CAP_NET_ADMIN, like enforcing.
    pub fn watch_nftables(f: impl Fn() + Send + 'static) -> io::Result<()> {
        const NFNLGRP_NFTABLES: u32 = 7;
        let mut sock = Socket::new(netlink_sys::protocols::NETLINK_NETFILTER)?;
        sock.bind(&SocketAddr::new(0, 0))?;
        sock.add_membership(NFNLGRP_NFTABLES)?;
        std::thread::spawn(move || {
            let mut buf = vec![0; 64 * 1024];
            loop {
                match sock.recv(&mut &mut buf[..], 0) {
                    Ok(_) => f(),
                    Err(e) if e.raw_os_error() == Some(nix::libc::ENOBUFS) => f(),
                    Err(e) => {
                        eprintln!("gated: stopped watching nftables: {e}");
                        return;
                    }
                }
            }
        });
        Ok(())
    }

    /// Everything the kernel returns for a dump request.
    pub fn dump(&mut self, msg: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
        let seq = self.send(msg, NLM_F_DUMP)?;
        let mut out = vec![];
        self.replies(seq, |p| match p {
            NetlinkPayload::InnerMessage(m) => {
                out.push(m);
                None
            }
            NetlinkPayload::Done(_) => Some(Ok(())),
            NetlinkPayload::Error(e) => Some(Err(e.code.map_or_else(
                || bad_data("dump ended with an ACK"),
                |c| io::Error::from_raw_os_error(-c.get()),
            ))),
            _ => None,
        })?;
        Ok(out)
    }
}
