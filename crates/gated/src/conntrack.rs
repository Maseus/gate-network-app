//! Forgetting connections an earlier gated pinned (6.4).
//!
//! Gate pins a connection to its route by putting the route's mark on its
//! conntrack entry (decision 3), and that outlives gated: an established
//! TCP connection's entry lasts for days, a UDP stream's for as long as it
//! flows. Across a normal restart that's the point (slots are kept, so the
//! mark still names the same route). But when slots start afresh (no
//! `slots.json`), a mark names whichever route gets that slot now: the dev
//! machine's check saw a game stream, pinned to a Direct route by an
//! earlier run, steered into a new run's tunnel. So gated forgets every
//! connection carrying one of Gate's marks when slots start afresh, and on
//! `--remove-rules`. Those connections then start over (most reconnect).
//!
//! One ctnetlink request: delete, filtered by mark (`CTA_MARK` +
//! `CTA_MARK_MASK`), which the kernel applies to every entry of every family.

use crate::ruleset::{MARK_BASE, MARK_MASK};
use netlink_sys::{protocols::NETLINK_NETFILTER, Socket, SocketAddr};
use std::io;

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLMSG_ERROR: u16 = 2;
const CTA_MARK: u16 = 8;
const CTA_MARK_MASK: u16 = 21;

/// The request: header, `nfgenmsg` (any family), mark and mask (big-endian).
fn request(seq: u32, mark: u32, mask: u32) -> Vec<u8> {
    let attr = |ty: u16, v: u32| {
        let mut a = 8u16.to_ne_bytes().to_vec();
        a.extend_from_slice(&ty.to_ne_bytes());
        a.extend_from_slice(&v.to_be_bytes());
        a
    };
    let mut body = vec![0u8, 0, 0, 0]; // AF_UNSPEC, NFNETLINK_V0, res_id 0
    body.extend(attr(CTA_MARK, mark));
    body.extend(attr(CTA_MARK_MASK, mask));
    let len = 16 + body.len();
    let mut msg = Vec::with_capacity(len);
    msg.extend_from_slice(&(len as u32).to_ne_bytes());
    msg.extend_from_slice(&(NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_DELETE).to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend(body);
    msg
}

/// Deletes every conntrack entry whose mark matches `mark` under `mask`,
/// in the calling thread's network namespace.
pub fn forget(mark: u32, mask: u32) -> io::Result<()> {
    let mut sock = Socket::new(NETLINK_NETFILTER)?;
    sock.bind_auto()?;
    sock.connect(&SocketAddr::new(0, 0))?;
    sock.send(&request(1, mark, mask), 0)?;
    let mut buf = vec![0u8; 8192];
    loop {
        let n = sock.recv(&mut &mut buf[..], 0)?;
        let mut off = 0;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if len < 16 || off + len > n {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "conntrack netlink: truncated reply"));
            }
            if ty == NLMSG_ERROR {
                let code = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                return match code {
                    0 => Ok(()),
                    // Nothing matched.
                    c if -c == nix::libc::ENOENT => Ok(()),
                    // No ctnetlink subsystem: nf_conntrack_netlink isn't
                    // loaded and couldn't be (a kernel updated under the
                    // running one, 8.1's first real run).
                    c if -c == nix::libc::EINVAL => Err(io::Error::new(io::ErrorKind::Unsupported, UNAVAILABLE)),
                    c => Err(io::Error::from_raw_os_error(-c)),
                };
            }
            off += len.next_multiple_of(4);
        }
    }
}

/// The error when the kernel has no conntrack netlink to ask.
pub const UNAVAILABLE: &str = "the kernel's conntrack netlink (nf_conntrack_netlink) isn't loaded and can't be (often: the kernel was updated since this boot)";

/// Forgets every connection pinned with one of Gate's marks.
pub fn forget_gate_marks() -> io::Result<()> {
    forget(MARK_BASE, MARK_MASK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_filters_by_gates_marks() {
        let m = request(7, MARK_BASE, MARK_MASK);
        assert_eq!(m.len(), 16 + 4 + 8 + 8);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()) as usize, m.len());
        assert_eq!(u16::from_ne_bytes(m[4..6].try_into().unwrap()), 0x0102, "ctnetlink, delete");
        assert_eq!(&m[16..20], &[0, 0, 0, 0], "any family");
        assert_eq!(&m[24..28], &0x4761_0000u32.to_be_bytes(), "the mark, big-endian");
        assert_eq!(u16::from_ne_bytes(m[30..32].try_into().unwrap()), CTA_MARK_MASK);
        assert_eq!(&m[32..36], &0xffff_0000u32.to_be_bytes());
    }
}
