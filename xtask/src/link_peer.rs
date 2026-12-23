// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The other end of a guest's network cable, for the boot tests (C75):
//! routers and nodes that behave well, over QEMU's `dgram` backend. Its two
//! ends are UNIX datagram sockets in the run's directory, so no frame gets
//! onto the host's network. One datagram is one Ethernet frame.
//!
//! - [`ROUTER`] announces [`PREFIX`], when it is asked and every
//!   [`ANNOUNCED_EVERY`]. It passes nothing on.
//! - [`GATEWAY`] announces nothing: a node knows it only by a setting. It
//!   passes on what is for [`FAR`], and what comes back.
//! - [`NEIGHBOR`] is a node on the link, in [`PREFIX`].
//! - [`FAR`] is behind [`GATEWAY`], in a prefix of its own.
//! - The neighbor and the far node send each UDP datagram for [`ECHO`] back.
//!
//! **It reads and writes frames by itself,** with no code of `crates/net`,
//! which it tests. Its own tests compare the two.

use std::io::{self, ErrorKind};
use std::net::Ipv6Addr;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::socket::{setsockopt, sockopt};

/// QEMU's socket and the peer's, in the run's directory. Their paths are
/// relative to it, since macOS limits a socket's path to 104 octets.
pub const QEMU_SOCKET: &str = "q.sock";
pub const PEER_SOCKET: &str = "p.sock";

/// The network that [`ROUTER`] announces, of 64 bits.
pub const PREFIX: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 0, 0);
/// The router whose announcements a node hears.
pub const ROUTER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0xa);
/// The router that a node must be told of.
pub const GATEWAY: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0xb);
/// A node on the link.
pub const NEIGHBOR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 0, 2);
/// A node behind [`GATEWAY`].
pub const FAR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 3, 0, 0, 0, 1);
/// The echo port (RFC 862).
pub const ECHO: u16 = 7;

type Mac = [u8; 6];
/// Whom a solicitation finds, and by which card.
const CARDS: [(Ipv6Addr, Mac); 3] = [
    (ROUTER, [2, 0, 0, 0xc7, 5, 0xa]),
    (GATEWAY, GATEWAY_CARD),
    (NEIGHBOR, NEIGHBOR_CARD),
];
const GATEWAY_CARD: Mac = [2, 0, 0, 0xc7, 5, 0xb];
const NEIGHBOR_CARD: Mac = [2, 0, 0, 0xc7, 5, 2];

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_NODES_CARD: Mac = [0x33, 0x33, 0, 0, 0, 1];

/// How often the router speaks when nobody asks.
const ANNOUNCED_EVERY: Duration = Duration::from_secs(10);
/// How often the thread looks whether it is still needed.
const LOOK: Duration = Duration::from_millis(100);
/// The most frames that it sends in one run.
const FRAMES_MAX: usize = 20_000;
/// What its own socket holds. On macOS a UNIX datagram socket holds 4,096
/// octets otherwise, so QEMU would lose a third frame.
const HOLDS: usize = 1 << 20;
/// How long it waits for room in QEMU's socket, whose size it can't change,
/// and how long between tries.
const ROOM_WITHIN: Duration = Duration::from_secs(1);
const TRY_EVERY: Duration = Duration::from_millis(1);

const ETHER: usize = 14;
const IPV6: usize = 40;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const ROUTER_SOLICITATION: u8 = 133;
const SOLICITATION: u8 = 135;

/// What the peer saw and did.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Tally {
    /// Frames that hold IPv6.
    pub frames: usize,
    /// Those whose length isn't their packet's: so a datagram wasn't one
    /// frame.
    pub cut: usize,
    /// Frames of another kind, such as the firmware's.
    pub others: usize,
    pub announcements: usize,
    /// Solicitations that found somebody.
    pub found: usize,
    /// The datagrams that went back.
    pub echoes: Vec<Echoed>,
    /// Datagrams for anybody else, each with where it is from and for.
    pub strays: Vec<Echoed>,
    /// Frames that found no room in QEMU's socket, or no QEMU.
    pub lost: usize,
    /// Frames over [`FRAMES_MAX`], which weren't sent.
    pub over: usize,
}

/// A datagram of the node's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echoed {
    pub from: (Ipv6Addr, u16),
    pub to: (Ipv6Addr, u16),
}

/// Says what is wrong with what the peer saw in a run.
pub type Check = fn(&Tally) -> Result<(), String>;

impl Tally {
    /// The datagrams for `to` that went back.
    pub fn of(&self, to: Ipv6Addr) -> impl Iterator<Item = &Echoed> {
        self.echoes.iter().filter(move |e| e.to.0 == to)
    }

    /// For a run's log.
    pub fn said(&self) -> String {
        format!(
            "the link peer saw {} frames of IPv6, {} of them cut, and {} others; it sent {} announcements, found {} nodes for solicitations and sent {} datagrams of a neighbor and {} of a far node back; {} datagrams went elsewhere, {} frames were lost",
            self.frames,
            self.cut,
            self.others,
            self.announcements,
            self.found,
            self.of(NEIGHBOR).count(),
            self.of(FAR).count(),
            self.strays.len(),
            self.lost + self.over,
        )
    }
}

/// Whether `ip` is in [`PREFIX`].
pub fn in_prefix(ip: Ipv6Addr) -> bool {
    ip.segments()[..4] == PREFIX.segments()[..4]
}

/// The peer, whose thread ends when this is dropped, or by [`Peer::end`].
pub struct Peer {
    over: Arc<AtomicBool>,
    thread: Option<JoinHandle<Tally>>,
}

/// The peer's socket in `dir`, before there is a QEMU, whose socket of an
/// earlier run goes away.
pub fn bind(dir: &Path) -> io::Result<UnixDatagram> {
    for name in [PEER_SOCKET, QEMU_SOCKET] {
        if let Err(e) = std::fs::remove_file(dir.join(name))
            && e.kind() != ErrorKind::NotFound
        {
            return Err(e);
        }
    }
    let socket = UnixDatagram::bind(dir.join(PEER_SOCKET))?;
    setsockopt(&socket, sockopt::RcvBuf, &HOLDS)?;
    Ok(socket)
}

impl Peer {
    /// Starts it on [`bind`]'s socket, once that is connected to QEMU's.
    pub fn start(socket: UnixDatagram) -> io::Result<Peer> {
        socket.set_read_timeout(Some(LOOK))?;
        // Linux waits for room by itself, for so long.
        socket.set_write_timeout(Some(TRY_EVERY))?;
        let over = Arc::<AtomicBool>::default();
        let stop = Arc::clone(&over);
        let thread = thread::spawn(move || serve(&socket, &stop));
        Ok(Peer {
            over,
            thread: Some(thread),
        })
    }

    /// Ends the thread, and gives what it saw. None if the thread panicked.
    pub fn end(mut self) -> Option<Tally> {
        self.stop()
    }

    fn stop(&mut self) -> Option<Tally> {
        self.over.store(true, Ordering::Relaxed);
        self.thread.take()?.join().ok()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve(socket: &UnixDatagram, over: &AtomicBool) -> Tally {
    let mut t = Tally::default();
    let mut sent = 0;
    // The first announcement is a node's to ask for.
    let mut announced = Instant::now();
    let mut data = [0; 2048];
    while !over.load(Ordering::Relaxed) {
        let answer = match socket.recv(&mut data) {
            Ok(n) => answer(&data[..n], &mut t),
            Err(e) => {
                // Another error comes at once, and may come again.
                if !is_wait(&e) {
                    thread::sleep(LOOK);
                }
                None
            }
        };
        let due = announced.elapsed() >= ANNOUNCED_EVERY;
        let unasked = due.then(|| {
            announced = Instant::now();
            t.announcements += 1;
            announcement()
        });
        for frame in answer.into_iter().chain(unasked) {
            if sent == FRAMES_MAX {
                t.over += 1;
            } else if send(socket, &frame, over) {
                sent += 1;
            } else {
                t.lost += 1;
            }
        }
    }
    t
}

/// Whether nothing came in time, or no room did.
fn is_wait(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// "No buffer space available": ENOBUFS, which `io::ErrorKind` has no name
/// for.
const NO_SPACE: i32 = if cfg!(target_os = "linux") { 105 } else { 55 };

/// Sends a frame, and says whether QEMU's socket took it. It tries again
/// while that has no room, for [`ROOM_WITHIN`] at most.
fn send(socket: &UnixDatagram, frame: &[u8], over: &AtomicBool) -> bool {
    let start = Instant::now();
    loop {
        match socket.send(frame) {
            Ok(_) => return true,
            Err(e) if is_wait(&e) || e.raw_os_error() == Some(NO_SPACE) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // QEMU is gone.
            Err(_) => return false,
        }
        if start.elapsed() >= ROOM_WITHIN || over.load(Ordering::Relaxed) {
            return false;
        }
        thread::sleep(TRY_EVERY);
    }
}

/// The octets of an IPv6 packet's upper layer, and who sent it to whom.
struct Packet<'a> {
    card: Mac,
    to_card: Mac,
    from: Ipv6Addr,
    to: Ipv6Addr,
    next: u8,
    upper: &'a [u8],
}

fn ip(octets: &[u8]) -> Option<Ipv6Addr> {
    Some(Ipv6Addr::from(<[u8; 16]>::try_from(octets).ok()?))
}

fn u16_at(octets: &[u8], at: usize) -> Option<u16> {
    let two = octets.get(at..at + 2)?;
    Some(u16::from_be_bytes(two.try_into().ok()?))
}

/// Reads a frame's headers. None if there is no IPv6 in it, or if its length
/// isn't the packet's.
fn read<'a>(frame: &'a [u8], t: &mut Tally) -> Option<Packet<'a>> {
    if u16_at(frame, 12) != Some(0x86dd) {
        t.others += 1;
        return None;
    }
    t.frames += 1;
    let length = u16_at(frame, ETHER + 4).map(usize::from);
    if length.map(|n| ETHER + IPV6 + n) != Some(frame.len()) {
        t.cut += 1;
        return None;
    }
    Some(Packet {
        to_card: frame.get(..6)?.try_into().ok()?,
        card: frame.get(6..12)?.try_into().ok()?,
        next: *frame.get(ETHER + 6)?,
        from: ip(frame.get(ETHER + 8..ETHER + 24)?)?,
        to: ip(frame.get(ETHER + 24..ETHER + 40)?)?,
        upper: frame.get(ETHER + IPV6..)?,
    })
}

/// What the link says to a frame of the node's.
fn answer(frame: &[u8], t: &mut Tally) -> Option<Vec<u8>> {
    let p = read(frame, t)?;
    match (p.next, *p.upper.first()?) {
        (ICMPV6, ROUTER_SOLICITATION) => {
            t.announcements += 1;
            Some(announcement())
        }
        (ICMPV6, SOLICITATION) => {
            let target = ip(p.upper.get(8..24)?)?;
            let &(target, card) = CARDS.iter().find(|(ip, _)| *ip == target)?;
            // From `::` it is a check for duplicates, and none of these
            // addresses is anybody's to take.
            if p.from.is_unspecified() {
                return None;
            }
            t.found += 1;
            let router = target != NEIGHBOR;
            // Asked for, and it replaces what the node knew.
            let flags = u8::from(router) << 7 | 0x60;
            let mut body = vec![136, 0, 0, 0, flags, 0, 0, 0];
            body.extend(target.octets());
            body.extend([2, 1]);
            body.extend(card);
            Some(packet((card, p.card), (target, p.from), ICMPV6, 255, body))
        }
        (UDP, _) => {
            let (from, to) = (u16_at(p.upper, 0)?, u16_at(p.upper, 2)?);
            let seen = Echoed {
                from: (p.from, from),
                to: (p.to, to),
            };
            let takes = [(NEIGHBOR, NEIGHBOR_CARD), (FAR, GATEWAY_CARD)];
            if to != ECHO || !takes.contains(&(p.to, p.to_card)) {
                t.strays.push(seen);
                return None;
            }
            t.echoes.push(seen);
            let mut body = Vec::with_capacity(p.upper.len());
            body.extend(to.to_be_bytes());
            body.extend(from.to_be_bytes());
            // The length stays. The checksum is made anew, though a swap
            // doesn't change it.
            body.extend(p.upper.get(4..6)?);
            body.extend([0, 0]);
            body.extend(p.upper.get(8..)?);
            Some(packet((p.to_card, p.card), (p.to, p.from), UDP, 64, body))
        }
        _ => None,
    }
}

/// The router's announcement (RFC 4861, section 4.2): it is a default
/// router for half an hour, addresses in [`PREFIX`] are on the link, and a
/// node makes its own there.
fn announcement() -> Vec<u8> {
    let (_, card) = CARDS[0];
    // The hop limit to start with, neither M nor O, 1,800 s, and nothing
    // about the two timers.
    let mut body = vec![134, 0, 0, 0, 64, 0];
    body.extend(1800_u16.to_be_bytes());
    body.extend([0; 8]);
    body.extend([1, 1]);
    body.extend(card);
    // The MTU.
    body.extend([5, 1, 0, 0]);
    body.extend(1500_u32.to_be_bytes());
    // The prefix, with L and A, for a day, and preferred for four hours.
    body.extend([3, 4, 64, 0xc0]);
    body.extend(86_400_u32.to_be_bytes());
    body.extend(14_400_u32.to_be_bytes());
    body.extend([0; 4]);
    body.extend(PREFIX.octets());
    packet(
        (card, ALL_NODES_CARD),
        (ROUTER, ALL_NODES),
        ICMPV6,
        255,
        body,
    )
}

/// A frame around `body`, whose checksum is 0 and is filled in.
fn packet(
    (from_card, to_card): (Mac, Mac),
    (from, to): (Ipv6Addr, Ipv6Addr),
    next: u8,
    hop_limit: u8,
    mut body: Vec<u8>,
) -> Vec<u8> {
    let sum = match (next, checksum(from, to, next, &body)) {
        // Zero says that a datagram has none (RFC 8200, section 8.1).
        (UDP, 0) => 0xffff,
        (_, sum) => sum,
    };
    let at = if next == UDP { 6 } else { 2 };
    body[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    let mut f = Vec::with_capacity(ETHER + IPV6 + body.len());
    f.extend(to_card);
    f.extend(from_card);
    f.extend([0x86, 0xdd]);
    f.extend([0x60, 0, 0, 0]);
    f.extend((body.len() as u16).to_be_bytes());
    f.extend([next, hop_limit]);
    f.extend(from.octets());
    f.extend(to.octets());
    f.extend(body);
    f
}

/// The checksum of ICMPv6 and UDP (RFC 8200, section 8.1).
fn checksum(from: Ipv6Addr, to: Ipv6Addr, next: u8, body: &[u8]) -> u16 {
    let length = (body.len() as u32).to_be_bytes();
    let (from, to) = (from.octets(), to.octets());
    let parts: [&[u8]; 5] = [&from, &to, &length, &[0, 0, 0, next], body];
    let pairs = parts.iter().flat_map(|p| p.chunks(2));
    let mut sum: u32 = pairs
        .map(|p| u32::from(p[0]) << 8 | u32::from(*p.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use aspis_net::nd::NdOption;
    use aspis_net::send::{Outgoing, Path as Way, write};
    use aspis_net::{Address, Local, Message, Prefix, Received, receive};

    use super::*;

    const CARD: Mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    /// The node's address in [`PREFIX`].
    const NODE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 0, 0x99);

    /// A frame of the node's, by the stack's own writer.
    fn sent(to_card: Mac, from: Ipv6Addr, to: Ipv6Addr, what: &Outgoing<'_>) -> Vec<u8> {
        let path = Way {
            from: aspis_net::Mac(CARD),
            to: aspis_net::Mac(to_card),
            source: from,
            destination: to,
        };
        let mut frame = [0; 1514];
        let n = write(&mut frame, &path, what).unwrap();
        frame[..n].to_vec()
    }

    fn datagram(to_card: Mac, to: Ipv6Addr, port: u16, data: &[u8]) -> Vec<u8> {
        let what = Outgoing::Datagram {
            source_port: 51516,
            destination_port: port,
            ecn: 0,
            data,
            hop_limit: 64,
        };
        sent(to_card, NODE, to, &what)
    }

    fn solicitation(from: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
        let what = Outgoing::Solicitation {
            target,
            link: (!from.is_unspecified()).then_some(aspis_net::Mac(CARD)),
            nonce: None,
        };
        let group = aspis_net::addr::solicited_node(&target);
        sent(aspis_net::Mac::of_group(&group).0, from, group, &what)
    }

    /// Has the stack's own reader check a frame of the peer's.
    fn heard(frame: &[u8]) -> Received<'_> {
        let own = [Address {
            ip: NODE,
            tentative: false,
        }];
        let local = Local {
            mac: aspis_net::Mac(CARD),
            max_frame: 1514,
            addresses: &own,
        };
        receive(frame, &local).unwrap()
    }

    #[test]
    fn the_announcement_is_one_that_the_node_takes() {
        let what = Outgoing::RouterSolicitation { link: None };
        let all = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
        let asked = sent([0x33, 0x33, 0, 0, 0, 2], Ipv6Addr::UNSPECIFIED, all, &what);
        let mut t = Tally::default();
        let frame = answer(&asked, &mut t).unwrap();
        let r = heard(&frame);
        assert_eq!(
            (r.source, r.destination, r.mac.0),
            (ROUTER, ALL_NODES, CARDS[0].1)
        );
        let Message::Router(r) = r.message else {
            panic!("{r:?}");
        };
        assert_eq!((r.managed, r.other, r.lifetime), (false, false, 1800));
        assert_eq!(r.link.unwrap().0, CARDS[0].1);
        let prefixes: Vec<_> = r
            .options
            .filter_map(|o| match o {
                NdOption::Prefix(p) => Some(p),
                _ => None,
            })
            .collect();
        let [p] = prefixes[..] else {
            panic!("{prefixes:?}");
        };
        assert_eq!(p.prefix, Prefix::slash_64(&PREFIX));
        assert!(p.on_link && p.autonomous && p.preferred < p.valid);
        assert_eq!((t.announcements, t.frames), (1, 1));
    }

    #[test]
    fn a_solicitation_finds_each_card() {
        let mut t = Tally::default();
        for (ip, card) in CARDS {
            let frame = answer(&solicitation(NODE, ip), &mut t).unwrap();
            let r = heard(&frame);
            assert_eq!((r.source, r.destination, r.mac.0), (ip, NODE, card));
            let Message::Advertisement(a) = r.message else {
                panic!("{r:?}");
            };
            assert_eq!((a.target, a.router), (ip, ip != NEIGHBOR));
            assert!(a.solicited && a.replaces);
            assert_eq!(a.link.unwrap().0, card);
        }
        assert_eq!(t.found, 3);
        // Nobody has these, and a check for duplicates gets no answer.
        for (from, target) in [
            (NODE, FAR),
            (NODE, NODE),
            (Ipv6Addr::UNSPECIFIED, NODE),
            (Ipv6Addr::UNSPECIFIED, NEIGHBOR),
        ] {
            assert_eq!(answer(&solicitation(from, target), &mut t), None);
        }
        assert_eq!((t.found, t.frames), (3, 7));
    }

    #[test]
    fn a_datagram_comes_back_by_the_right_card_only() {
        let mut t = Tally::default();
        for data in [&b""[..], b"odd", &[7; 1452]] {
            for (to, card) in [(NEIGHBOR, NEIGHBOR_CARD), (FAR, GATEWAY_CARD)] {
                let frame = answer(&datagram(card, to, ECHO, data), &mut t).unwrap();
                let r = heard(&frame);
                assert_eq!((r.source, r.destination, r.mac.0), (to, NODE, card));
                let Message::Datagram(d) = r.message else {
                    panic!("{r:?}");
                };
                let ports = (d.source_port, d.destination_port);
                assert_eq!((ports, d.data), ((ECHO, 51516), data));
            }
        }
        assert_eq!((t.of(NEIGHBOR).count(), t.of(FAR).count()), (3, 3));
        // The announced router passes nothing on.
        for (card, to, port) in [
            (CARDS[0].1, FAR, ECHO),
            (GATEWAY_CARD, NEIGHBOR, ECHO),
            (NEIGHBOR_CARD, NEIGHBOR, 9),
        ] {
            assert_eq!(answer(&datagram(card, to, port, b"stray"), &mut t), None);
        }
        assert_eq!((t.echoes.len(), t.strays.len(), t.cut), (6, 3, 0));
    }

    #[test]
    fn what_is_no_whole_frame_is_counted_and_not_answered() {
        let mut t = Tally::default();
        let whole = datagram(NEIGHBOR_CARD, NEIGHBOR, ECHO, b"datagram");
        let two = [&whole[..], &whole[..]].concat();
        for n in 0..whole.len() {
            assert_eq!(answer(&whole[..n], &mut t), None, "{n}");
        }
        assert_eq!(answer(&two, &mut t), None);
        assert_eq!((t.cut, t.others), (whole.len() + 1 - 14, 14));
        let mut other = whole.clone();
        other[12..14].copy_from_slice(&[8, 0]);
        assert_eq!(answer(&other, &mut t), None);
        assert_eq!((t.others, t.echoes.len()), (15, 0));
        // Random octets behind a good header.
        for next in 0..=255 {
            let mut f = whole.clone();
            f[20] = next;
            f[ETHER + IPV6] = next.wrapping_mul(7);
            answer(&f, &mut t);
        }
    }

    /// A directory of its own for a test's two sockets, gone at the end.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let name = format!("aspis-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        /// The peer's socket, and one in QEMU's place.
        fn cable(&self) -> (UnixDatagram, UnixDatagram) {
            let ours = bind(&self.0).unwrap();
            let qemu = UnixDatagram::bind(self.0.join(QEMU_SOCKET)).unwrap();
            ours.connect(self.0.join(QEMU_SOCKET)).unwrap();
            qemu.connect(self.0.join(PEER_SOCKET)).unwrap();
            qemu.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            (ours, qemu)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn many_full_frames_wait_for_the_peer_and_each_is_answered() {
        const FRAMES: usize = 100;
        let dir = Dir::new("many");
        let (ours, qemu) = dir.cable();
        let frame = datagram(NEIGHBOR_CARD, NEIGHBOR, ECHO, &[7; 1452]);
        assert_eq!(frame.len(), 1514);
        // More than macOS's 4,096 octets, before anybody reads. Linux may
        // hold fewer datagrams, and its sender then waits.
        let first = if cfg!(target_os = "linux") { 8 } else { 50 };
        for _ in 0..first {
            qemu.send(&frame).unwrap();
        }
        let peer = Peer::start(ours).unwrap();
        let mut back = 0;
        let mut data = [0; 2048];
        let mut take = |back: &mut usize| {
            let n = qemu.recv(&mut data).unwrap();
            // The first announcement may come between them on a slow host.
            *back += usize::from(matches!(heard(&data[..n]).message, Message::Datagram(_)));
        };
        while back < first {
            take(&mut back);
        }
        for _ in first..FRAMES {
            qemu.send(&frame).unwrap();
            let had = back;
            while back == had {
                take(&mut back);
            }
        }
        let t = peer.end().unwrap();
        assert_eq!((t.echoes.len(), t.cut, t.lost, t.over), (FRAMES, 0, 0, 0));
    }

    /// QEMU doesn't read, so its socket is full soon. The peer gives the
    /// rest up, and ends when it is asked to.
    #[test]
    fn a_full_socket_holds_nobody_up_for_long() {
        let dir = Dir::new("full");
        let (ours, qemu) = dir.cable();
        qemu.set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let peer = Peer::start(ours).unwrap();
        let frame = datagram(NEIGHBOR_CARD, NEIGHBOR, ECHO, &[7; 1452]);
        for _ in 0..600 {
            // Linux's socket holds fewer, and is full once the peer waits.
            if qemu.send(&frame).is_err() {
                break;
            }
        }
        thread::sleep(ROOM_WITHIN + Duration::from_millis(200));
        let start = Instant::now();
        let t = peer.end().unwrap();
        assert!(start.elapsed() < Duration::from_secs(5), "{t:?}");
        assert!(t.lost >= 1, "{}", t.said());
    }

    #[test]
    fn it_ends_when_nobody_is_there_and_when_it_is_dropped() {
        let dir = Dir::new("gone");
        let (ours, qemu) = dir.cable();
        let peer = Peer::start(ours).unwrap();
        qemu.send(b"no frame").unwrap();
        drop(qemu);
        let start = Instant::now();
        thread::sleep(Duration::from_millis(300));
        let t = peer.end().unwrap();
        assert_eq!((t.others, t.frames), (1, 0));
        let ours = bind(&dir.0).unwrap();
        drop(Peer::start(ours).unwrap());
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
