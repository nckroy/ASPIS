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
//! **A script can ask for more** with a step `peer:NAME` (`lines::Send`): the
//! scenes of the `scenes` module, in which routers come and go, a DHCPv6
//! server answers, or somebody lies. When a scene is over, the line
//! `link-peer: NAME done` joins what the run has seen, and `link-peer: failed`
//! if it can't be. Such a line has no fixed place among the node's, so a run
//! may only judge what comes after it.
//!
//! **For the runs with time servers** ([`outside`]) the announced router names a
//! name server, and passes packets on to that and to the servers, and back. In
//! every other run it passes nothing on, and nobody is there.
//!
//! **It reads and writes frames by itself,** with no code of `crates/net`,
//! which it tests. Its own tests compare the two, and play each scene with the
//! node's own stack.

mod dhcp;
mod frames;
mod lies;
mod link;
pub mod outside;
#[path = "../../fuzz/nts-peer/src/places.rs"]
mod places;
#[cfg(test)]
mod played;
mod scenes;

use std::io::{self, ErrorKind};
use std::net::Ipv6Addr;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::socket::{setsockopt, sockopt};

use dhcp::{Did, Heard};
use frames::Mac;
use link::Link;
use outside::{Came, Outside};
#[cfg(test)]
pub use scenes::SERVERS;
pub use scenes::{again, drivers, floods, lease, lease_lies, peer, routers};

/// Each check, and the scenes that it is for.
#[cfg(test)]
pub const CHECKED: [(Check, &[&str]); 7] = [
    (peer, scenes::PEER),
    (routers, scenes::ROUTERS),
    (lease, scenes::LEASE),
    (lease_lies, scenes::LEASE_LIES),
    (floods, scenes::FLOODS),
    (again, scenes::AGAIN),
    (drivers, scenes::DRIVERS),
];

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

/// The port of the node's client that talks to [`ECHO`] (`t-udp`).
const CLIENT: u16 = 51516;

// Only with scenes.
/// The neighbor's link-local address.
pub const NEAR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 2);
/// A node that the announced routers lead to, in a prefix of its own.
pub const BEYOND: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 4, 0, 0, 0, 1);
/// What the routers announce once the network has another number, 64 bits.
/// It shares fewer bits with [`BEYOND`] than [`PREFIX`], so a node that knows
/// both takes the old one unless it sees that this one replaced it.
pub const PREFIX_2: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 0xa, 0, 0, 0, 0);
/// The second router that announces [`PREFIX`].
pub const ROUTER_2: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0xc);
/// An address in [`PREFIX`] that nobody has.
pub const DEAD: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 0, 0xdead);

/// How often the router speaks when nobody asks.
const ANNOUNCED_EVERY: Duration = Duration::from_secs(10);
/// How often the thread looks whether it is still needed.
const LOOK: Duration = Duration::from_millis(100);
/// The same during a flood.
const LOOK_FLOOD: Duration = Duration::from_millis(1);
/// The same with time servers, whose packets come beside the node's. Half of
/// it is in what the node must take for the way back.
const LOOK_OUTSIDE: Duration = Duration::from_millis(2);
/// The most frames that it sends in one run.
const FRAMES_MAX: usize = 20_000;
/// What its own socket holds. On macOS a UNIX datagram socket holds 4,096
/// octets otherwise, so QEMU would lose a third frame.
const HOLDS: usize = 1 << 20;
/// How long it waits for room in QEMU's socket, whose size it can't change,
/// and how long between tries.
const ROOM_WITHIN: Duration = Duration::from_secs(1);
const TRY_EVERY: Duration = Duration::from_millis(1);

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
    /// Packets to somebody outside, and from there ([`outside`]).
    pub passed: (usize, usize),

    // For the scenes.
    /// The node's card.
    card: Mac,
    /// Solicitations for a router.
    asked: usize,
    /// Each solicitation but checks for duplicates: when, and for whom.
    solicited: Vec<(Duration, Ipv6Addr)>,
    /// Addresses that the node wanted and another node had.
    taken: Vec<Ipv6Addr>,
    /// The node told all others that it has this address.
    defenses: Vec<(Duration, Ipv6Addr)>,
    /// Echo replies but the first to each of the peer's own numbered requests,
    /// and ICMPv6 errors.
    replies: usize,
    errors: usize,
    /// The numbered echo requests.
    barriers: u16,
    /// What came for the DHCPv6 servers, and what each did: when, who and
    /// what.
    dhcp: Vec<Heard>,
    unread: usize,
    did: Vec<(Duration, Ipv6Addr, Did)>,
    /// When the honest router came after made-up ones.
    honest: Option<Duration>,
    /// How many frames of each flood QEMU took.
    floods: Vec<(lies::Kind, u16)>,
    /// What came of the checks beside them ([`link::Checks`]), one for each.
    checks: Vec<link::Checked>,
    scenes: Vec<Took>,
    failed: Option<String>,
}

/// A scene that is done: when it began, and when what it waited for was there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Took {
    scene: &'static str,
    began: Duration,
    met: Duration,
}

/// A datagram of the node's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echoed {
    pub from: (Ipv6Addr, u16),
    pub to: (Ipv6Addr, u16),
    /// The card that it went to.
    card: Mac,
    /// The octets of its data.
    length: usize,
}

/// Says what is wrong with what the peer saw in a run.
pub type Check = fn(&Tally) -> Result<(), String>;

impl Tally {
    /// The datagrams for `to` that went back.
    pub fn of(&self, to: Ipv6Addr) -> impl Iterator<Item = &Echoed> {
        self.echoes.iter().filter(move |e| e.to.0 == to)
    }

    /// The messages of one kind that the DHCPv6 servers heard.
    fn dhcp_of(&self, kind: u8) -> impl Iterator<Item = &Heard> {
        self.dhcp.iter().filter(move |h| h.asked.kind == kind)
    }

    /// For a run's log.
    pub fn said(&self) -> String {
        let mut said = format!(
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
        );
        if self.passed != (0, 0) {
            let (to, from) = self.passed;
            said += &format!("; {to} packets went to the time servers, and {from} came");
        }
        if self.scenes.is_empty() {
            return said;
        }
        said += &format!(
            "; behind the announced routers {} came back, and by a link-local address {}; the node looked for a router {} times, for others {} times, and defended {} addresses",
            self.of(BEYOND).count(),
            self.of(NEAR).count(),
            self.asked,
            self.solicited.len(),
            self.defenses.len(),
        );
        for t in &self.scenes {
            let (began, took) = (t.began.as_secs_f32(), (t.met - t.began).as_secs_f32());
            said += &format!("; {} at {began:.1} s took {took:.1} s", t.scene);
        }
        for (at, _, did) in &self.did {
            said += &format!("; a DHCPv6 server {did:?} at {:.1} s", at.as_secs_f32());
        }
        for (kind, taken) in &self.floods {
            said += &format!("; QEMU took {taken} frames of {kind:?}");
        }
        for c in &self.checks {
            said += &format!(
                "; beside a flood the router and the neighbor heard {:?} times that the node is there, and {} times not in three tries",
                c.answered, c.in_vain
            );
        }
        said
    }
}

/// A run with time servers: the node had some of what it asked for, by one
/// address, and sent nothing to a place where nobody is.
pub fn time(t: &Tally) -> Result<(), String> {
    sent_nowhere(t)?;
    match (t.passed, t.cut, t.over) {
        ((1.., 1..), 0, 0) => Ok(()),
        _ => Err("too few packets of the time servers', or some that were cut".into()),
    }
}

/// A run whose node may ask nobody: it was on the link and heard the router,
/// and sent neither a name server nor anybody else a packet.
pub fn no_time(t: &Tally) -> Result<(), String> {
    sent_nowhere(t)?;
    match (t.passed, t.announcements, t.frames) {
        ((0, 0), 1.., 1..) => Ok(()),
        ((0, 0), ..) => Err("the node wasn't on the link".into()),
        ((n, _), ..) => Err(format!("{n} packets for time servers")),
    }
}

fn sent_nowhere(t: &Tally) -> Result<(), String> {
    match (&t.failed, t.strays.first()) {
        (Some(why), _) => Err(why.clone()),
        (_, Some(e)) => Err(format!("a datagram for {} port {}", e.to.0, e.to.1)),
        _ => Ok(()),
    }
}

/// Whether `ip` is in [`PREFIX`].
pub fn in_prefix(ip: Ipv6Addr) -> bool {
    ip.segments()[..4] == PREFIX.segments()[..4]
}

/// Whether `ip` is in [`PREFIX_2`].
fn is_renumbered(ip: Ipv6Addr) -> bool {
    ip.segments()[..4] == PREFIX_2.segments()[..4]
}

/// The peer, whose thread ends when this is dropped, or by [`Peer::end`].
pub struct Peer {
    over: Arc<AtomicBool>,
    scenes: Sender<&'static scenes::Scene>,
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
    /// Starts it on [`bind`]'s socket, once that is connected to QEMU's. It
    /// calls `say` with each of its lines, and the line's end.
    pub fn start(
        socket: UnixDatagram,
        outside: Option<Outside>,
        say: impl Fn(String) + Send + 'static,
    ) -> io::Result<Peer> {
        socket.set_read_timeout(Some(LOOK))?;
        // Linux waits for room by itself, for so long.
        socket.set_write_timeout(Some(TRY_EVERY))?;
        let over = Arc::<AtomicBool>::default();
        let stop = Arc::clone(&over);
        let (scenes, asked) = channel();
        let thread = thread::spawn(move || serve(&socket, outside, &stop, &asked, &say));
        Ok(Peer {
            over,
            scenes,
            thread: Some(thread),
        })
    }

    /// Has the peer play the scene `name`.
    pub fn scene(&self, name: &str) -> Result<(), String> {
        let scene = scenes::named(name).ok_or(format!("the link peer has no scene {name}"))?;
        let sent = self.scenes.send(scene);
        sent.map_err(|_| "the link peer's thread is gone".into())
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

fn serve(
    socket: &UnixDatagram,
    mut outside: Option<Outside>,
    over: &AtomicBool,
    asked: &Receiver<&'static scenes::Scene>,
    say: &impl Fn(String),
) -> Tally {
    let start = Instant::now();
    let mut link = Link::new();
    link.outside = outside.is_some();
    let mut sent = 0;
    let mut data = [0; 2048];
    let mut look = LOOK;
    while !over.load(Ordering::Relaxed) {
        if let Ok(scene) = asked.try_recv() {
            link.play(scene, start.elapsed());
        }
        let mut answers = match socket.recv(&mut data) {
            Ok(n) => link.hears(&data[..n], start.elapsed()),
            Err(e) => {
                // Another error comes at once, and may come again.
                if !is_wait(&e) {
                    thread::sleep(LOOK);
                }
                Vec::new()
            }
        };
        if let Some(o) = &mut outside {
            exchange(&mut link, o);
        }
        answers.extend(link.tick(start.elapsed()));
        for frame in answers {
            if sent == FRAMES_MAX {
                link.t.over += 1;
            } else if send(socket, &frame, over) {
                sent += 1;
            } else {
                link.t.lost += 1;
            }
        }
        // **One of a flood that finds no room is dropped at once,** so that it
        // never holds an honest frame up.
        let junk = link.junk().filter(|_| sent < FRAMES_MAX);
        if let Some(junk) = &junk
            && socket.send(junk).is_ok()
        {
            sent += 1;
            link.junk_taken();
        }
        let wanted = match &outside {
            _ if junk.is_some() => LOOK_FLOOD,
            Some(_) => LOOK_OUTSIDE,
            None => LOOK,
        };
        if wanted != look && socket.set_read_timeout(Some(wanted)).is_ok() {
            look = wanted;
        }
        for line in link.lines.drain(..) {
            println!("{line}");
            say(line + "\n");
        }
    }
    if let Some(o) = outside {
        let (lines, ended) = o.end();
        for line in lines {
            println!("{line}");
        }
        if let Err(why) = ended {
            link.t.failed.get_or_insert(why);
        }
    }
    link.t.card = link.node.card;
    link.t
}

/// Hands the time servers what the node sent them, and takes what they have.
fn exchange(link: &mut Link, o: &mut Outside) {
    for packet in std::mem::take(&mut link.passed) {
        if !o.send(&packet) {
            link.fail("the time servers", "take no packets");
        }
    }
    while let Some(came) = o.came() {
        match came {
            Came::Packet(packet) => link.comes(&packet),
            Came::Line(line) => link.lines.push(line),
            Came::Over => link.fail("the time servers", "are gone"),
        }
    }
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use aspis_net::nd::NdOption;
    use aspis_net::send::{Outgoing, Path as Way, write};
    use aspis_net::{Address, Local, Message, Prefix, Received, receive};

    use super::frames::{ALL_NODES, ETHER, IPV6};
    use super::link::{GATEWAY_CARD, NEIGHBOR_CARD, ROUTER_CARD};
    use super::*;

    const CARDS: [(Ipv6Addr, Mac); 3] = [
        (ROUTER, ROUTER_CARD),
        (GATEWAY, GATEWAY_CARD),
        (NEIGHBOR, NEIGHBOR_CARD),
    ];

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

    /// The link's one answer to a frame, with no scene.
    fn answer(link: &mut Link, frame: &[u8]) -> Option<Vec<u8>> {
        let mut all = link.hears(frame, Duration::ZERO);
        assert!(all.len() <= 1);
        all.pop()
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
        let mut l = Link::new();
        let frame = answer(&mut l, &asked).unwrap();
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
        assert_eq!((l.t.announcements, l.t.frames), (1, 1));
    }

    #[test]
    fn a_solicitation_finds_each_card() {
        let mut l = Link::new();
        for (ip, card) in CARDS {
            let frame = answer(&mut l, &solicitation(NODE, ip)).unwrap();
            let r = heard(&frame);
            assert_eq!((r.source, r.destination, r.mac.0), (ip, NODE, card));
            let Message::Advertisement(a) = r.message else {
                panic!("{r:?}");
            };
            assert_eq!((a.target, a.router), (ip, ip != NEIGHBOR));
            assert!(a.solicited && a.replaces);
            assert_eq!(a.link.unwrap().0, card);
        }
        assert_eq!(l.t.found, 3);
        // Nobody has these, and a check for duplicates gets no answer.
        for (from, target) in [
            (NODE, FAR),
            (NODE, NODE),
            (Ipv6Addr::UNSPECIFIED, NODE),
            (Ipv6Addr::UNSPECIFIED, NEIGHBOR),
        ] {
            assert_eq!(answer(&mut l, &solicitation(from, target)), None);
        }
        assert_eq!((l.t.found, l.t.frames), (3, 7));
    }

    #[test]
    fn a_datagram_comes_back_by_the_right_card_only() {
        let mut l = Link::new();
        for data in [&b""[..], b"odd", &[7; 1452]] {
            for (to, card) in [(NEIGHBOR, NEIGHBOR_CARD), (FAR, GATEWAY_CARD)] {
                let frame = answer(&mut l, &datagram(card, to, ECHO, data)).unwrap();
                let r = heard(&frame);
                assert_eq!((r.source, r.destination, r.mac.0), (to, NODE, card));
                let Message::Datagram(d) = r.message else {
                    panic!("{r:?}");
                };
                let ports = (d.source_port, d.destination_port);
                assert_eq!((ports, d.data), ((ECHO, 51516), data));
            }
        }
        assert_eq!((l.t.of(NEIGHBOR).count(), l.t.of(FAR).count()), (3, 3));
        // The announced router passes nothing on, and nobody else is there.
        for (card, to, port) in [
            (CARDS[0].1, FAR, ECHO),
            (CARDS[0].1, BEYOND, ECHO),
            (CARDS[0].1, NEIGHBOR, ECHO),
            (NEIGHBOR_CARD, NEAR, ECHO),
            (frames::ALL_NODES_CARD, dhcp::SERVERS, dhcp::SERVER_PORT),
            (GATEWAY_CARD, NEIGHBOR, ECHO),
            (NEIGHBOR_CARD, NEIGHBOR, 9),
        ] {
            assert_eq!(answer(&mut l, &datagram(card, to, port, b"stray")), None);
        }
        assert_eq!((l.t.echoes.len(), l.t.strays.len(), l.t.cut), (6, 7, 0));
    }

    /// With time servers outside, the router names the name server, and packets
    /// for them go out and come back, each with a hop less. It still leads
    /// nowhere else.
    #[test]
    fn the_router_leads_to_the_time_servers_and_nowhere_else() {
        let mut l = Link::new();
        l.outside = true;
        l.announce(Duration::ZERO);
        let frame = l.out.pop().unwrap();
        let Message::Router(r) = heard(&frame).message else {
            panic!("no router");
        };
        let mut options = r.options;
        let names = options.find_map(|o| match o {
            NdOption::Dns(d) => Some(d),
            _ => None,
        });
        let names = names.unwrap();
        assert_eq!(names.lifetime, 1800);
        assert_eq!(names.iter().collect::<Vec<_>>(), [places::RESOLVER]);

        let card = CARDS[0].1;
        for (to, port) in [
            (places::RESOLVER, 53),
            (places::address(0), 123),
            (places::address(4), 123),
        ] {
            let asks = datagram(card, to, port, b"what is the time");
            assert_eq!(answer(&mut l, &asks), None);
            let out = l.passed.pop().unwrap();
            assert_eq!(out[7], 63);
            assert_eq!([&out[..7], &out[8..]], [&asks[14..21], &asks[22..]]);
            // The same from there.
            let back = frames::packet(
                ((card, CARD), (to, NODE)),
                frames::UDP,
                64,
                frames::udp(port, 51516, b"late"),
            );
            l.comes(&back[14..]);
            let frame = l.out.pop().unwrap();
            let r = heard(&frame);
            assert_eq!((r.source, r.mac.0), (to, card));
            assert!(matches!(r.message, Message::Datagram(d) if d.data == b"late"));
            assert_eq!(frame[21], 63);
        }
        assert_eq!((l.t.passed, l.t.strays.len()), ((3, 3), 0));

        // Everybody else is as far away as before.
        for to in [
            FAR,
            BEYOND,
            Ipv6Addr::from_bits(places::RESOLVER.to_bits() + 1),
        ] {
            assert_eq!(answer(&mut l, &datagram(card, to, 123, b"")), None);
        }
        assert_eq!((l.t.strays.len(), l.passed.len()), (3, 0));
        assert_eq!(l.t.failed, None);
        // Not by another card, and nothing comes for anybody else.
        answer(&mut l, &datagram(GATEWAY_CARD, places::RESOLVER, 53, b""));
        assert!(l.passed.is_empty() && l.t.failed.take().is_some());
        let mut back = datagram(card, places::RESOLVER, 53, b"")[14..].to_vec();
        for packet in [&back[..], &back[..39], &[]] {
            l.comes(packet);
            assert!(l.out.is_empty() && l.t.failed.take().is_some());
        }

        // Without them, no place is there, and no name server is named.
        let mut l = Link::new();
        l.announce(Duration::ZERO);
        let frame = l.out.pop().unwrap();
        let Message::Router(mut r) = heard(&frame).message else {
            panic!("no router");
        };
        assert!(!r.options.any(|o| matches!(o, NdOption::Dns(_))));
        let asks = datagram(card, places::RESOLVER, 53, b"");
        assert_eq!(answer(&mut l, &asks), None);
        assert_eq!((l.t.strays.len(), l.passed.len()), (1, 0));
        l.node.wide = Some(NODE);
        back[8..24].copy_from_slice(&places::RESOLVER.octets());
        back[24..40].copy_from_slice(&NODE.octets());
        l.comes(&back);
        assert!(l.out.is_empty() && l.t.failed.is_some());
    }

    #[test]
    fn what_is_no_whole_frame_is_counted_and_not_answered() {
        let mut l = Link::new();
        let whole = datagram(NEIGHBOR_CARD, NEIGHBOR, ECHO, b"datagram");
        let two = [&whole[..], &whole[..]].concat();
        for n in 0..whole.len() {
            assert_eq!(answer(&mut l, &whole[..n]), None, "{n}");
        }
        assert_eq!(answer(&mut l, &two), None);
        assert_eq!((l.t.cut, l.t.others), (whole.len() + 1 - 14, 14));
        let mut other = whole.clone();
        other[12..14].copy_from_slice(&[8, 0]);
        assert_eq!(answer(&mut l, &other), None);
        assert_eq!((l.t.others, l.t.echoes.len()), (15, 0));
        // Random octets behind a good header.
        for next in 0..=255 {
            let mut f = whole.clone();
            f[20] = next;
            f[ETHER + IPV6] = next.wrapping_mul(7);
            answer(&mut l, &f);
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
        let peer = Peer::start(ours, None, |_| {}).unwrap();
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
        let peer = Peer::start(ours, None, |_| {}).unwrap();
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

    /// A scene that a script asks for says that it is done, and a name that is
    /// none is refused.
    #[test]
    fn a_scene_is_asked_for_by_its_name() {
        let dir = Dir::new("scene");
        let (ours, qemu) = dir.cable();
        let (lines, said) = channel();
        let peer = Peer::start(ours, None, move |line| lines.send(line).unwrap()).unwrap();
        let why = peer.scene("nonsense").unwrap_err();
        assert_eq!(why, "the link peer has no scene nonsense");
        peer.scene("open").unwrap();
        let next = || said.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(next(), "link-peer: open done\n");
        // The next one needs the node's address.
        peer.scene("bad").unwrap();
        assert!(next().starts_with("link-peer: failed: bad: "));
        // The neighbor has its link-local address now.
        let mut data = [0; 2048];
        let asks = datagram(NEIGHBOR_CARD, NEAR, ECHO, b"near");
        qemu.send(&asks).unwrap();
        let n = qemu.recv(&mut data).unwrap();
        assert_eq!(heard(&data[..n]).source, NEAR);
        let t = peer.end().unwrap();
        assert_eq!((t.of(NEAR).count(), t.scenes.len()), (1, 1));
        assert!(t.failed.is_some() && t.said().contains("; open at "));
    }

    #[test]
    fn it_ends_when_nobody_is_there_and_when_it_is_dropped() {
        let dir = Dir::new("gone");
        let (ours, qemu) = dir.cable();
        let peer = Peer::start(ours, None, |_| {}).unwrap();
        qemu.send(b"no frame").unwrap();
        drop(qemu);
        let start = Instant::now();
        thread::sleep(Duration::from_millis(300));
        let t = peer.end().unwrap();
        assert_eq!((t.others, t.frames), (1, 0));
        let ours = bind(&dir.0).unwrap();
        drop(Peer::start(ours, None, |_| {}).unwrap());
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
