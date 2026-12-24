// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's end of the link: its addresses, its neighbors and routers,
//! and where each datagram goes.
//!
//! [`Stack`] is a state machine with no input or output of its own. A
//! server gives it frames, datagrams and the time, and it answers through
//! [`Out`]. Three calls make up its life:
//!
//! - [`Stack::frame`] takes one frame from the wire;
//! - [`Stack::send`] takes one datagram from a client. Its data stays where
//!   it is, in the client's slot, until the neighbor's card is known, and
//!   nobody else's datagram waits for it;
//! - [`Stack::tick`] serves the timers that are due by then, at most
//!   [`TIMERS`] in one call. [`Stack::next`] says when the next is.
//!
//! After each wake, a server calls [`Stack::tick`] first, until it gives
//! `false`. An address or a router that has ended is only gone then.
//!
//! **The wire can't fill a table, and strangers can't take what live peers
//! need**: `neighbors` says how, and `addresses` how a full table of
//! routers or prefixes gives up what is dead and keeps what is alive.

use core::net::Ipv6Addr;

use crate::{
    Address, Advertisement, Counters, Echo, Local, Mac, Message, Prefix, RouterAdvertisement,
    Solicitation,
    addr::{ALL_NODES, ALL_ROUTERS, REPORT_ROUTERS, is_node, solicited_node},
    addresses::{
        ADDRESSES, ANNOUNCED, AddressNeed, COLLISIONS, DEFEND_FOR, DNS_SERVERS, Dns, FAILED_FOR,
        FIRST_ANNOUNCED, FIXED, LEASED, LINK_LOCAL, Lifetime, OnLink, Origin, Own,
        PREFIX_LIFETIME_MAX, PREFIXES, ROUTER_LIFETIME_MAX, SILENT_FOR, Step, TWO_HOURS, place,
    },
    dhcp::{self, Client, Heard, IgnoredCounters, NoLease, Span, Wants, message},
    flows::{Flows, Opened},
    groups::{Groups, When},
    keep::{Keep, Network},
    nd::{NdOption, PrefixInfo},
    neighbors::{
        DOWN_FOR, Need, Neighbors, PROVE_EVERY, Place, REACHABLE, RETRANSMIT, Router, Times,
    },
    policy::{Kind, PRODUCTION, ROWS, Row},
    receive,
    send::{Outgoing, Path, write},
    time::{Clock, Limit, Random},
};

/// Most timers that one [`Stack::tick`] serves.
pub const TIMERS: usize = 8;
/// Most datagrams that wait for their neighbors' cards.
pub const WAITING: usize = 16;

// Sessions share the places for datagrams that wait and for neighbors that
// haven't answered, so one client's calls to dead peers can use up the
// other's. Strangers have places of their own, and never take another's. So
// that is no harm while a production build has one flow that isn't for
// strangers. Whoever adds a second one must first give each session its own
// share (ADR 0089, rule 13).
const _: () = assert!(for_the_realm(&PRODUCTION) <= 1);

/// How many of the flows aren't for strangers.
const fn for_the_realm(rows: &[Row]) -> usize {
    match rows {
        [] => 0,
        [row, rest @ ..] => !row.stranger as usize + for_the_realm(rest),
    }
}

// The stack hears DHCPv6's answers itself, so no flow has its ports. A random
// port is far above them.
const fn has_no_dhcp_port(rows: &[Row]) -> bool {
    match rows {
        [] => true,
        [Row { port, .. }, rest @ ..] => {
            !matches!(*port, dhcp::CLIENT_PORT | dhcp::SERVER_PORT) && has_no_dhcp_port(rest)
        }
    }
}
const _: () = assert!(has_no_dhcp_port(&ROWS));

/// Most of them that wait for one neighbor. A fifth takes the place of the
/// first.
pub const WAITING_FOR_ONE: usize = 4;
/// Most of them that answer strangers.
pub const WAITING_UNPROVED: usize = 8;
/// Most answers to solicitations in a second, but for those that only
/// neighbors that we know can have
/// ([`ANSWERS_KNOWN`](crate::neighbors::ANSWERS_KNOWN)). The defense of an
/// address isn't counted.
pub const ANSWERS: usize = 20;
/// So many of those only answer probes for our addresses, so that a flood
/// of other solicitations can't let another node take one of them.
pub const ANSWERS_FOR_PROBES: usize = 4;
/// Most echo replies in a second.
pub const ECHOES: usize = 10;
/// Most lines for the log in a minute.
pub const LINES: usize = 10;

/// The smallest MTU that IPv6 works with (RFC 8200, section 5).
pub const MTU_MIN: usize = 1280;
/// The largest that this stack uses: Ethernet's.
pub const MTU_MAX: usize = 1500;
/// An Ethernet header.
const ETHER: usize = 14;
/// The IPv6 and UDP headers.
const HEADERS: usize = 48;

/// How long a check for duplicates waits, and the longest random wait
/// before one, in milliseconds.
const CHECK: u64 = 1000;
/// Solicitations for routers that come one after the other, and the time
/// between them in seconds (RFC 4861, section 10). Later ones come at
/// doubling distances (RFC 7559), up to an hour.
const FIRST_SEARCHES: u32 = 3;
const SEARCH_EVERY: u64 = 4;
const SEARCH_EVERY_MOST: u64 = 3600;
/// For how long the first question to a DHCPv6 server waits for the network
/// that the last run gave itself a name for, in seconds. A router that was
/// asked announces itself within half a second, but at most every 3 s (RFC
/// 4861, section 10).
const NAME_WITHIN: u64 = 4;
/// The end of a router asks for others, at most once in so many seconds.
const SEARCH_AGAIN: u64 = 10;

/// The server's name for a session.
pub type Session = u64;

/// What a node knows of its network before it starts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// How many counts of the clock a second has.
    pub counts: u64,
    /// The fixed address and its prefix, whose addresses are on the link
    /// ([`Setting::Address`](crate::settings::Setting::Address)).
    pub address: Option<(Ipv6Addr, Prefix)>,
    /// The router to try first
    /// ([`Setting::Gateway`](crate::settings::Setting::Gateway)). It must be
    /// link-local or in the fixed address's prefix. Otherwise nobody could
    /// find its card, and it is ignored with a line for the log.
    pub gateway: Option<Ipv6Addr>,
}

/// A datagram to send, or a TCP segment, which goes the same way. Its data
/// stays with the client.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Outbound {
    /// The client's name for its data, which comes back with [`Out`].
    pub slot: u16,
    /// Its length in octets.
    pub length: u16,
    /// Where it goes.
    pub remote: Ipv6Addr,
    /// The port there.
    pub remote_port: u16,
    /// Where it comes from, or `::` to let the stack choose.
    pub local: Ipv6Addr,
    /// The two bits of explicit congestion notification.
    pub ecn: u8,
    /// Nobody has checked that `remote` is where it says.
    pub unproved: bool,
}

/// What became of a datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sent {
    /// It went out, through [`Out::datagram`].
    Out,
    /// It waits. Later [`Out::datagram`] or [`Out::given_up`] names it.
    Parked,
    /// It is refused, and stays the client's.
    Refused(Refused),
}

/// Why a datagram is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The session has no flow.
    NotOpen,
    /// The flow may not send there, or it is for strangers and the address is
    /// the node's own or on the link.
    NotAllowed,
    /// It is longer than [`Stack::max_payload`].
    TooLong,
    /// Its address isn't on the link, and no router is known. Or the link
    /// is down, or it is our own address.
    NoRoute,
    /// No address of ours fits, or the one that the client named isn't in
    /// use.
    NoAddress,
    /// The next node on its way doesn't answer, or the table has no place
    /// for one more stranger.
    Unreachable,
}

/// A datagram's headers. The server writes them before its data. Of a TCP
/// segment the client has a header of its own in the data, and gets both
/// ports and the checksum from here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Headers {
    /// What the flow carries.
    pub kind: Kind,
    /// Where the frame goes.
    pub path: Path,
    /// Our port.
    pub local_port: u16,
    /// The other end's port.
    pub remote_port: u16,
    /// The two bits of explicit congestion notification.
    pub ecn: u8,
    /// How many routers it may cross.
    pub hop_limit: u8,
}

impl Headers {
    /// Writes the whole frame ([`send::write()`](crate::send::write())). None
    /// for a segment without a whole header too.
    pub fn write(&self, out: &mut [u8], data: &[u8]) -> Option<usize> {
        let message = match self.kind {
            Kind::Datagrams => Outgoing::Datagram {
                source_port: self.local_port,
                destination_port: self.remote_port,
                ecn: self.ecn,
                data,
                hop_limit: self.hop_limit,
            },
            Kind::Segments => Outgoing::Segment {
                source_port: self.local_port,
                destination_port: self.remote_port,
                ecn: self.ecn,
                octets: data,
                hop_limit: self.hop_limit,
            },
        };
        write(out, &self.path, &message)
    }
}

/// A datagram or a TCP segment that came for a session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Inbound<'a> {
    /// Where it came from. Anybody can write that.
    pub remote: Ipv6Addr,
    /// The port there.
    pub remote_port: u16,
    /// Our address.
    pub local: Ipv6Addr,
    /// The two bits of explicit congestion notification.
    pub ecn: u8,
    /// What it carries. Of a segment it is all, with its header.
    pub data: &'a [u8],
}

/// Where a [`Stack`]'s answers go. It calls these in the order in which
/// they must happen, and a call that fails is like a frame that is lost.
pub trait Out {
    /// Send this frame.
    fn frame(&mut self, frame: &[u8]);
    /// Send the client's datagram in `slot` with these headers. The slot is
    /// free once it was copied.
    fn datagram(&mut self, session: Session, slot: u16, headers: &Headers);
    /// The datagram in `slot` waited in vain. The slot is free.
    fn given_up(&mut self, session: Session, slot: u16);
    /// Give the client this datagram.
    fn deliver(&mut self, session: Session, datagram: &Inbound<'_>);
    /// Write this over the last run's record.
    fn keep(&mut self, keep: &Keep);
    /// Write a line to the log. There are at most [`LINES`] in a minute.
    fn log(&mut self, line: Line);
}

/// A change that an operator may want to know of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Line {
    /// The link works, with this card.
    LinkUp(Mac),
    /// It works no longer.
    LinkDown,
    /// It can't carry IPv6: its longest frame is this, or its card has no
    /// address of a card.
    LinkUnfit(usize),
    /// The gateway is neither link-local nor in the fixed address's prefix,
    /// and is ignored.
    GatewayElsewhere(Ipv6Addr),
    /// An address is in use from now on.
    Assigned(Ipv6Addr),
    /// Another node has our address, or wants it: its card. We take
    /// another, or give a fixed address up for a while.
    Collision(Ipv6Addr, Mac),
    /// Another node said that it has an address that we use. It is told
    /// that we have it.
    Defended(Ipv6Addr, Mac),
    /// An address is given up for [`FAILED_FOR`] seconds.
    Failed(Ipv6Addr),
    /// A router is new.
    Router(Ipv6Addr),
    /// A router is gone.
    RouterGone(Ipv6Addr),
    /// A router was turned away, since the table is full.
    RouterRefused(Ipv6Addr),
    /// This router says that addresses come from DHCPv6, and we get none, for
    /// this reason. If that stays so, the operator must set a fixed one.
    Managed(Ipv6Addr, NoLease),
    /// A DHCPv6 server gave us an address, or lets us keep that of another:
    /// the address, and where the server's message came from.
    Leased(Ipv6Addr, Ipv6Addr),
    /// The address from a DHCPv6 server has ended, or was taken back.
    LeaseOver(Ipv6Addr),
}

/// Counts of what is ignored or turned away. A count stops at its highest
/// value.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct Counts {
    /// Frames that were dropped, by reason.
    pub dropped: Counters,
    /// Messages for DHCPv6's port that were ignored, by reason.
    pub dhcp: IgnoredCounters,
    /// Datagrams and segments for a port or from an address that no session
    /// has. Nobody answers them.
    pub nobody: u32,
    /// Our own frames that came back.
    pub loops: u32,
    /// Routers for which there was no place.
    pub routers_refused: u32,
    /// Prefixes for which there was no place.
    pub prefixes_refused: u32,
    /// Solicitations and echo requests over the limits.
    pub unanswered: u32,
    /// Lines over the limit.
    pub lines_held: u32,
    /// Neighbors that lost their place to another.
    pub neighbors_replaced: u32,
}

fn count(n: &mut u32) {
    *n = n.saturating_add(1);
}

/// Where one of the node's addresses stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddressState {
    /// It isn't in use yet: it is still checked for duplicates.
    Tentative,
    /// It is in use.
    Preferred,
    /// It works, but new conversations use another.
    Deprecated,
    /// Another node has it. It is tried again later.
    Failed,
}

/// The card, while the link is up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Link {
    mac: Mac,
    max_frame: usize,
}

/// A datagram that waits.
#[derive(Clone, Copy, Debug)]
struct Waiting {
    session: Session,
    row: &'static Row,
    port: u16,
    datagram: Outbound,
    /// Whose card it waits for.
    hop: Ipv6Addr,
    /// Goes up with each.
    order: u64,
}

/// The next node on the way to an address.
#[derive(Clone, Copy, Debug)]
struct Hop {
    ip: Ipv6Addr,
    /// The router's place. None for the address itself.
    router: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Timer {
    Neighbor(Need),
    /// A router's announcement is over.
    Router(usize),
    Address(usize, AddressNeed),
    OnLink(usize),
    Dns(usize),
    /// Look for routers.
    Search,
    /// Report changed groups.
    Report,
    /// Answer a query about groups.
    Answer,
    /// DHCPv6: ask, or let go what a server said.
    Dhcp,
}

/// The node's end of one link. It takes under 32 KiB, so it belongs in a
/// static.
#[derive(Clone, Debug)]
pub struct Stack {
    clock: Clock,
    config: Config,
    keep: Keep,
    link: Option<Link>,
    /// The longest frame of a link that was refused.
    unfit: Option<usize>,
    mtu: usize,
    /// The router that announced it. It ends with that.
    mtu_from: Option<usize>,
    hop_limit: u8,
    times: Times,
    /// The router that announced them. They end with it.
    times_from: Option<usize>,
    own: [Option<Own>; ADDRESSES],
    on_link: [Option<OnLink>; PREFIXES],
    dns: [Option<Dns>; DNS_SERVERS],
    /// The name servers that the operator set.
    names: [Option<Ipv6Addr>; DNS_SERVERS],
    neighbors: Neighbors,
    /// The router that datagrams went to last.
    router_in_use: Option<usize>,
    waiting: [Option<Waiting>; WAITING],
    order: u64,
    groups: Groups,
    search: When,
    /// How many solicitations for routers went out since the link came up,
    /// when the last did, and how long the wait after it was, in seconds.
    searches: u32,
    searched: Option<u64>,
    search_every: u64,
    dhcp: Client,
    flows: Flows<Session>,
    answers: Limit<ANSWERS>,
    echoes: Limit<ECHOES>,
    lines: Limit<LINES>,
    counts: Counts,
    generation: u64,
    /// The frame that is being written.
    buffer: [u8; ETHER + MTU_MAX],
}

/// Whether the node has an address in an announced prefix: one that it made
/// for it, or a leased one in a prefix of one link.
fn has_own(own: &[Option<Own>], prefix: &Prefix) -> bool {
    let mut own = own.iter().flatten();
    own.any(|o| match o.is_leased() {
        true => prefix.length() >= 64 && prefix.contains(&o.ip),
        false => o.lifetime.is_some() && o.prefix == *prefix,
    })
}

impl Stack {
    /// A stack with no link. `keep` is what the last run left, and
    /// `random`, 32 octets from the entropy service, is the secret if it
    /// left nothing. The caller writes [`Stack::keep`] into its page then.
    pub fn new(config: Config, keep: Option<Keep>, random: &[u8; 32]) -> Self {
        let clock = Clock::new(config.counts);
        Self {
            clock,
            config,
            keep: keep.unwrap_or(Keep::new(*random)),
            link: None,
            unfit: None,
            mtu: MTU_MAX,
            mtu_from: None,
            hop_limit: 64,
            times: Self::times(clock),
            times_from: None,
            own: [None; ADDRESSES],
            on_link: [None; PREFIXES],
            dns: [None; DNS_SERVERS],
            names: [None; DNS_SERVERS],
            neighbors: Neighbors::new(),
            router_in_use: None,
            waiting: [None; WAITING],
            order: 0,
            groups: Groups::new(),
            search: When::Never,
            searches: 0,
            searched: None,
            search_every: SEARCH_EVERY,
            dhcp: Client::new(),
            flows: Flows::new(),
            answers: Limit::new(),
            echoes: Limit::new(),
            lines: Limit::new(),
            counts: Counts::default(),
            generation: 0,
            buffer: [0; ETHER + MTU_MAX],
        }
    }

    /// RFC 4861, section 10.
    fn times(clock: Clock) -> Times {
        Times {
            clock,
            reachable: clock.seconds(30),
            retransmit: clock.seconds(1),
        }
    }

    // ---- What the server asks ------------------------------------------

    /// What the next run needs.
    pub const fn keep(&self) -> &Keep {
        &self.keep
    }

    /// Goes up with each change of anything that [`Stack::is_up`],
    /// [`Stack::max_payload`], [`Stack::addresses`] and
    /// [`Stack::dns_servers`] give.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the link works.
    pub const fn is_up(&self) -> bool {
        self.link.is_some()
    }

    /// The longest datagram's data.
    pub const fn max_payload(&self) -> usize {
        self.mtu - HEADERS
    }

    /// The node's addresses.
    pub fn addresses(&self) -> impl Iterator<Item = (Ipv6Addr, AddressState)> + '_ {
        self.own.iter().flatten().map(|o| {
            let state = match o.step {
                Step::Failed { .. } => AddressState::Failed,
                Step::Used { .. } if o.is_deprecated() => AddressState::Deprecated,
                Step::Used { .. } => AddressState::Preferred,
                _ => AddressState::Tentative,
            };
            (o.ip, state)
        })
    }

    /// The DNS servers, at most [`DNS_SERVERS`]: those that the operator set
    /// first ([`Stack::name_servers`]), then those from DHCPv6, as RFC 8106,
    /// section 5.3.1 has it, and then those that routers announced. Of what
    /// the operator left, the last place is a router's if one named any, so
    /// that no DHCPv6 server can push every honest one out.
    pub fn dns_servers(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        let (set, names) = (self.names, self.dhcp.names());
        let left = DNS_SERVERS - set.iter().flatten().count();
        let names = names.map(|ip| ip.filter(|_| !set.contains(&ip)));
        let routers = self.dns.iter().flatten().map(|d| d.ip);
        let routers =
            routers.filter(move |ip| !names.contains(&Some(*ip)) && !set.contains(&Some(*ip)));
        let kept = usize::from(routers.clone().next().is_some());
        let first = names.into_iter().flatten().take(left.saturating_sub(kept));
        let set = set.into_iter().flatten();
        set.chain(first).chain(routers).take(DNS_SERVERS)
    }

    /// Sets the operator's name servers
    /// ([`Setting::Dns`](crate::settings::Setting::Dns)), which stay through
    /// every change of the link. A server calls it before its first turn. One
    /// that is named twice counts once.
    pub fn name_servers(&mut self, servers: [Option<Ipv6Addr>; DNS_SERVERS]) {
        self.names = [None; DNS_SERVERS];
        for (n, ip) in servers.into_iter().enumerate() {
            if !self.names.contains(&ip)
                && let Some(place) = self.names.get_mut(n)
            {
                *place = ip;
            }
        }
        self.generation += 1;
    }

    /// The routers, the fixed gateway among them.
    pub fn routers(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.neighbors.routers().map(|(_, r)| r.neighbor.ip)
    }

    /// Whether routers were looked for in vain: the link-local address is
    /// then all that this network gives.
    pub fn is_alone(&self) -> bool {
        self.searches >= FIRST_SEARCHES && !self.has_router()
    }

    /// What was ignored.
    pub const fn counts(&self) -> &Counts {
        &self.counts
    }

    // ---- Sessions ------------------------------------------------------

    /// Opens the flow of a role ([`Flows::open`]). The datagrams of the
    /// session before that still wait are forgotten, since its slots end.
    pub fn open(&mut self, role: Option<u32>, session: Session) -> Option<Opened<Session>> {
        let opened = self.flows.open(role, session)?;
        if let Some(before) = opened.before {
            self.forget(before);
        }
        Some(opened)
    }

    /// The same for a flow with a random port ([`Flows::open_random`]).
    pub fn open_random(
        &mut self,
        role: Option<u32>,
        session: Session,
        random: &[u8; 32],
    ) -> Option<Opened<Session>> {
        let opened = self.flows.open_random(role, session, random)?;
        if let Some(before) = opened.before {
            self.forget(before);
        }
        Some(opened)
    }

    /// Takes a session's flow away, and forgets its datagrams.
    pub fn close(&mut self, session: Session) -> Option<&'static Row> {
        self.forget(session);
        self.flows.close(session)
    }

    /// The flow that a session has.
    pub fn flow(&self, session: Session) -> Option<&'static Row> {
        self.flows.of(session)
    }

    /// The local port of that flow.
    pub fn flow_port(&self, session: Session) -> Option<u16> {
        self.flows.port(session)
    }

    fn forget(&mut self, session: Session) {
        for place in &mut self.waiting {
            if place.is_some_and(|w| w.session == session) {
                *place = None;
            }
        }
    }

    // ---- The link ------------------------------------------------------

    /// The driver's news: whether the link works, the card's address and
    /// the longest frame. A change starts every address over. The same news
    /// again changes nothing.
    pub fn link(&mut self, up: bool, mac: Mac, max_frame: usize, now: u64, out: &mut dyn Out) {
        let fits = max_frame >= ETHER + MTU_MIN && mac.is_card();
        let max_frame = max_frame.min(ETHER + MTU_MAX);
        let link = (up && fits).then_some(Link { mac, max_frame });
        // Without a link, only the reason for that may be new.
        let unfit = (up && !fits).then_some(max_frame);
        if link == self.link && unfit == self.unfit {
            return;
        }
        self.unfit = unfit;
        for w in self.waiting.iter_mut().filter_map(Option::take) {
            out.given_up(w.session, w.datagram.slot);
        }
        self.link = link;
        self.generation += 1;
        self.own = [None; ADDRESSES];
        self.on_link = [None; PREFIXES];
        self.dns = [None; DNS_SERVERS];
        self.neighbors.clear();
        self.router_in_use = None;
        self.groups = Groups::new();
        self.search = When::Never;
        self.searches = 0;
        self.searched = None;
        self.search_every = SEARCH_EVERY;
        self.dhcp.link(now);
        self.times = Self::times(self.clock);
        self.times_from = None;
        self.hop_limit = 64;
        self.mtu = self.own_mtu();
        self.mtu_from = None;
        if link.is_none() {
            let line = unfit.map_or(Line::LinkDown, Line::LinkUnfit);
            return self.log(line, now, out);
        }
        self.log(Line::LinkUp(mac), now, out);
        let prefix = Prefix::slash_64(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0));
        self.add_address(LINK_LOCAL, prefix, None, now);
        if let Some((ip, prefix)) = self.config.address
            && let Some(place) = self.own.get_mut(FIXED)
        {
            *place = Some(Own::new(ip, prefix, 0, None, now));
        }
        if let Some(ip) = self.config.gateway {
            let fixed = self.config.address;
            let near = fixed.is_some_and(|(own, prefix)| ip != own && prefix.contains(&ip));
            if ip.is_unicast_link_local() || near {
                self.neighbors.add_router(ip, None, None, true, now);
            } else {
                self.log(Line::GatewayElsewhere(ip), now, out);
            }
        }
        self.search = When::Draw {
            since: now,
            most: self.clock.millis(CHECK),
        };
    }

    // ---- A frame from the wire -----------------------------------------

    /// One frame from the wire.
    pub fn frame(&mut self, frame: &[u8], now: u64, out: &mut dyn Out) {
        self.hears(frame, now, out);
        self.dhcp_follows(now, out);
    }

    /// The link's own MTU.
    fn own_mtu(&self) -> usize {
        self.link.map_or(MTU_MAX, |l| l.max_frame - ETHER)
    }

    fn hears(&mut self, frame: &[u8], now: u64, out: &mut dyn Out) {
        let Some(link) = self.link else { return };
        let mut addresses = [Address {
            ip: Ipv6Addr::UNSPECIFIED,
            tentative: true,
        }; ADDRESSES];
        let mut known = 0;
        let own = self.own.iter().flatten().filter(|o| !o.is_failed());
        for (place, o) in addresses.iter_mut().zip(own) {
            *place = Address {
                ip: o.ip,
                tentative: !o.is_used(),
            };
            known += 1;
        }
        let local = Local {
            mac: link.mac,
            max_frame: link.max_frame,
            addresses: addresses.get(..known).unwrap_or_default(),
        };
        let received = match receive(frame, &local) {
            Ok(received) => received,
            Err(why) => return self.counts.dropped.add(why),
        };
        let (mac, source) = (received.mac, received.source);
        // Where an answer goes, or where the sender says that it is. That
        // is never our own card: such a frame is one of ours from before a
        // change of address, or a lie. Claims on our addresses are looked at
        // more closely below.
        let from = match received.message {
            Message::Solicitation(s) if !source.is_unspecified() => s.link.unwrap_or(mac),
            Message::Advertisement(a) if self.own_place(&a.target).is_none() => {
                a.link.unwrap_or(mac)
            }
            Message::Router(r) => r.link.unwrap_or(mac),
            Message::Echo(_) => mac,
            _ => Mac([0; 6]),
        };
        if from == link.mac {
            return count(&mut self.counts.loops);
        }
        match received.message {
            Message::Solicitation(s) => self.solicitation(&s, source, mac, now, out),
            Message::Advertisement(a) => self.advertisement(&a, mac, now, out),
            Message::Router(r) => self.announcement(&r, source, now, out),
            Message::Query(q) => {
                let most = self.clock.millis(q.max_delay.into());
                let second = self.clock.seconds(1);
                self.groups.asked(q.group, most, now, second);
            }
            Message::Echo(e) => self.echo(&e, source, received.destination, mac, now, out),
            Message::Datagram(d)
                if d.destination_port == dhcp::CLIENT_PORT
                    && received.destination.is_unicast_link_local() =>
            {
                self.dhcp_hears(d.data, source, now, out);
            }
            Message::Datagram(d) => {
                let datagram = Inbound {
                    remote: source,
                    remote_port: d.source_port,
                    local: received.destination,
                    ecn: d.ecn,
                    data: d.data,
                };
                self.pass_on(Kind::Datagrams, d.destination_port, &datagram, out);
            }
            Message::Segment(s) => {
                let segment = Inbound {
                    remote: source,
                    remote_port: s.source_port,
                    local: received.destination,
                    ecn: s.ecn,
                    data: s.octets,
                };
                self.pass_on(Kind::Segments, s.destination_port, &segment, out);
            }
        }
    }

    /// Gives what came for our port `port` to the session whose flow it is.
    fn pass_on(&mut self, kind: Kind, port: u16, came: &Inbound<'_>, out: &mut dyn Out) {
        let to = self
            .flows
            .receiver_of(kind, port, &came.remote, came.remote_port);
        match to {
            Some(session) => out.deliver(session, came),
            None => count(&mut self.counts.nobody),
        }
    }

    /// The place of an address that isn't given up.
    fn own_place(&self, ip: &Ipv6Addr) -> Option<usize> {
        let is = |o: &Option<Own>| o.is_some_and(|o| o.ip == *ip && !o.is_failed());
        self.own.iter().position(is)
    }

    fn own(&self, at: usize) -> Option<&Own> {
        self.own.get(at)?.as_ref()
    }

    fn own_mut(&mut self, at: usize) -> Option<&mut Own> {
        self.own.get_mut(at)?.as_mut()
    }

    /// Somebody looks for one of our addresses, or checks it for
    /// duplicates.
    fn solicitation(
        &mut self,
        s: &Solicitation<'_>,
        source: Ipv6Addr,
        mac: Mac,
        now: u64,
        out: &mut dyn Out,
    ) {
        let Some(at) = self.own_place(&s.target) else {
            return;
        };
        let Some(own) = self.own(at) else { return };
        let used = own.is_used();
        if source.is_unspecified() {
            // A probe. Every one of ours has a nonce (RFC 7527).
            let ours = own.nonce;
            if s.nonce.is_some() && s.nonce == ours.as_ref().map(|n| n.as_slice()) {
                return count(&mut self.counts.loops);
            }
            if !used {
                return self.collision(at, mac, now, out);
            }
        } else if !used {
            // RFC 4862, section 5.4.3: nobody hears of it yet.
            return;
        }
        let second = self.clock.seconds(1);
        let to = (source, s.link.unwrap_or(mac));
        let (may, to) = if source.is_unspecified() {
            (self.answers.allow(now, second, 0), None)
        } else {
            // One that we know asks if we are still there. A flood of others
            // must not cost it the answer.
            let known = self.neighbors.answers(&to.0, to.1, at, now, second);
            let may = known || self.answers.allow(now, second, ANSWERS_FOR_PROBES);
            (may, Some(to))
        };
        if !may {
            return count(&mut self.counts.unanswered);
        }
        self.advertise(s.target, to, out);
    }

    /// Says that we have an address: to one node that asked, or to all.
    fn advertise(&mut self, target: Ipv6Addr, to: Option<(Ipv6Addr, Mac)>, out: &mut dyn Out) {
        let Some(link) = self.link else { return };
        let (destination, card) = to.unwrap_or((ALL_NODES, Mac::of_group(&ALL_NODES)));
        let message = Outgoing::Advertisement {
            target,
            solicited: to.is_some(),
            replaces: true,
            link: link.mac,
        };
        self.transmit(card, target, destination, &message, out);
    }

    /// Somebody says where an address is.
    fn advertisement(&mut self, a: &Advertisement, mac: Mac, now: u64, out: &mut dyn Out) {
        let Some(at) = self.own_place(&a.target) else {
            return self.neighbor_answers(a, now, out);
        };
        let ours = self.link.map(|l| l.mac);
        if Some(mac) == ours && (a.link.is_none() || a.link == ours) {
            return count(&mut self.counts.loops);
        }
        // Another node claims the address.
        let lately = self.clock.seconds(DEFEND_FOR);
        let Some(own) = self.own_mut(at) else { return };
        let again = own
            .defended
            .is_some_and(|then| now < then.saturating_add(lately));
        if !own.is_used() || again {
            return self.collision(at, mac, now, out);
        }
        own.defended = Some(now);
        self.log(Line::Defended(a.target, mac), now, out);
        self.advertise(a.target, None, out);
    }

    fn neighbor_answers(&mut self, a: &Advertisement, now: u64, out: &mut dyn Out) {
        let Some(at) = self.neighbors.advertised(a, now, &self.times) else {
            return;
        };
        // RFC 4861, section 7.3.3: it routes no longer.
        if let Some(i) = at.router()
            && !a.router
            && self.neighbors.router(i).is_some_and(|r| !r.gateway)
        {
            self.router_gone(i, now, out);
        } else if let Some(i) = at.router() {
            self.origins().for_each(|o| o.proved(i));
        }
        self.release(&a.target, now, out);
    }

    /// The address at that place is another node's.
    fn collision(&mut self, at: usize, by: Mac, now: u64, out: &mut dyn Out) {
        if at == LEASED {
            // Its server is told, and gives another one. There is no next
            // identifier of ours in it.
            if let Some(ip) = self.own(at).map(|o| o.ip) {
                self.remove_address(at, now);
                self.dhcp.collided(now, self.clock);
                self.log(Line::Collision(ip, by), now, out);
            }
            return;
        }
        if at == LINK_LOCAL {
            self.dhcp.link_local_lost(now);
        }
        self.leave(at, now);
        let long = self.clock.seconds(FAILED_FOR);
        let failed = Step::Failed {
            until: now.saturating_add(long),
        };
        let Some(own) = self.own_mut(at) else { return };
        let ip = own.ip;
        own.nonce = None;
        own.defended = None;
        if let Step::Used { since } = own.step
            && since.saturating_add(long) <= now
        {
            own.collisions = 0;
        }
        own.collisions = own.collisions.saturating_add(1);
        // A fixed address has no next identifier.
        let last = at == FIXED || own.collisions >= COLLISIONS;
        if last {
            own.step = failed;
        }
        self.generation += 1;
        self.log(Line::Collision(ip, by), now, out);
        if last {
            self.log(Line::Failed(ip), now, out);
        }
        if at != FIXED {
            self.next_identifier(at, now, out);
        }
    }

    /// Counts a collision for the address's prefix, and keeps that for the
    /// next run. An address that isn't given up begins again with the next
    /// identifier.
    fn next_identifier(&mut self, at: usize, now: u64, out: &mut dyn Out) {
        let Some(own) = self.own(at) else { return };
        let (prefix, failed) = (own.prefix, own.is_failed());
        let (ip, n) = self.free_address(&prefix, own.count.wrapping_add(1));
        self.keep.set_count(&prefix, n);
        out.keep(&self.keep);
        if let Some(own) = self.own_mut(at) {
            own.count = n;
            if !failed {
                own.ip = ip;
                own.step = Step::New { since: now };
            }
        }
    }

    /// The address of a prefix after `count` collisions, or the next one
    /// that isn't ours already.
    fn free_address(&self, prefix: &Prefix, count: u32) -> (Ipv6Addr, u32) {
        let mut found = self.keep.address(prefix, count);
        // Only a fixed address and a leased one can be one of these, so the
        // third is free.
        for _ in 0..2 {
            if self.own.iter().flatten().any(|o| o.ip == found.0) {
                found = self.keep.address(prefix, found.1.wrapping_add(1));
            }
        }
        found
    }

    fn add_address(&mut self, at: usize, prefix: Prefix, lifetime: Option<Lifetime>, now: u64) {
        let (ip, n) = self.free_address(&prefix, self.keep.count(&prefix));
        if let Some(place) = self.own.get_mut(at) {
            *place = Some(Own::new(ip, prefix, n, lifetime, now));
            self.generation += 1;
        }
    }

    fn remove_address(&mut self, at: usize, now: u64) {
        self.leave(at, now);
        if self.own.get_mut(at).and_then(Option::take).is_some() {
            self.generation += 1;
        }
    }

    /// Reports that the address's group is left, if it was joined.
    fn leave(&mut self, at: usize, now: u64) {
        if let Some(own) = self.own_mut(at)
            && own.joined
        {
            own.joined = false;
            let group = solicited_node(&own.ip);
            self.groups.leave(group, now);
        }
    }

    fn echo(
        &mut self,
        e: &Echo<'_>,
        source: Ipv6Addr,
        destination: Ipv6Addr,
        mac: Mac,
        now: u64,
        out: &mut dyn Out,
    ) {
        let from = if destination.is_multicast() {
            self.source(&source, None, Ipv6Addr::UNSPECIFIED)
        } else {
            Some(destination)
        };
        let Some(from) = from else { return };
        if !self.echoes.allow(now, self.clock.seconds(1), 0) {
            return count(&mut self.counts.unanswered);
        }
        // It goes back where it came from, so nobody's card is looked for.
        let message = Outgoing::EchoReply {
            id: e.id,
            data: e.data,
            hop_limit: self.hop_limit,
        };
        self.transmit(mac, from, source, &message, out);
    }

    // ---- Routers -------------------------------------------------------

    /// A router announces itself and the link (RFC 4861, section 6.3.4).
    fn announcement(
        &mut self,
        r: &RouterAdvertisement<'_>,
        source: Ipv6Addr,
        now: u64,
        out: &mut dyn Out,
    ) {
        let place = self.neighbors.find(&source).and_then(Place::router);
        let router = if r.lifetime == 0 {
            // Not a default router, or no longer. What it says of the link
            // still counts.
            if let Some(i) = place {
                self.router_ends(i, now, out);
            }
            None
        } else {
            let lifetime = u32::from(r.lifetime).min(ROUTER_LIFETIME_MAX);
            let until = now.saturating_add(self.clock.seconds(lifetime.into()));
            let at = match place {
                Some(at) => {
                    self.neighbors.announced(at, r.link, now, &self.times);
                    Some(at)
                }
                None => {
                    let at = self
                        .neighbors
                        .add_router(source, r.link, Some(until), false, now);
                    if at.is_some() {
                        self.log(Line::Router(source), now, out);
                    }
                    at
                }
            };
            let Some(at) = at else {
                // Nothing that it says counts. If a router in the table is
                // dead, it goes in 3 tries, and the search after that finds
                // this one again.
                count(&mut self.counts.routers_refused);
                self.neighbors.doubt_routers(now, &self.times);
                return self.log(Line::RouterRefused(source), now, out);
            };
            if let Some(router) = self.neighbors.router_mut(at) {
                router.until = Some(until);
                (router.managed, router.other) = (r.managed, r.other);
            }
            self.search = When::Never;
            Some(at)
        };

        if r.hop_limit >= 64 {
            self.hop_limit = r.hop_limit;
        }
        // 0 says nothing. Only a router that we have may set these, and they
        // go with it.
        if router.is_some() && (r.reachable, r.retransmit) != (0, 0) {
            let held = |ms, (least, most)| self.clock.millis(u64::from(ms).clamp(least, most));
            if r.reachable != 0 {
                self.times.reachable = held(r.reachable, REACHABLE);
            }
            if r.retransmit != 0 {
                self.times.retransmit = held(r.retransmit, RETRANSMIT);
            }
            self.times_from = router;
        }

        if let Some(i) = router {
            self.origins().for_each(|o| o.may_be_left_out(i));
            self.announced_mtu(r, i);
        }
        for option in r.options {
            match option {
                NdOption::Prefix(p) => {
                    if p.on_link {
                        self.announced_on_link(&p, router, now);
                    }
                    if p.autonomous {
                        self.announced_address(&p, router, now);
                    }
                }
                NdOption::Dns(d) => {
                    for ip in d.iter().filter(is_node) {
                        self.announced_dns(ip, d.lifetime, router, now);
                    }
                }
                _ => {}
            }
        }
        if let Some(i) = router
            && self
                .neighbors
                .router(i)
                .is_some_and(|r| r.neighbor.has_answered())
        {
            self.origins().for_each(|o| o.proved(i));
        }
        // A router whose card we have now takes what waited for it.
        self.release(&source, now, out);
    }

    /// The MTU that the router at `from` names, or that it names none any
    /// more. One that can't be is none. Only a router that we have may set it,
    /// and it goes with that router, so a lie doesn't outlast the next word of
    /// the router in whose name it was told.
    fn announced_mtu(&mut self, r: &RouterAdvertisement<'_>, from: usize) {
        let own = self.own_mtu();
        let named = r.options.filter_map(|o| match o {
            NdOption::Mtu(mtu) => usize::try_from(mtu).ok(),
            _ => None,
        });
        match named.filter(|mtu| (MTU_MIN..=own).contains(mtu)).last() {
            Some(mtu) => {
                self.mtu_from = Some(from);
                self.set_mtu(mtu);
            }
            None if self.mtu_from == Some(from) => {
                self.mtu_from = None;
                self.set_mtu(own);
            }
            None => {}
        }
    }

    fn set_mtu(&mut self, mtu: usize) {
        if mtu != self.mtu {
            self.mtu = mtu;
            self.generation += 1;
        }
    }

    /// The end of a time in a prefix option or a DNS option, cut to a day.
    fn announced_until(&self, seconds: u32, now: u64) -> u64 {
        let seconds = seconds.min(PREFIX_LIFETIME_MAX);
        now.saturating_add(self.clock.seconds(seconds.into()))
    }

    /// The router's prefix found no place. It gets one once a dead router is
    /// found out, so the routers are asked now.
    fn prefix_refused(&mut self, now: u64) {
        count(&mut self.counts.prefixes_refused);
        self.neighbors.doubt_routers(now, &self.times);
    }

    /// The addresses of a prefix are on the link.
    ///
    /// **Only one link's prefix counts, of 64 bits, or a part of one,**
    /// whoever announces it. Anybody can say in a router's name that whole
    /// networks are on the link. The router doesn't know of that and never
    /// takes it back, and for a day nothing would go through it.
    fn announced_on_link(&mut self, p: &PrefixInfo, router: Option<usize>, now: u64) {
        let ip = p.prefix.address();
        if p.prefix.length() < 64 || ip.is_unicast_link_local() || ip.is_multicast() {
            return;
        }
        let known = |x: &Option<OnLink>| x.is_some_and(|x| x.prefix == p.prefix);
        let at = self.on_link.iter().position(known);
        if p.valid == 0 {
            if let Some(place) = at.and_then(|at| self.on_link.get_mut(at)) {
                *place = None;
            }
            return;
        }
        let until = self.announced_until(p.valid, now);
        if let Some(x) = at
            .and_then(|at| self.on_link.get_mut(at))
            .and_then(Option::as_mut)
        {
            x.until = until;
            x.origin.announced(router, now);
            return;
        }
        let silent = self.clock.seconds(SILENT_FOR);
        let used = |x: &OnLink| has_own(&self.own, &x.prefix);
        let Some(at) = place(&self.on_link, used, now, silent) else {
            return self.prefix_refused(now);
        };
        if let Some(place) = self.on_link.get_mut(at) {
            *place = Some(OnLink {
                prefix: p.prefix,
                until,
                origin: Origin::new(router, now),
            });
        }
    }

    /// The node may have an address in a prefix (RFC 4862, section 5.5.3).
    fn announced_address(&mut self, p: &PrefixInfo, router: Option<usize>, now: u64) {
        let ip = p.prefix.address();
        // Any address of the prefix stands for all: is it a kind that nodes
        // have?
        let nodes = is_node(&Ipv6Addr::from_bits(ip.to_bits() | 1 << 63));
        if p.prefix.length() != 64 || ip.is_unicast_link_local() || !nodes || p.preferred > p.valid
        {
            return;
        }
        let preferred = self.announced_until(p.preferred, now);
        let valid = self.announced_until(p.valid, now);
        let two_hours = now.saturating_add(self.clock.seconds(TWO_HOURS.into()));
        let announced = self.own.iter_mut().flatten();
        let mut announced = announced.filter(|o| o.prefix == p.prefix);
        if let Some(own) = announced.find(|o| o.lifetime.is_some())
            && let Some(life) = &mut own.lifetime
        {
            // Nobody can end an address at once: its time never gets
            // shorter than two hours, or than it was.
            life.valid = if valid > two_hours || valid > life.valid {
                valid
            } else {
                life.valid.min(two_hours)
            };
            life.preferred = preferred;
            let deprecated = preferred <= now;
            life.origin.announced(router, now);
            if life.deprecated != deprecated {
                life.deprecated = deprecated;
                self.generation += 1;
            }
            return;
        }
        if p.valid == 0 {
            return;
        }
        let silent = self.clock.seconds(SILENT_FOR);
        // The place after them is the leased address's.
        let first = FIRST_ANNOUNCED;
        let table = self.own.get(first..first + ANNOUNCED).unwrap_or_default();
        let Some(at) = place(table, Own::is_used, now, silent) else {
            return self.prefix_refused(now);
        };
        let lifetime = Lifetime {
            preferred,
            deprecated: preferred <= now,
            valid,
            origin: Origin::new(router, now),
        };
        self.remove_address(first + at, now);
        self.add_address(first + at, p.prefix, Some(lifetime), now);
    }

    fn announced_dns(&mut self, ip: Ipv6Addr, lifetime: u32, router: Option<usize>, now: u64) {
        let until = self.announced_until(lifetime, now);
        let known = |x: &Option<Dns>| x.is_some_and(|x| x.ip == ip);
        let at = self.dns.iter().position(known);
        if let Some(place) = at.and_then(|at| self.dns.get_mut(at)) {
            if lifetime == 0 {
                *place = None;
                self.generation += 1;
            } else if let Some(x) = place {
                x.until = until;
                x.origin.announced(router, now);
            }
            return;
        }
        let silent = self.clock.seconds(SILENT_FOR);
        if lifetime != 0
            && let Some(at) = place(&self.dns, |_| false, now, silent)
            && let Some(place) = self.dns.get_mut(at)
        {
            *place = Some(Dns {
                ip,
                until,
                origin: Origin::new(router, now),
            });
            self.generation += 1;
        }
    }

    /// Whether a router has announced itself, and still does.
    fn has_router(&self) -> bool {
        self.neighbors.routers().any(|(_, r)| r.until.is_some())
    }

    /// The router's announcement ends. A fixed gateway stays a router
    /// without one.
    fn router_ends(&mut self, at: usize, now: u64, out: &mut dyn Out) {
        match self.neighbors.router_mut(at) {
            Some(r) if r.gateway => {
                if r.until.take().is_some() {
                    self.origin_lost(at);
                    self.search_again(now);
                }
            }
            Some(_) => self.router_gone(at, now, out),
            None => {}
        }
    }

    /// Takes a router away. What waited for it goes to the next one, and
    /// others are looked for.
    fn router_gone(&mut self, at: usize, now: u64, out: &mut dyn Out) {
        let Some(ip) = self.neighbors.router(at).map(|r| r.neighbor.ip) else {
            return;
        };
        self.neighbors.remove(Place::of_router(at));
        if self.router_in_use == Some(at) {
            self.router_in_use = None;
        }
        self.origin_lost(at);
        self.log(Line::RouterGone(ip), now, out);
        self.search_again(now);
        self.release(&ip, now, out);
    }

    /// Who announced each thing that was announced.
    fn origins(&mut self) -> impl Iterator<Item = &mut Origin> {
        let on_link = self.on_link.iter_mut().flatten().map(|x| &mut x.origin);
        let dns = self.dns.iter_mut().flatten().map(|x| &mut x.origin);
        let own = self.own.iter_mut().flatten();
        let own = own.filter_map(|o| o.lifetime.as_mut().map(|l| &mut l.origin));
        on_link.chain(dns).chain(own)
    }

    /// What the router at that place announced has one router less, and its
    /// flags count no longer.
    fn origin_lost(&mut self, at: usize) {
        self.origins().for_each(|o| o.lost(at));
        if let Some(r) = self.neighbors.router_mut(at) {
            (r.managed, r.other) = (false, false);
        }
        if self.times_from == Some(at) {
            self.times = Self::times(self.clock);
            self.times_from = None;
        }
        if self.mtu_from == Some(at) {
            self.mtu_from = None;
            self.set_mtu(self.own_mtu());
        }
    }

    /// Looks for routers once more, soon. If none is there then, the
    /// distances double from the start.
    fn search_again(&mut self, now: u64) {
        let again = self.clock.seconds(SEARCH_AGAIN);
        let earliest = self.searched.map_or(0, |then| then.saturating_add(again));
        let at = now.max(earliest);
        if self.search.due().is_none_or(|due| at < due) {
            self.search = When::At(at);
        }
        self.searches = self.searches.max(FIRST_SEARCHES);
        self.search_every = SEARCH_EVERY;
    }

    // ---- Datagrams -----------------------------------------------------

    /// Sends a session's datagram, or keeps it until its neighbor's card is
    /// known.
    pub fn send(
        &mut self,
        session: Session,
        datagram: &Outbound,
        now: u64,
        out: &mut dyn Out,
    ) -> Sent {
        let (Some(row), Some(port)) = (self.flows.of(session), self.flows.port(session)) else {
            return Sent::Refused(Refused::NotOpen);
        };
        if !row.allows(&datagram.remote, datagram.remote_port) {
            return Sent::Refused(Refused::NotAllowed);
        }
        self.order += 1;
        let w = Waiting {
            session,
            row,
            port,
            datagram: *datagram,
            hop: datagram.remote,
            order: self.order,
        };
        self.go(w, now, out)
    }

    /// Sends a datagram, or parks it.
    fn go(&mut self, mut w: Waiting, now: u64, out: &mut dyn Out) -> Sent {
        let (d, times) = (w.datagram, self.times);
        let refuse = Sent::Refused;
        let Some(link) = self.link else {
            return refuse(Refused::NoRoute);
        };
        if usize::from(d.length) > self.max_payload() {
            return refuse(Refused::TooLong);
        }
        // Each time, since a prefix may be announced while it waits.
        if w.row.stranger && self.is_near(&d.remote, now) {
            return refuse(Refused::NotAllowed);
        }
        if !d.unproved && self.hides(&d.remote) {
            self.dhcp.hides_a_peer(now, self.clock);
            self.lease_over(now, out);
        }
        let Some(hop) = self.route(&d.remote, now) else {
            return refuse(Refused::NoRoute);
        };
        let Some(source) = self.source(&d.remote, hop.router, d.local) else {
            return refuse(Refused::NoAddress);
        };
        let Ok((at, gone)) = self.neighbors.touch(hop.ip, d.unproved, now, &times) else {
            return refuse(Refused::Unreachable);
        };
        if hop.router.is_some() {
            self.router_in_use = hop.router;
        }
        if let Some(gone) = gone {
            count(&mut self.counts.neighbors_replaced);
            self.give_up(&gone, out);
        }
        let Some(neighbor) = self.neighbors.get(at) else {
            return refuse(Refused::Unreachable);
        };
        if neighbor.is_down() {
            return refuse(Refused::Unreachable);
        }
        if let Some(to) = neighbor.mac {
            let headers = Headers {
                kind: w.row.kind,
                path: Path {
                    from: link.mac,
                    to,
                    source,
                    destination: d.remote,
                },
                local_port: w.port,
                remote_port: d.remote_port,
                ecn: d.ecn & 3,
                hop_limit: self.hop_limit,
            };
            out.datagram(w.session, d.slot, &headers);
            return Sent::Out;
        }
        w.hop = hop.ip;
        self.park(w, out)
    }

    /// Keeps a datagram. With [`WAITING_FOR_ONE`] there for its neighbor the
    /// oldest of them makes room, and so does the oldest of its kind when
    /// that has no place left. **A stranger's never takes the place of a
    /// live peer's.**
    fn park(&mut self, w: Waiting, out: &mut dyn Out) -> Sent {
        let unproved = w.datagram.unproved;
        let stranger = |x: &Waiting| x.datagram.unproved;
        let beside = |x: &Waiting| x.hop == w.hop;
        if self.count_waiting(beside) >= WAITING_FOR_ONE
            && !self.drop_oldest(|x| beside(x) && stranger(x), out)
            && (unproved || !self.drop_oldest(beside, out))
        {
            return Sent::Refused(Refused::Unreachable);
        }
        if unproved && self.count_waiting(stranger) >= WAITING_UNPROVED {
            self.drop_oldest(stranger, out);
        }
        if self.waiting.iter().all(Option::is_some) {
            self.drop_oldest(|x| stranger(x) == unproved, out);
        }
        match self.waiting.iter_mut().find(|x| x.is_none()) {
            Some(place) => {
                *place = Some(w);
                Sent::Parked
            }
            // Every place has a live peer's.
            None => Sent::Refused(Refused::Unreachable),
        }
    }

    fn count_waiting(&self, may: impl Fn(&Waiting) -> bool) -> usize {
        self.waiting.iter().flatten().filter(|x| may(x)).count()
    }

    /// Gives the oldest of some datagrams up. False if there is none.
    fn drop_oldest(&mut self, may: impl Fn(&Waiting) -> bool, out: &mut dyn Out) -> bool {
        let places = self.waiting.iter_mut();
        let found = places.filter(|x| x.as_ref().is_some_and(&may));
        let oldest = found.min_by_key(|x| x.map(|w| w.order));
        let Some(w) = oldest.and_then(Option::take) else {
            return false;
        };
        out.given_up(w.session, w.datagram.slot);
        true
    }

    /// Takes the datagram out that waited longest for `hop`.
    fn take_waiting(&mut self, hop: &Ipv6Addr) -> Option<Waiting> {
        let places = self.waiting.iter_mut();
        places
            .filter(|x| x.is_some_and(|w| w.hop == *hop))
            .min_by_key(|x| x.map(|w| w.order))
            .and_then(Option::take)
    }

    /// Something changed for `hop`: what waited for it goes out, goes
    /// another way, or is given up.
    fn release(&mut self, hop: &Ipv6Addr, now: u64, out: &mut dyn Out) {
        // One that must go on waiting is put back with its number, so each
        // is taken once.
        let mut held = [None; WAITING_FOR_ONE];
        for place in &mut held {
            *place = self.take_waiting(hop);
        }
        for w in held.into_iter().flatten() {
            if let Sent::Refused(_) = self.go(w, now, out) {
                out.given_up(w.session, w.datagram.slot);
            }
        }
    }

    /// `hop` has no entry any more, so nobody looks for its card.
    fn give_up(&mut self, hop: &Ipv6Addr, out: &mut dyn Out) {
        while let Some(w) = self.take_waiting(hop) {
            out.given_up(w.session, w.datagram.slot);
        }
    }

    /// The next node on the way to `to` (RFC 4861, sections 5.2 and 6.3.6):
    /// itself if it is on the link, otherwise a router. The fixed gateway
    /// comes first unless it failed, then a router that has answered, then
    /// one that hasn't been tried. Among those the one in use stays.
    fn route(&self, to: &Ipv6Addr, now: u64) -> Option<Hop> {
        if self.own_place(to).is_some() {
            return None;
        }
        if self.is_on_link(to, now) {
            return Some(Hop {
                ip: *to,
                router: None,
            });
        }
        let best = self.neighbors.routers().min_by_key(|(at, r)| {
            let rank = match (r.gateway, r.failed) {
                (true, false) => 0,
                (true, true) => 3,
                (false, _) if r.neighbor.has_answered() => 1,
                (false, _) => 2,
            };
            (rank, self.router_in_use != Some(*at), *at)
        });
        best.map(|(at, r)| Hop {
            ip: r.neighbor.ip,
            router: Some(at),
        })
    }

    /// Whether `ip` is on the link. An announced prefix counts while a
    /// router that announced it is there, or while we have an address in
    /// it: so nodes find each other without their router. A router that isn't a
    /// default router can't be missed, so what it said counts for
    /// [`SILENT_FOR`] seconds.
    fn is_on_link(&self, ip: &Ipv6Addr, now: u64) -> bool {
        let silent = self.clock.seconds(SILENT_FOR);
        let counts = |x: &OnLink| {
            x.origin.is_alive() || has_own(&self.own, &x.prefix) || x.origin.is_told(now, silent)
        };
        let fixed = self.config.address;
        ip.is_unicast_link_local()
            || fixed.is_some_and(|(_, prefix)| prefix.contains(ip))
            || self
                .on_link
                .iter()
                .flatten()
                .any(|x| x.prefix.contains(ip) && counts(x))
    }

    /// Whether an address is the node's own or on the link, and no name
    /// server of the node's. **A flow for strangers may not send there:** who
    /// gave it the address may be lying, and the node's neighbors trust what
    /// comes from it more than what comes from outside.
    fn is_near(&self, ip: &Ipv6Addr, now: u64) -> bool {
        (self.own_place(ip).is_some() || self.is_on_link(ip, now))
            && self.dns_servers().all(|server| server != *ip)
    }

    /// The address to send from (RFC 6724, section 5, with rule 5.5, which
    /// RFC 10076 makes a must): one whose scope fits, one that isn't
    /// deprecated, one in a prefix that the router on the way announced, and
    /// still does, one that no DHCPv6 server gave, then the one that shares the
    /// most bits with `to`. `wanted` is the client's choice, or `::`.
    ///
    /// **A router that got another prefix often doesn't say that the old one
    /// ended.** What it leaves out of its announcements comes after what it
    /// names, or the node would send from the dead one for hours.
    ///
    /// **Nobody can check a DHCPv6 server,** so the bits of a leased address are
    /// never compared with another's. There is none while a fixed address is in
    /// use.
    fn source(&self, to: &Ipv6Addr, router: Option<usize>, wanted: Ipv6Addr) -> Option<Ipv6Addr> {
        let near = to.is_unicast_link_local();
        let used = self.own.iter().flatten().filter(|o| {
            // No router passes a link-local address on.
            o.is_used() && (near || !o.ip.is_unicast_link_local())
        });
        if !wanted.is_unspecified() {
            return used.map(|o| o.ip).find(|ip| *ip == wanted);
        }
        let gateway = router
            .and_then(|at| self.neighbors.router(at))
            .is_some_and(|r| r.gateway);
        let best = used.min_by_key(|o| {
            let announced = |at: usize| match &o.lifetime {
                Some(_) if o.is_leased() => {
                    let mut near = self.on_link.iter().flatten();
                    near.any(|x| x.prefix.contains(&o.ip) && x.origin.is_from(at))
                }
                Some(life) => life.origin.is_from(at),
                // The operator set the fixed address and the gateway
                // together. Another router may announce its prefix too.
                None => {
                    let mut same = self.on_link.iter().flatten();
                    gateway || same.any(|x| x.prefix == o.prefix && x.origin.is_from(at))
                }
            };
            let left_out = |at: usize| {
                let life = o.lifetime.as_ref();
                life.is_some_and(|life| life.origin.is_left_out(at))
            };
            let shared = (o.ip.to_bits() ^ to.to_bits()).leading_zeros();
            (
                near && !o.ip.is_unicast_link_local(),
                o.is_deprecated(),
                !router.is_some_and(announced),
                router.is_some_and(left_out),
                // Its own address comes first, as the project owner decided:
                // see [`Stack::looks_for_a_lease`].
                o.is_leased(),
                core::cmp::Reverse(shared.min(o.prefix.length().into())),
            )
        });
        best.map(|o| o.ip)
    }

    // ---- Timers --------------------------------------------------------

    /// When something is due next. None while the link is down. After a
    /// [`Stack::tick`] that gave `false` this is in the future.
    pub fn next(&self) -> Option<u64> {
        self.first(0).map(|(at, _)| at)
    }

    /// The timer that is due first. With several solicitations due at
    /// `now`, the most important one stands for them. The end of an address
    /// comes before everything else that is due, so that a server that was
    /// late sends nothing from an address that has ended.
    fn first(&self, now: u64) -> Option<(u64, Timer)> {
        self.link?;
        let neighbor = self.neighbors.next(now, &self.times);
        let neighbor = neighbor.map(|(at, need)| (at, Timer::Neighbor(need)));
        let routers = self.neighbors.routers();
        let routers = routers.filter_map(|(i, r)| Some((r.until?, Timer::Router(i))));
        let own = self.own.iter().enumerate();
        let own = own.filter_map(|(i, o)| Some((i, o.as_ref()?)));
        let own = own.flat_map(|(i, o)| {
            o.needs()
                .map(move |(at, need)| (at, Timer::Address(i, need)))
        });
        let on_link = self.on_link.iter().enumerate();
        let on_link = on_link.filter_map(|(i, x)| Some((x.as_ref()?.until, Timer::OnLink(i))));
        let dns = self.dns.iter().enumerate();
        let dns = dns.filter_map(|(i, x)| Some((x.as_ref()?.until, Timer::Dns(i))));
        let rest = [
            (self.search.due(), Timer::Search),
            (self.groups.change.due(), Timer::Report),
            (self.groups.answer.due(), Timer::Answer),
            (self.dhcp_due(), Timer::Dhcp),
        ];
        let rest = rest.into_iter().filter_map(|(at, t)| Some((at?, t)));
        neighbor
            .into_iter()
            .chain(own)
            .chain(routers)
            .chain(on_link)
            .chain(dns)
            .chain(rest)
            .min_by_key(|(at, timer)| {
                let ends = matches!(timer, Timer::Address(_, AddressNeed::Expire));
                (!(ends && *at <= now), *at)
            })
    }

    /// Serves what is due by `now`, the earliest first, at most [`TIMERS`]
    /// of them. Gives whether more are due. `random` is 32 octets that nobody
    /// can guess and that no other call had, such as the next of a chain that
    /// one draw from the entropy service began.
    pub fn tick(&mut self, now: u64, random: &[u8; 32], out: &mut dyn Out) -> bool {
        let mut random = Random::new(random);
        for _ in 0..TIMERS {
            match self.first(now) {
                Some((at, timer)) if at <= now => {
                    self.serve(timer, now, &mut random, out);
                    self.dhcp_follows(now, out);
                }
                _ => return false,
            }
        }
        self.next().is_some_and(|at| at <= now)
    }

    fn serve(&mut self, timer: Timer, now: u64, random: &mut Random<'_>, out: &mut dyn Out) {
        match timer {
            Timer::Neighbor(Need::Solicitation(at)) => self.solicit(at, now, out),
            Timer::Neighbor(Need::Failed(at)) => self.neighbor_failed(at, now, out),
            Timer::Neighbor(Need::Again(at)) => self.neighbors.again(at, now, &self.times),
            Timer::Router(at) => self.router_ends(at, now, out),
            Timer::Address(LEASED, AddressNeed::Expire) => {
                self.dhcp.expired(now, self.clock);
                self.lease_over(now, out);
            }
            Timer::Address(at, AddressNeed::Expire) => self.remove_address(at, now),
            Timer::Dhcp => self.dhcp_step(now, random, out),
            Timer::Address(at, AddressNeed::Deprecate) => {
                if let Some(life) = self.own_mut(at).and_then(|o| o.lifetime.as_mut()) {
                    life.deprecated = true;
                    self.generation += 1;
                }
            }
            Timer::Address(at, AddressNeed::Step) => self.address_step(at, now, random, out),
            Timer::OnLink(at) => {
                if let Some(place) = self.on_link.get_mut(at) {
                    *place = None;
                }
            }
            Timer::Dns(at) => {
                if let Some(place) = self.dns.get_mut(at) {
                    *place = None;
                    self.generation += 1;
                }
            }
            Timer::Search => self.search(now, random, out),
            Timer::Report => {
                let (records, n) = self.groups.changes();
                self.report(records.get(..n).unwrap_or_default(), out);
                if self.groups.pending() {
                    // At least a count later, so that the call ends.
                    let wait = 1 + random.up_to(self.clock.seconds(1));
                    self.groups.change = When::At(now.saturating_add(wait));
                }
            }
            Timer::Answer => match self.groups.answer {
                When::Draw { since, most } => {
                    // What a late server missed of the time is gone.
                    let end = since.saturating_add(most);
                    let wait = random.up_to(end.saturating_sub(now));
                    self.groups.answer = When::At(now.saturating_add(wait));
                }
                _ => {
                    let (records, n) = self.groups.listening(now);
                    self.report(records.get(..n).unwrap_or_default(), out);
                }
            },
        }
    }

    /// Asks a neighbor where it is, or if it is still there.
    fn solicit(&mut self, at: Place, now: u64, out: &mut dyn Out) {
        let (Some(link), Some(n)) = (self.link, self.neighbors.get(at)) else {
            return;
        };
        let (target, known) = (n.ip, n.mac);
        let fits = self.source(&target, None, Ipv6Addr::UNSPECIFIED);
        let any = || self.own.iter().flatten().find(|o| o.is_used());
        let Some(source) = fits.or_else(|| any().map(|o| o.ip)) else {
            // Every address is still being checked.
            let later = now.saturating_add(self.clock.seconds(1));
            self.neighbors.put_off(at, later);
            // Or they all failed. The next is tried minutes later, and no
            // client's slot is held for so long.
            if self.own.iter().flatten().all(Own::is_failed) {
                self.give_up(&target, out);
            }
            return;
        };
        self.neighbors.solicited(at, now, &self.times);
        let message = Outgoing::Solicitation {
            target,
            link: Some(link.mac),
            nonce: None,
        };
        let group = solicited_node(&target);
        let (to, destination) = match known {
            Some(mac) => (mac, target),
            None => (Mac::of_group(&group), group),
        };
        self.transmit(to, source, destination, &message, out);
    }

    fn neighbor_failed(&mut self, at: Place, now: u64, out: &mut dyn Out) {
        let Some(ip) = self.neighbors.get(at).map(|n| n.ip) else {
            return;
        };
        let router = at
            .router()
            .and_then(|i| Some((i, self.neighbors.router(i)?)));
        if let Some((i, r)) = router
            && self.shows(i, r)
        {
            // If another router shows it too, this is taken back at once.
            self.dhcp.loses_its_network(true);
        }
        let down = match router {
            Some((i, r)) if !r.gateway => return self.router_gone(i, now, out),
            Some((i, r)) => {
                if !r.failed {
                    self.log(Line::RouterGone(ip), now, out);
                    self.origin_lost(i);
                    self.search_again(now);
                }
                PROVE_EVERY
            }
            None => DOWN_FOR,
        };
        self.neighbors.failed(at, now, self.clock.seconds(down));
        self.release(&ip, now, out);
    }

    fn address_step(&mut self, at: usize, now: u64, random: &mut Random<'_>, out: &mut dyn Out) {
        let second = self.clock.millis(CHECK);
        let Some(own) = self.own_mut(at) else { return };
        let ip = own.ip;
        match own.step {
            Step::New { .. } => {
                own.step = Step::Waiting {
                    until: now.saturating_add(random.up_to(second)),
                };
            }
            Step::Waiting { .. } => {
                let [nonce @ .., _, _] = random.octets();
                own.nonce = Some(nonce);
                own.step = Step::Probing {
                    until: now.saturating_add(second),
                };
                own.joined = true;
                // The report goes first, so that a switch lets us hear the
                // answers (RFC 4862, section 5.4.2).
                let group = solicited_node(&ip);
                self.groups.join(group, now);
                let (records, n) = self.groups.changes();
                self.report(records.get(..n).unwrap_or_default(), out);
                if self.groups.pending() {
                    let wait = 1 + random.up_to(second);
                    self.groups.change = When::At(now.saturating_add(wait));
                }
                let message = Outgoing::Solicitation {
                    target: ip,
                    link: None,
                    nonce: Some(nonce),
                };
                let to = Mac::of_group(&group);
                self.transmit(to, Ipv6Addr::UNSPECIFIED, group, &message, out);
            }
            Step::Probing { .. } => {
                own.step = Step::Used { since: now };
                self.generation += 1;
                self.log(Line::Assigned(ip), now, out);
                if at == LINK_LOCAL {
                    self.groups.again(now);
                }
                if at == LEASED {
                    self.dhcp.in_use(now);
                }
            }
            Step::Failed { .. } => {
                own.collisions = 0;
                own.step = Step::New { since: now };
                let (prefix, n) = (own.prefix, own.count);
                self.generation += 1;
                if at != FIXED {
                    let (ip, n) = self.free_address(&prefix, n);
                    if let Some(own) = self.own_mut(at) {
                        (own.ip, own.count) = (ip, n);
                    }
                }
            }
            Step::Used { .. } => {}
        }
    }

    // ---- DHCPv6 --------------------------------------------------------

    /// **When the node looks for an address from a DHCPv6 server:** while a
    /// router says that the network has one (its M flag), and the node has no
    /// address of its own making in a prefix of that router. Each router is
    /// looked at alone, so that a prefix which another one made up can't stop
    /// the search. RFC 7844, section 4 asks for this order: it tells the
    /// network less.
    ///
    /// **Never while the operator's fixed address is in use or being checked.**
    /// The node needs no other then, and nobody can check a server: one that
    /// lies could grant a peer's address, and so hide that peer.
    ///
    /// The project owner decided on 2026-12-22 that a node makes its own address
    /// where a network offers both kinds. This function and one place in
    /// [`Stack::source`] follow from that. Nothing else knows the rule.
    fn looks_for_a_lease(&self) -> bool {
        let makes_own = |at: usize| {
            let mut own = self.own.iter().flatten();
            own.any(|o| {
                let from = o.lifetime.as_ref().is_some_and(|l| l.origin.is_from(at));
                from && !o.is_leased() && !o.is_failed() && !o.is_deprecated()
            })
        };
        let fixed = self.own(FIXED).is_some_and(|o| !o.is_failed());
        let mut routers = self.neighbors.routers();
        !fixed && routers.any(|(at, r)| r.managed && !makes_own(at))
    }

    /// Whether `ip` is the leased address, and the node has another one to send
    /// from. **A server may grant any address, a peer's in another network too,
    /// and nobody on the link objects to that.** So the lease goes when somebody
    /// here wants to talk to that address. Where it is the only one that others
    /// can reach, it stays: the node would reach nobody without it.
    fn hides(&self, ip: &Ipv6Addr) -> bool {
        let other = |o: &Own| o.is_used() && !o.is_leased() && !o.ip.is_unicast_link_local();
        self.own(LEASED).is_some_and(|o| o.ip == *ip) && self.own.iter().flatten().any(other)
    }

    /// Whether a router shows the network that the last name for DHCPv6 was made
    /// for. One that failed doesn't: its card and its prefixes are forgotten.
    fn shows(&self, at: usize, r: &Router) -> bool {
        let kept = self.keep.network();
        let mut on_link = self.on_link.iter().flatten();
        kept.is_some()
            && (kept == r.neighbor.mac.map(Network::Router)
                || on_link
                    .any(|x| x.origin.is_from(at) && kept == Some(Network::of_prefix(&x.prefix))))
    }

    /// Whether any router does.
    fn is_shown(&self) -> bool {
        self.neighbors.routers().any(|(at, r)| self.shows(at, r))
    }

    /// Whether the node was moved to another network, and its link never went
    /// down, once no router shows the network of our name for DHCPv6: another
    /// one has answered, and the leased address is in no prefix that a router
    /// announces.
    fn is_elsewhere(&self) -> bool {
        let there = |r: &Router| r.until.is_some() && !r.failed && r.neighbor.has_answered();
        let leased = self.own(LEASED).map(|o| o.ip);
        let near =
            |x: &OnLink| x.origin.is_alive() && leased.is_some_and(|ip| x.prefix.contains(&ip));
        self.neighbors.routers().any(|(_, r)| there(r)) && !self.on_link.iter().flatten().any(near)
    }

    /// What a frame or a timer changed for DHCPv6.
    ///
    /// - The fixed address is in use, so no lease is needed.
    /// - **In another network everything starts over,** so that it hears neither
    ///   the old address nor the old name. That takes more than an announcement,
    ///   which anybody can forge: the last router of the old network must have
    ///   failed its tries.
    fn dhcp_follows(&mut self, now: u64, out: &mut dyn Out) {
        if self.own(FIXED).is_some_and(Own::is_used) && self.dhcp.needs_none(now, self.clock) {
            self.lease_over(now, out);
        }
        if self.dhcp.has_lost_its_network() {
            if self.is_shown() {
                self.dhcp.loses_its_network(false);
            } else if self.is_elsewhere() {
                self.dhcp.moves(now);
                self.generation += 1;
                self.lease_over(now, out);
            }
        }
        let wants = self.wants();
        self.dhcp.notes(wants, now);
    }

    /// An address if [`Stack::looks_for_a_lease`]. Otherwise name servers, if
    /// a router says that DHCPv6 has settings and none has named a server
    /// itself. The M flag says that too (RFC 4861, section 4.2).
    fn wants(&self) -> Wants {
        let mut routers = self.neighbors.routers();
        if !routers.any(|(_, r)| r.managed || r.other) {
            Wants::Nothing
        } else if self.looks_for_a_lease() {
            Wants::Lease
        } else if self.dns.iter().all(Option::is_none) {
            Wants::Settings
        } else {
            Wants::Nothing
        }
    }

    /// When DHCPv6 has something to do. Every question goes out from the
    /// link-local address, so nothing is asked while that isn't in use.
    fn dhcp_due(&self) -> Option<u64> {
        let ends = self.dhcp.names_end();
        let wants = self.wants();
        let asks = || {
            self.own(LINK_LOCAL).filter(|o| o.is_used())?;
            let at = self.dhcp.due(wants, self.clock)?;
            if !self.dhcp.needs_name(wants) {
                return Some(at);
            }
            match self.networks() {
                (_, true) => Some(at),
                (None, _) => None,
                (Some(_), _) if self.keep.network().is_none() => Some(at),
                // It may be another network. Or its router is slower. The time
                // counts from when a lease was wanted, also if that came and
                // went before.
                (Some(_), _) => {
                    let since = at.max(self.dhcp.wanted().unwrap_or(at));
                    Some(since.saturating_add(self.clock.seconds(NAME_WITHIN)))
                }
            }
        };
        ends.into_iter().chain(asks()).min()
    }

    /// The networks that a name for DHCPv6 can be made for, of the routers
    /// that say that it has addresses: the lowest prefix on the link that one
    /// of them announced, else the lowest card. And whether the one that the
    /// last name was made for is among them all.
    fn networks(&self) -> (Option<Network>, bool) {
        let (mut prefix, mut card, mut known) = (None, None, false);
        for (at, r) in self.neighbors.routers().filter(|(_, r)| r.managed) {
            known |= self.shows(at, r);
            let on_link = self.on_link.iter().flatten();
            let mut any = false;
            for x in on_link.filter(|x| x.origin.is_from(at)) {
                any = true;
                let bits = x.prefix.address().to_bits();
                if prefix.is_none_or(|(least, _)| bits < least) {
                    prefix = Some((bits, x.prefix));
                }
            }
            if let Some(mac) = r.neighbor.mac
                && !any
                && card.is_none_or(|least| mac < least)
            {
                card = Some(mac);
            }
        }
        let prefix = prefix.map(|(_, prefix)| Network::of_prefix(&prefix));
        (prefix.or(card.map(Network::Router)), known)
    }

    /// Names the node to this network's servers, before the first question.
    fn names_itself(&mut self, out: &mut dyn Out) {
        let (new, known) = self.networks();
        let network = self.keep.network().filter(|_| known).or(new);
        let Some(network) = network else { return };
        if !known {
            self.keep.set_network(network);
            out.keep(&self.keep);
        }
        self.dhcp.set_name(self.keep.client_id(network));
    }

    fn dhcp_step(&mut self, now: u64, random: &mut Random<'_>, out: &mut dyn Out) {
        if self.dhcp.names_end().is_some_and(|at| at <= now) {
            self.dhcp.drop_names();
            self.generation += 1;
            return;
        }
        let own = self.own(LINK_LOCAL).filter(|o| o.is_used());
        let Some(source) = own.map(|o| o.ip) else {
            return;
        };
        let wants = self.wants();
        if self.dhcp.needs_name(wants) {
            self.names_itself(out);
        }
        let asked = self.dhcp.step(wants, now, self.clock, random);
        self.dhcp_tells(now, out);
        let Some((exchange, elapsed)) = asked else {
            return;
        };
        let mut data = [0; message::SENT_MAX];
        let written = message::write(&mut data, &exchange, elapsed);
        let Some(data) = written.and_then(|n| data.get(..n)) else {
            return;
        };
        let group = dhcp::SERVERS;
        let message = Outgoing::Datagram {
            source_port: dhcp::CLIENT_PORT,
            destination_port: dhcp::SERVER_PORT,
            ecn: 0,
            data,
            // The group is the link's own, so no router passes it on.
            hop_limit: 1,
        };
        self.transmit(Mac::of_group(&group), source, group, &message, out);
    }

    /// Says why the node has no address, when it is time for that.
    fn dhcp_tells(&mut self, now: u64, out: &mut dyn Out) {
        let Some(why) = self.dhcp.tell() else { return };
        let router = self.neighbors.routers().find(|(_, r)| r.managed);
        if let Some(ip) = router.map(|(_, r)| r.neighbor.ip) {
            self.log(Line::Managed(ip, why), now, out);
        }
    }

    /// A message for DHCPv6's port came to the link-local address.
    ///
    /// No server may give an address that is known to be somebody's: ours, the
    /// fixed gateway's, a name server's, or one that a datagram waits for. The
    /// check for duplicates asks the link itself, but not other networks.
    fn dhcp_hears(&mut self, data: &[u8], from: Ipv6Addr, now: u64, out: &mut dyn Out) {
        let wants = self.wants();
        let names = self.dhcp.names();
        let (own, dns, waiting) = (&self.own, &self.dns, &self.waiting);
        let gateway = self.config.gateway;
        let free = |ip: &Ipv6Addr| {
            !own.iter().flatten().any(|o| o.ip == *ip)
                && !dns.iter().flatten().any(|d| d.ip == *ip)
                && !waiting.iter().flatten().any(|w| w.datagram.remote == *ip)
                && gateway != Some(*ip)
                && !names.contains(&Some(*ip))
        };
        let heard = self.dhcp.hears(wants, from, data, now, self.clock, free);
        match heard {
            Err(why) => self.counts.dhcp.add(why),
            Ok(Heard::Noted) => {}
            Ok(Heard::Granted(ip, span)) => {
                self.remove_address(LEASED, now);
                let life = Self::leased_for(&span, now);
                if let (Some(place), Some(prefix)) =
                    (self.own.get_mut(LEASED), Prefix::new(ip, 128))
                {
                    *place = Some(Own::new(ip, prefix, 0, Some(life), now));
                }
                self.generation += 1;
                self.log(Line::Leased(ip, from), now, out);
            }
            Ok(Heard::Extended(span, another)) => {
                let life = Self::leased_for(&span, now);
                if let Some(own) = self.own_mut(LEASED) {
                    let changed = own.is_deprecated() != life.deprecated;
                    let ip = own.ip;
                    own.lifetime = Some(life);
                    self.generation += u64::from(changed);
                    if another {
                        self.log(Line::Leased(ip, from), now, out);
                    }
                }
            }
            Ok(Heard::Ended) => self.lease_over(now, out),
        }
        self.generation += u64::from(names != self.dhcp.names());
        self.dhcp_tells(now, out);
    }

    /// No router announced it.
    fn leased_for(span: &Span, now: u64) -> Lifetime {
        Lifetime {
            preferred: span.preferred,
            deprecated: span.preferred <= now,
            valid: span.valid,
            origin: Origin::new(None, now),
        }
    }

    /// The client has let the leased address go.
    fn lease_over(&mut self, now: u64, out: &mut dyn Out) {
        if let Some(ip) = self.own(LEASED).map(|o| o.ip) {
            self.remove_address(LEASED, now);
            self.log(Line::LeaseOver(ip), now, out);
        }
    }

    /// Looks for routers (RFC 4861, section 6.3.7; RFC 7559).
    fn search(&mut self, now: u64, random: &mut Random<'_>, out: &mut dyn Out) {
        if let When::Draw { most, .. } = self.search {
            self.search = When::At(now.saturating_add(random.up_to(most)));
            return;
        }
        let Some(link) = self.link else { return };
        let own = self.own(LINK_LOCAL).filter(|o| o.is_used()).map(|o| o.ip);
        let message = Outgoing::RouterSolicitation {
            link: own.map(|_| link.mac),
        };
        let source = own.unwrap_or(Ipv6Addr::UNSPECIFIED);
        let to = Mac::of_group(&ALL_ROUTERS);
        self.transmit(to, source, ALL_ROUTERS, &message, out);
        self.searched = Some(now);
        self.searches = self.searches.saturating_add(1);
        self.search = if self.has_router() {
            When::Never
        } else if self.searches < FIRST_SEARCHES {
            When::At(now.saturating_add(self.clock.seconds(SEARCH_EVERY)))
        } else {
            self.search_every = (2 * self.search_every).min(SEARCH_EVERY_MOST);
            // A tenth more or less.
            let wait = self.clock.millis(900 * self.search_every);
            let more = random.up_to(self.clock.millis(200 * self.search_every));
            When::At(now.saturating_add(wait).saturating_add(more))
        };
    }

    /// Reports groups to the switches and routers on the link.
    fn report(&mut self, records: &[crate::send::Record], out: &mut dyn Out) {
        if records.is_empty() {
            return;
        }
        // From `::` before the link-local address is in use (RFC 3590).
        let own = self.own(LINK_LOCAL).filter(|o| o.is_used());
        let source = own.map_or(Ipv6Addr::UNSPECIFIED, |o| o.ip);
        let to = Mac::of_group(&REPORT_ROUTERS);
        let message = Outgoing::Report { records };
        self.transmit(to, source, REPORT_ROUTERS, &message, out);
    }

    // ---- Out -----------------------------------------------------------

    fn transmit(
        &mut self,
        to: Mac,
        source: Ipv6Addr,
        destination: Ipv6Addr,
        message: &Outgoing<'_>,
        out: &mut dyn Out,
    ) {
        let Some(link) = self.link else { return };
        let path = Path {
            from: link.mac,
            to,
            source,
            destination,
        };
        // An echo request with an extension header can't be longer than its
        // answer, so everything fits.
        if let Some(n) = write(&mut self.buffer, &path, message)
            && let Some(frame) = self.buffer.get(..n)
        {
            out.frame(frame);
        }
    }

    fn log(&mut self, line: Line, now: u64, out: &mut dyn Out) {
        if self.lines.allow(now, self.clock.seconds(60), 0) {
            out.log(line);
        } else {
            count(&mut self.counts.lines_held);
        }
    }

    /// The neighbors, and whether each has a card that traffic goes to. For
    /// tests.
    #[cfg(feature = "testing")]
    pub fn neighbors(&self) -> impl Iterator<Item = (Ipv6Addr, bool)> + '_ {
        let all = self.neighbors.iter();
        all.map(|(_, _, n)| (n.ip, n.mac.is_some() && !n.is_down()))
    }

    /// The fixed gateway. For tests.
    #[cfg(feature = "testing")]
    pub fn gateway(&self) -> Option<Ipv6Addr> {
        self.config.gateway
    }

    /// The address that a DHCPv6 server gave, whether it is in use yet or not,
    /// and where the server's message came from. For tests.
    #[cfg(feature = "testing")]
    pub fn leased(&self) -> Option<(Ipv6Addr, Ipv6Addr)> {
        self.dhcp.address().zip(self.dhcp.server())
    }

    /// Whether every table keeps to its bounds, and nothing waits for
    /// nobody. For tests: [`Err`] says what is wrong.
    #[cfg(feature = "testing")]
    pub fn audit(&self) -> Result<(), &'static str> {
        self.neighbors.audit()?;
        let waiting = || self.waiting.iter().flatten();
        if waiting().filter(|w| w.datagram.unproved).count() > WAITING_UNPROVED {
            return Err("too many strangers' datagrams wait");
        }
        for w in waiting() {
            if waiting().filter(|x| x.hop == w.hop).count() > WAITING_FOR_ONE {
                return Err("too many datagrams wait for one neighbor");
            }
            let at = self.neighbors.find(&w.hop);
            match at.and_then(|at| self.neighbors.get(at)) {
                None => return Err("a datagram waits for no neighbor"),
                Some(n) if n.is_down() => return Err("a datagram waits for a dead neighbor"),
                Some(n) if n.mac.is_some() => return Err("a datagram waits for nothing"),
                Some(_) => {}
            }
        }
        self.dhcp.audit()?;
        if self.own(FIXED).is_some_and(Own::is_used) && self.dhcp.address().is_some() {
            return Err("a lease beside a fixed address in use");
        }
        if self.own(LEASED).map(|o| o.ip) != self.dhcp.address() {
            return Err("the leased address isn't the client's");
        }
        for (i, o) in self.own.iter().enumerate() {
            let Some(o) = o else { continue };
            if (i == LEASED) != o.is_leased() {
                return Err("a leased address in another's place");
            }
            if self.own.iter().flatten().filter(|x| x.ip == o.ip).count() > 1 {
                return Err("one address twice");
            }
            if (i > FIXED) != o.lifetime.is_some() {
                return Err("an address in another's place");
            }
        }
        Ok(())
    }
}
