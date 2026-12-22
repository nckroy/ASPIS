// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client: what it asks, when, and what it makes of the answers
//! (RFC 9915, sections 14, 15 and 18.2).
//!
//! It has no frames and no addresses. [`Stack`](crate::Stack) says what the
//! routers make us want, hands it each message for port 546, and does what
//! comes back. **An answer never makes it send at once by itself:** the next
//! tick does, since only a tick has randomness.
//!
//! - **At most one exchange is open.** Its number is drawn when its first
//!   message goes out, and each new question has a new one.
//! - **What isn't wanted for a while is only put off.** Its waits stay as they
//!   are, so a router's flag that comes and goes doesn't make us send faster.
//! - **After each failure it rests:** 10 s, and twice as long each time, up to
//!   10 minutes. So a server that lies costs few messages. A lease that ends
//!   before it was in use for 10 minutes is a failure too, whatever ended it.
//! - **A server that failed comes after every other one** in the next search.
//! - **Every time that a server names is held to a range.** A lie ends some
//!   time after the liar is gone.

use core::net::Ipv6Addr;

use aspis_crypto::hash::Sha3_256;

use super::{
    Ignored,
    message::{Answer, ClientId, Exchange, Grant, Question, ServerId, Status, read},
};
use crate::{
    addr::is_node,
    addresses::DNS_SERVERS,
    groups::When,
    keep::is_reserved,
    time::{Clock, Limit, Random},
};

/// Most messages in [`MESSAGES_IN`] seconds (RFC 9915, section 14.1).
pub const MESSAGES: usize = 20;
/// The seconds that [`MESSAGES`] is for.
pub const MESSAGES_IN: u64 = 20;
/// How many servers that failed are remembered.
pub const FAILED_SERVERS: usize = 4;

/// The longest random delay before the first message of a search (section 7.6),
/// in milliseconds.
const DELAY: u64 = 1000;
/// The first waits, in milliseconds, and the longest ones, in seconds
/// (section 7.6). A Decline has none: it ends before its wait gets long.
const FIRST: u64 = 1000;
const FIRST_RENEWAL: u64 = 10_000;
const REQUEST_MOST: u64 = 30;
const RENEWAL_MOST: u64 = 600;
/// The longest wait for a Solicit or an Information-request, unless a server
/// says less. It can't say more: a forged day would silence a node for it.
const SEARCH_MOST: u32 = 3600;
/// Messages of a Request and of a Decline. The RFC has 10 for the first.
const TRIES: u8 = 4;
/// With so many Solicits out, about 15 s have passed.
const SILENT_AFTER: u8 = 5;

/// The rest after a failure, in seconds, and the longest one.
const REST: u64 = 10;
const REST_MOST: u64 = 600;
/// So many collisions bring the longest rest at once.
const COLLISIONS: u8 = 3;
/// A server that failed comes after others for so long, in seconds, from the
/// end of the rest that follows. A lease that was in use for as long ends a
/// row of failures.
const FAILED_FOR: u64 = 600;
/// An offer counts for so long after its Solicit, in seconds: the first wait,
/// and more than a slow host is late.
const OFFER_FOR: u64 = 10;

// The ranges of a lease's times, in seconds.
const T1_LEAST: u32 = 30;
const T1_MOST: u32 = 12 * 3600;
const T2_MOST: u32 = 24 * 3600;
const VALID_MOST: u32 = 7 * 24 * 3600;
/// A new address must last for so long.
const VALID_LEAST: u32 = 60;
/// When settings are asked for again (section 21.23), and without a word from
/// the server.
const REFRESH_LEAST: u32 = 600;
const REFRESH_MOST: u32 = 24 * 3600;

/// What the routers' announcements make us want.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Wants {
    Nothing,
    /// An address, and name servers with it.
    Lease,
    /// Name servers alone.
    Settings,
}

/// Why a node on a network that hands out addresses has none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoLease {
    /// No server answers.
    Silent,
    /// The server at this address answers, and gives none that we can use.
    Refused(Ipv6Addr),
}

/// What an answer changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Heard {
    /// Nothing that shows.
    Noted,
    /// There is a new address, in place of the one that we had.
    Granted(Ipv6Addr, Span),
    /// Our address lasts until then. It says if another server than the last
    /// one said so.
    Extended(Span, bool),
    /// Our address ends now.
    Ended,
}

/// Until when an address is preferred and valid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Span {
    pub(crate) preferred: u64,
    pub(crate) valid: u64,
}

/// The repeats of one question.
#[derive(Clone, Copy, Debug)]
struct Asking {
    /// When its next message goes out.
    next: When,
    /// How long the wait after the last one is.
    wait: u64,
    /// How many went out.
    sent: u8,
}

impl Asking {
    const fn at(next: When) -> Self {
        Self {
            next,
            wait: 0,
            sent: 0,
        }
    }

    /// One goes out now. The wait after it is `first`, or twice the last one,
    /// and at most `most`, each a tenth more or less (section 15).
    fn goes_out(&mut self, first: u64, most: u64, now: u64, random: &mut Random<'_>) {
        let mut about = |n: u64, of: u64| {
            let least = n - of / 10;
            least.saturating_add(random.up_to(of / 5))
        };
        let wait = match self.sent {
            0 => about(first, first),
            _ => about(self.wait.saturating_mul(2), self.wait),
        };
        self.waits(if wait > most { about(most, most) } else { wait }, now);
    }

    fn waits(&mut self, wait: u64, now: u64) {
        self.wait = wait;
        self.sent = self.sent.saturating_add(1);
        self.next = When::At(now.saturating_add(wait));
    }
}

/// An address that a server offers, or that another node turned out to have.
#[derive(Clone, Copy, Debug)]
struct Offer {
    server: ServerId,
    /// Where the server's message came from.
    from: Ipv6Addr,
    address: Ipv6Addr,
    preference: u8,
    /// The server failed lately. Of one that is told of a collision: its lease
    /// didn't last.
    failed: bool,
}

impl Offer {
    /// Higher is better (section 18.2.9). That a server which failed comes
    /// last is our own rule: a liar would win each time.
    fn rank(&self) -> (bool, u8) {
        (!self.failed, self.preference)
    }
}

/// How far we are with an address.
#[derive(Clone, Copy, Debug)]
enum State {
    /// We have none, and look for a server while a lease is wanted. The best
    /// offer so far.
    Searching(Option<Offer>),
    /// An offer was taken. Or a server forgot the lease that we have, and is
    /// asked for its address again.
    Requesting(Offer),
    /// We have a lease.
    Held,
    /// Another node has the address, and its server is told.
    Declining(Offer),
}

/// How far a lease's extension is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Quiet,
    /// After T1 its server is asked.
    Renew,
    /// After T2 every server is.
    Rebind,
}

#[derive(Clone, Copy, Debug)]
struct Lease {
    server: ServerId,
    from: Ipv6Addr,
    address: Ipv6Addr,
    t1: u64,
    t2: u64,
    phase: Phase,
    asking: Asking,
    /// Since when it is in use: it was checked for duplicates.
    used: Option<u64>,
}

/// The kinds of questions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Solicit,
    Request,
    Renew,
    Rebind,
    Decline,
    Information,
}

/// The exchange that is open.
#[derive(Clone, Copy, Debug)]
struct Open {
    kind: Kind,
    transaction: [u8; 3],
    /// When its first message went out.
    first: u64,
}

/// What the servers of one search say of a longest wait.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Said {
    Nothing,
    One(u32),
    /// They disagree.
    Several,
}

/// The name servers that DHCPv6 gave.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Names {
    list: [Option<Ipv6Addr>; DNS_SERVERS],
    /// When they end. Those that came with a lease end with it.
    until: Option<u64>,
    /// What stands for the server that was asked for them alone.
    from: Option<u64>,
}

const NO_NAMES: Names = Names {
    list: [None; DNS_SERVERS],
    until: None,
    from: None,
};

/// The client's side of DHCPv6 on one link.
#[derive(Clone, Debug)]
pub(crate) struct Client {
    /// Who we are on this network. It stays until the link goes down, or the
    /// node turns out to be in another network.
    id: Option<ClientId>,
    state: State,
    lease: Option<Lease>,
    open: Option<Open>,
    /// The waits of a Solicit and of an Information-request.
    search: Asking,
    settings: Asking,
    /// Those of a Request or a Decline.
    task: Asking,
    /// The next rest, in seconds.
    rest: u64,
    /// Addresses that other nodes had, since the last long rest.
    collisions: u8,
    /// Servers that failed: a hash of each one's name, and until when that
    /// counts.
    failed: [Option<(u64, u64)>; FAILED_SERVERS],
    /// The longest waits for a Solicit and an Information-request, in seconds,
    /// and what the offers of this search say of them.
    most: [u32; 2],
    said: [Said; 2],
    names: Names,
    /// An address that hid a peer. No server gives it again until the link goes
    /// down.
    hid: Option<Ipv6Addr>,
    /// Since when a lease is wanted, without a break.
    wanted: Option<u64>,
    /// The routers of the network that `id` is for don't answer any more.
    lost: bool,
    limit: Limit<MESSAGES>,
    /// Why there is no lease, as far as this search knows.
    trouble: NoLease,
    /// It was said, and is to be said now.
    told: bool,
    tell: Option<NoLease>,
}

/// An address that a server may give: a global one, or one of a site's own
/// (RFC 4193). Not one whose last half no node may give itself.
const fn is_leasable(ip: &Ipv6Addr) -> bool {
    let bits = ip.to_bits();
    let global = bits >> 125 == 0b001;
    let local = bits >> 121 == 0b111_1110;
    (global || local) && !is_reserved(bits as u64)
}

/// What stands for a server's name.
fn short(server: &ServerId) -> u64 {
    let mut hash = Sha3_256::new();
    hash.update(b"aspis-net dhcp server");
    hash.update(server.octets());
    let [a, b, c, d, e, f, g, h, ..] = hash.finalize();
    u64::from_be_bytes([a, b, c, d, e, f, g, h])
}

/// T1 and T2, in seconds after the answer, for an address with these times.
///
/// - T1 is from 30 s to 12 h. Left to us it is half of the preferred time, but
///   not after a T2 that the server gave (section 18.2.4).
/// - T2 is from T1 to 24 h. Left to us it is 0.8 of the preferred time.
/// - Neither is after the address's end.
fn times(t1: u32, t2: u32, preferred: u32, valid: u32) -> (u32, u32) {
    let half = match t2 {
        0 => preferred / 2,
        _ => t2.min(preferred / 2),
    };
    let t1 = if t1 == 0 { half } else { t1 };
    let t1 = t1.clamp(T1_LEAST, T1_MOST);
    let t2 = if t2 == 0 { preferred / 5 * 4 } else { t2 };
    let t2 = t2.clamp(t1, T2_MOST);
    (t1.min(valid), t2.min(valid))
}

impl Client {
    pub(crate) const fn new() -> Self {
        let first = Asking::at(When::Never);
        Self {
            id: None,
            state: State::Searching(None),
            lease: None,
            open: None,
            search: first,
            settings: first,
            task: first,
            rest: REST,
            collisions: 0,
            failed: [None; FAILED_SERVERS],
            most: [SEARCH_MOST; 2],
            said: [Said::Nothing; 2],
            names: NO_NAMES,
            hid: None,
            wanted: None,
            lost: false,
            limit: Limit::new(),
            trouble: NoLease::Silent,
            told: false,
            tell: None,
        }
    }

    /// The link is another one: everything starts over. What was sent still
    /// counts.
    pub(crate) fn link(&mut self, now: u64) {
        let limit = core::mem::replace(&mut self.limit, Limit::new());
        *self = Self::new();
        self.limit = limit;
        let first = Asking::at(When::Draw {
            since: now,
            most: DELAY,
        });
        (self.search, self.settings) = (first, first);
    }

    /// The node is in another network, and the link never went down. Everything
    /// starts over, but the peer that an address hid is still known.
    pub(crate) fn moves(&mut self, now: u64) {
        let hid = self.hid;
        self.link(now);
        self.hid = hid;
    }

    // ---- What the stack asks -------------------------------------------

    /// The address that we have, whether it is checked yet or not.
    pub(crate) fn address(&self) -> Option<Ipv6Addr> {
        self.lease.as_ref().map(|l| l.address)
    }

    /// Where the server's message came from that gave it. For tests.
    #[cfg(feature = "testing")]
    pub(crate) fn server(&self) -> Option<Ipv6Addr> {
        self.lease.as_ref().map(|l| l.from)
    }

    /// The name servers.
    pub(crate) fn names(&self) -> [Option<Ipv6Addr>; DNS_SERVERS] {
        self.names.list
    }

    /// When the name servers end that came with no lease.
    pub(crate) fn names_end(&self) -> Option<u64> {
        self.names.until
    }

    pub(crate) fn drop_names(&mut self) {
        self.names = NO_NAMES;
    }

    /// Why there is no lease, once it is time to say that.
    pub(crate) fn tell(&mut self) -> Option<NoLease> {
        self.tell.take()
    }

    /// Whether the first Solicit is next, which needs a name for us.
    pub(crate) fn needs_name(&self, wants: Wants) -> bool {
        self.id.is_none()
            && wants == Wants::Lease
            && matches!(self.state, State::Searching(_))
            && matches!(self.search.next, When::At(_))
    }

    pub(crate) fn set_name(&mut self, id: ClientId) {
        self.id = Some(id);
    }

    /// What the routers and our addresses make us want, after each change.
    pub(crate) fn notes(&mut self, wants: Wants, now: u64) {
        self.wanted = match wants {
            Wants::Lease => self.wanted.or(Some(now)),
            _ => None,
        };
    }

    /// Since when a lease is wanted.
    pub(crate) fn wanted(&self) -> Option<u64> {
        self.wanted
    }

    /// Whether the last router of the network that our name is for failed to
    /// answer. A name that no server has heard has no network.
    pub(crate) fn has_lost_its_network(&self) -> bool {
        self.lost
    }

    pub(crate) fn loses_its_network(&mut self, lost: bool) {
        self.lost = lost && self.id.is_some();
    }

    /// When it has something to do, if the link-local address is in use then.
    pub(crate) fn due(&self, wants: Wants, clock: Clock) -> Option<u64> {
        let next = match self.state {
            State::Requesting(_) | State::Declining(_) => self.task.next,
            State::Held => {
                let l = self.lease.as_ref()?;
                match l.phase {
                    Phase::Quiet => When::At(l.t1),
                    Phase::Renew => When::At(l.asking.next.due()?.min(l.t2)),
                    Phase::Rebind => l.asking.next,
                }
            }
            State::Searching(_) => match wants {
                Wants::Nothing => return None,
                Wants::Lease => self.search.next,
                Wants::Settings => self.settings.next,
            },
        };
        match next {
            When::At(at) => Some(at.max(self.limit.ready(clock.seconds(MESSAGES_IN)))),
            next => next.due(),
        }
    }

    // ---- What it sends -------------------------------------------------

    /// The kind of question that is next, or open.
    fn kind(&self, wants: Wants) -> Option<Kind> {
        match (&self.state, wants) {
            (State::Requesting(_), _) => Some(Kind::Request),
            (State::Declining(_), _) => Some(Kind::Decline),
            (State::Held, _) => match self.lease.as_ref()?.phase {
                Phase::Quiet => None,
                Phase::Renew => Some(Kind::Renew),
                Phase::Rebind => Some(Kind::Rebind),
            },
            (State::Searching(_), Wants::Lease) => Some(Kind::Solicit),
            (State::Searching(_), Wants::Settings) => Some(Kind::Information),
            (State::Searching(_), Wants::Nothing) => None,
        }
    }

    fn question(&self, kind: Kind) -> Option<Question> {
        if kind == Kind::Information {
            return Some(Question::Information);
        }
        let client = self.id?;
        if let State::Requesting(o) | State::Declining(o) = self.state {
            let (server, address) = (o.server, o.address);
            return Some(match kind {
                Kind::Decline => Question::Decline {
                    client,
                    server,
                    address,
                },
                _ => Question::Request {
                    client,
                    server,
                    address,
                },
            });
        }
        let lease = self.lease.as_ref();
        Some(match kind {
            Kind::Renew => Question::Renew {
                client,
                server: lease?.server,
                address: lease?.address,
            },
            Kind::Rebind => Question::Rebind {
                client,
                address: lease?.address,
            },
            _ => Question::Solicit { client },
        })
    }

    /// The open exchange. None if nothing is, or if what it asks isn't wanted
    /// any more.
    pub(crate) fn exchange(&self, wants: Wants) -> Option<Exchange> {
        let open = self.open?;
        let kind = self.kind(wants).filter(|kind| *kind == open.kind)?;
        Some(Exchange {
            transaction: open.transaction,
            question: self.question(kind)?,
        })
    }

    /// Something is due: the next message, and for how long it has been asked,
    /// in hundredths of a second. None if the next step was another one.
    pub(crate) fn step(
        &mut self,
        wants: Wants,
        now: u64,
        clock: Clock,
        random: &mut Random<'_>,
    ) -> Option<(Exchange, u64)> {
        match self.state {
            State::Searching(best) => {
                let asking = match wants {
                    Wants::Nothing => return None,
                    Wants::Lease => &mut self.search,
                    Wants::Settings => &mut self.settings,
                };
                if let When::Draw { most, .. } = asking.next {
                    let wait = random.up_to(clock.millis(most));
                    asking.next = When::At(now.saturating_add(wait));
                    return None;
                }
                // The first wait is over, and there are offers. If the search
                // was put off since, they are too old, and servers are asked
                // anew.
                if wants == Wants::Lease
                    && let Some(best) = best
                {
                    let end = clock.seconds(OFFER_FOR);
                    let fresh = |open: Open| now <= open.first.saturating_add(end);
                    if self.open.is_some_and(fresh) {
                        self.take(best, now);
                        return None;
                    }
                    self.open = None;
                }
            }
            State::Requesting(offer) if self.task.sent >= TRIES => {
                self.not_granted(&offer, now, clock);
                return None;
            }
            State::Declining(_) if self.task.sent >= TRIES => {
                self.declined(now, clock);
                return None;
            }
            State::Requesting(_) | State::Declining(_) => {}
            State::Held => {
                let l = self.lease.as_mut()?;
                let phase = if now >= l.t2 {
                    Phase::Rebind
                } else {
                    Phase::Renew
                };
                if phase != l.phase {
                    l.phase = phase;
                    l.asking = Asking::at(When::At(now));
                }
            }
        }
        let kind = self.kind(wants)?;
        self.opened(kind, now, random);
        self.goes_out(kind, now, clock, random);
        let open = self.open?;
        let elapsed = clock.hundredths(now.saturating_sub(open.first));
        Some((self.exchange(wants)?, elapsed))
    }

    /// Opens an exchange, unless one of this kind is open. Offers count for one
    /// search only.
    fn opened(&mut self, kind: Kind, now: u64, random: &mut Random<'_>) {
        if self.open.is_some_and(|open| open.kind == kind) {
            return;
        }
        let [a, b, c, ..] = random.octets();
        self.open = Some(Open {
            kind,
            transaction: [a, b, c],
            first: now,
        });
        if let State::Searching(best) = &mut self.state {
            *best = None;
            self.said = [Said::Nothing; 2];
        }
    }

    fn goes_out(&mut self, kind: Kind, now: u64, clock: Clock, random: &mut Random<'_>) {
        self.limit.take(now);
        let first = clock.millis(FIRST);
        let [solicit, information] = self.most.map(|s| clock.seconds(s.into()));
        match kind {
            // The first wait is longer than a second (section 18.2.1: must).
            Kind::Solicit if self.search.sent == 0 => {
                let more = random.up_to(clock.millis(FIRST / 10).saturating_sub(1));
                let wait = first.saturating_add(1).saturating_add(more);
                self.search.waits(wait, now);
            }
            Kind::Solicit => {
                self.search.goes_out(first, solicit, now, random);
                if self.search.sent == SILENT_AFTER {
                    self.trouble(self.trouble);
                }
            }
            Kind::Information => self.settings.goes_out(first, information, now, random),
            Kind::Request => {
                let most = clock.seconds(REQUEST_MOST);
                self.task.goes_out(first, most, now, random);
            }
            Kind::Decline => self.task.goes_out(first, u64::MAX, now, random),
            Kind::Renew | Kind::Rebind => {
                let (first, most) = (clock.millis(FIRST_RENEWAL), clock.seconds(RENEWAL_MOST));
                if let Some(l) = &mut self.lease {
                    l.asking.goes_out(first, most, now, random);
                }
            }
        }
    }

    /// The operator should hear of this, once.
    fn trouble(&mut self, why: NoLease) {
        if !self.told {
            self.told = true;
            self.tell = Some(why);
        }
    }

    // ---- What it hears -------------------------------------------------

    /// A message for our port. `free` says that an address isn't ours already.
    pub(crate) fn hears(
        &mut self,
        wants: Wants,
        from: Ipv6Addr,
        octets: &[u8],
        now: u64,
        clock: Clock,
        free: impl Fn(&Ipv6Addr) -> bool,
    ) -> Result<Heard, Ignored> {
        let open = self.exchange(wants);
        let a = read(open.as_ref(), octets)?;
        let kind = self.kind(wants).ok_or(Ignored::Unexpected)?;
        // Before anything else, since they count in a refusal too (sections
        // 18.2.9 and 18.2.10: must).
        self.longest_waits(&a, kind == Kind::Solicit);
        let hid = self.hid;
        let free = |ip: &Ipv6Addr| hid != Some(*ip) && free(ip);
        match kind {
            Kind::Solicit => self.offered(&a, from, now, free),
            // Whatever it says (section 18.2.10.2).
            Kind::Decline => {
                self.declined(now, clock);
                Ok(Heard::Noted)
            }
            Kind::Information => self.informed(&a, now, clock),
            Kind::Request => {
                let heard = self.answered(&a, from, false, now, clock, free);
                if heard.is_err()
                    && let State::Requesting(offer) = self.state
                {
                    self.not_granted(&offer, now, clock);
                }
                heard
            }
            // If it is no use, the waits go on.
            Kind::Renew | Kind::Rebind => self.answered(&a, from, true, now, clock, free),
        }
    }

    /// The longest waits for a Solicit and an Information-request. If the
    /// offers of one search disagree, the usual one counts (section 18.2.9:
    /// should).
    fn longest_waits(&mut self, a: &Answer, offer: bool) {
        let all = self.most.iter_mut().zip(&mut self.said);
        for ((most, said), named) in all.zip([a.solicit_wait, a.information_wait]) {
            let Some(named) = named else { continue };
            if offer {
                *said = match *said {
                    Said::Nothing => Said::One(named),
                    Said::One(before) if before == named => Said::One(named),
                    _ => Said::Several,
                };
            }
            *most = match *said {
                Said::Several if offer => SEARCH_MOST,
                _ => named.min(SEARCH_MOST),
            };
        }
    }

    fn offered(
        &mut self,
        a: &Answer,
        from: Ipv6Addr,
        now: u64,
        free: impl Fn(&Ipv6Addr) -> bool,
    ) -> Result<Heard, Ignored> {
        let State::Searching(best) = self.state else {
            return Err(Ignored::Unexpected);
        };
        let address = success(a.status).and_then(|()| {
            let group = a.group.as_ref().ok_or(Ignored::NothingUsable)?;
            success(group.status)?;
            let mut grants = group.grants.iter().flatten();
            let grant = grants.find(|g| g.valid >= VALID_LEAST && usable(&g.address, &free));
            grant.map(|g| g.address).ok_or(Ignored::NothingUsable)
        });
        let address = address.inspect_err(|_| self.trouble = NoLease::Refused(from))?;
        let offer = Offer {
            server: a.server,
            from,
            address,
            preference: a.preference,
            failed: self.has_failed(&a.server, now),
        };
        if best.is_none_or(|best| offer.rank() > best.rank()) {
            self.state = State::Searching(Some(offer));
        }
        // After a first wait with no offer, the next is taken at once. So is
        // the highest preference (section 18.2.1).
        if self.search.sent > 1 || offer.rank() == (true, u8::MAX) {
            self.take(offer, now);
        }
        Ok(Heard::Noted)
    }

    fn take(&mut self, offer: Offer, now: u64) {
        self.state = State::Requesting(offer);
        self.task = Asking::at(When::At(now));
        self.open = None;
    }

    /// The answer to a Request, a Renew or a Rebind.
    ///
    /// The error says that it is no use, and changes nothing.
    fn answered(
        &mut self,
        a: &Answer,
        from: Ipv6Addr,
        renewal: bool,
        now: u64,
        clock: Clock,
        free: impl Fn(&Ipv6Addr) -> bool,
    ) -> Result<Heard, Ignored> {
        success(a.status)?;
        let group = a.group.as_ref().ok_or(Ignored::NothingUsable)?;
        let ours = self.address();
        if let Some(address) = ours
            && renewal
            && group.status == Status::NO_BINDING
        {
            // It forgot us. The address stays in use while we ask for it again.
            let offer = Offer {
                server: a.server,
                from,
                address,
                preference: 0,
                failed: false,
            };
            self.take(offer, now);
            return Ok(Heard::Noted);
        }
        let grants = || group.grants.iter().flatten();
        let mine = grants().find(|g| Some(g.address) == ours);
        let ends = mine.is_some_and(|g| g.valid == 0);
        let given = success(group.status).and_then(|()| {
            let mine = mine.filter(|g| g.valid != 0);
            // Ours is extended also by a short time: its server means to end
            // it.
            let new = |g: &&Grant| g.valid >= VALID_LEAST && usable(&g.address, &free);
            mine.or_else(|| grants().find(new))
                .ok_or(Ignored::NothingUsable)
        });
        let given = match given {
            Err(_) if ends => {
                match self.lease_ends(now, clock) {
                    Some((lease, false)) => self.fails(&lease.server, now, clock),
                    _ => self.rests(now, clock),
                }
                return Ok(Heard::Ended);
            }
            given => given?,
        };

        let valid = given.valid.min(VALID_MOST);
        let preferred = given.preferred.min(valid);
        let (t1, t2) = times(group.t1, group.t2, preferred, valid);
        let after = |s: u32| now.saturating_add(clock.seconds(s.into()));
        let span = Span {
            preferred: after(preferred),
            valid: after(valid),
        };
        let before = self.lease.as_ref().filter(|l| l.address == given.address);
        let same = before.map(|l| (l.server == a.server, l.used));
        self.lease = Some(Lease {
            server: a.server,
            from,
            address: given.address,
            t1: after(t1),
            t2: after(t2),
            phase: Phase::Quiet,
            asking: Asking::at(When::Never),
            used: same.and_then(|(_, used)| used),
        });
        self.names = named(a);
        self.state = State::Held;
        self.open = None;
        Ok(match same {
            Some((same, _)) => Heard::Extended(span, !same),
            None => Heard::Granted(given.address, span),
        })
    }

    fn informed(&mut self, a: &Answer, now: u64, clock: Clock) -> Result<Heard, Ignored> {
        success(a.status)?;
        let (names, from) = (named(a), Some(short(&a.server)));
        if names.list.iter().all(Option::is_none) {
            // The server that gave ours has none any more (section 18.2.10.5:
            // should). Another one may do better, so the waits go on.
            if self.names.from == from {
                self.drop_names();
            }
            return Err(Ignored::NothingUsable);
        }
        let until = now.saturating_add(clock.seconds(VALID_MOST.into()));
        self.names = Names {
            until: Some(until),
            from,
            ..names
        };
        let again = a.refresh.unwrap_or(REFRESH_MOST);
        let again = clock.seconds(again.clamp(REFRESH_LEAST, REFRESH_MOST).into());
        self.settings = Asking::at(When::Draw {
            since: now.saturating_add(again),
            most: DELAY,
        });
        self.open = None;
        Ok(Heard::Noted)
    }

    // ---- How things end ------------------------------------------------

    fn has_failed(&self, server: &ServerId, now: u64) -> bool {
        let name = short(server);
        let mut failed = self.failed.iter().flatten();
        failed.any(|(known, until)| *known == name && now < *until)
    }

    /// A server that offered gives nothing. If it forgot a lease that we still
    /// have, the waits for that lease go on. Otherwise the server has failed,
    /// and a new search comes after a rest.
    fn not_granted(&mut self, offer: &Offer, now: u64, clock: Clock) {
        self.open = None;
        if self.lease.is_some() {
            self.state = State::Held;
            return;
        }
        // One quick no may be over in a moment.
        if self.task.sent >= TRIES || self.rest != REST {
            self.trouble(NoLease::Refused(offer.from));
        }
        self.fails(&offer.server, now, clock);
    }

    /// A server gave nothing, or nothing that lasted. A new search comes after a
    /// rest, and then others come before it. That counts from the end of the
    /// rest, or a long one would hide it from that search.
    fn fails(&mut self, server: &ServerId, now: u64, clock: Clock) {
        let name = short(server);
        let until = now.saturating_add(clock.seconds(self.rest + FAILED_FOR));
        // Its own place, or the one whose time ends first.
        let mut places = self.failed.iter_mut();
        let own = places.position(|f| f.is_some_and(|(known, _)| known == name));
        let first = || {
            let all = self.failed.iter().enumerate();
            let first = all.min_by_key(|(_, f)| f.map_or(0, |(_, until)| until));
            first.map_or(0, |(at, _)| at)
        };
        let at = own.unwrap_or_else(first);
        if let Some(place) = self.failed.get_mut(at) {
            *place = Some((name, until));
        }
        self.rests(now, clock);
    }

    /// The next search starts after a rest.
    fn rests(&mut self, now: u64, clock: Clock) {
        let rest = clock.seconds(self.rest);
        self.rest = (2 * self.rest).min(REST_MOST);
        self.searches(now.saturating_add(rest));
    }

    /// A new search, not before `since`.
    fn searches(&mut self, since: u64) {
        self.state = State::Searching(None);
        self.open = None;
        self.trouble = NoLease::Silent;
        self.search = Asking::at(When::Draw { since, most: DELAY });
    }

    /// The server knows that another node has its address, or never said so.
    fn declined(&mut self, now: u64, clock: Clock) {
        if self.collisions >= COLLISIONS {
            self.collisions = 0;
            self.rest = REST_MOST;
        }
        match self.state {
            State::Declining(offer) if offer.failed => self.fails(&offer.server, now, clock),
            _ => self.rests(now, clock),
        }
    }

    /// The address passed its check.
    pub(crate) fn in_use(&mut self, now: u64) {
        if let Some(l) = &mut self.lease {
            l.used = Some(now);
        }
    }

    /// The lease ends, and its name servers with it. Says if it was in use for
    /// a while: then the failures before it are forgotten.
    fn lease_ends(&mut self, now: u64, clock: Clock) -> Option<(Lease, bool)> {
        let lease = self.lease.take()?;
        if self.names.until.is_none() {
            self.drop_names();
            // They may have replaced settings that were to last for a day.
            if self.settings.sent == 0 {
                self.settings = Asking::at(When::Draw {
                    since: now,
                    most: DELAY,
                });
            }
        }
        let long = clock.seconds(FAILED_FOR);
        let lasted = lease.used.is_some_and(|at| at.saturating_add(long) <= now);
        if lasted {
            self.rest = REST;
            self.collisions = 0;
            self.told = false;
        }
        Some((lease, lasted))
    }

    /// The address's time is over. A server that was asked for it again may
    /// still answer. After a lease that lasted, the search starts at once.
    pub(crate) fn expired(&mut self, now: u64, clock: Clock) {
        let ended = self.lease_ends(now, clock);
        if let State::Held = self.state {
            match ended {
                Some((lease, false)) => self.fails(&lease.server, now, clock),
                _ => self.searches(now),
            }
        }
    }

    /// No lease is needed any more, and none that was asked for. Says if there
    /// was one. A server that is being told of a collision still hears of it.
    pub(crate) fn needs_none(&mut self, now: u64, clock: Clock) -> bool {
        match self.state {
            State::Searching(_) | State::Declining(_) => false,
            State::Requesting(_) | State::Held => {
                let had = self.lease_ends(now, clock).is_some();
                self.searches(now);
                had
            }
        }
    }

    /// The leased address is that of a node that we want to talk to. No server
    /// gives it again while the link stays. Its server isn't told: nobody has
    /// shown that the other node still has it.
    pub(crate) fn hides_a_peer(&mut self, now: u64, clock: Clock) {
        if let Some((lease, _)) = self.lease_ends(now, clock) {
            self.hid = Some(lease.address);
            self.fails(&lease.server, now, clock);
        }
    }

    /// Another node has our address. Its server is told.
    pub(crate) fn collided(&mut self, now: u64, clock: Clock) {
        let Some((l, lasted)) = self.lease_ends(now, clock) else {
            return;
        };
        self.collisions = self.collisions.saturating_add(1);
        self.state = State::Declining(Offer {
            server: l.server,
            from: l.from,
            address: l.address,
            preference: 0,
            failed: !lasted,
        });
        self.task = Asking::at(When::At(now));
        self.open = None;
    }

    /// Our link-local address is another node's. An open exchange starts again
    /// from the next one, with a new number and the first wait.
    pub(crate) fn link_local_lost(&mut self, now: u64) {
        let Some(open) = self.open.take() else {
            return;
        };
        let first = Asking::at(When::Draw {
            since: now,
            most: DELAY,
        });
        match open.kind {
            Kind::Solicit => self.search = first,
            Kind::Information => self.settings = first,
            Kind::Request | Kind::Decline => self.task = Asking::at(When::At(now)),
            Kind::Renew | Kind::Rebind => {
                if let Some(l) = &mut self.lease {
                    l.asking = Asking::at(When::At(now));
                }
            }
        }
    }

    /// Whether its parts fit together. For tests.
    #[cfg(feature = "testing")]
    pub(crate) fn audit(&self) -> Result<(), &'static str> {
        let fits = match self.state {
            State::Searching(_) | State::Declining(_) => self.lease.is_none(),
            State::Requesting(_) => true,
            State::Held => self.lease.is_some(),
        };
        if !fits {
            return Err("a lease and a state that don't fit");
        }
        if self.lease.as_ref().is_some_and(|l| l.t1 > l.t2) {
            return Err("T1 after T2");
        }
        if self.lease.is_some() && self.names.until.is_some() {
            return Err("a lease with another answer's name servers");
        }
        Ok(())
    }
}

/// Whether a status says yes.
fn success(status: Status) -> Result<(), Ignored> {
    match status {
        Status::SUCCESS => Ok(()),
        _ => Err(Ignored::Refused),
    }
}

/// Whether an address that is new to us may be ours.
fn usable(ip: &Ipv6Addr, free: impl Fn(&Ipv6Addr) -> bool) -> bool {
    is_leasable(ip) && free(ip)
}

/// The first name servers of an answer that a node can have, each once.
fn named(a: &Answer) -> Names {
    let mut names = NO_NAMES;
    for ip in a.name_servers.iter().flatten().filter(|ip| is_node(ip)) {
        if names.list.contains(&Some(*ip)) {
            continue;
        }
        if let Some(place) = names.list.iter_mut().find(|place| place.is_none()) {
            *place = Some(*ip);
        }
    }
    names
}
