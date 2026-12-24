// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the peer does when a script asks for it: a scene, by its name, one
//! after the other. What a scene changes on the link stays so after it.
//!
//! Its frames go out in groups of at most [`GROUP_MAX`]. **A group is over when
//! the node has answered an echo request that came after it** ([`Link::barrier`]).
//! So a scene can't be done because its frames never arrived. No answer in
//! time fails the run.

use std::collections::VecDeque;
use std::mem;
use std::net::Ipv6Addr;
use std::time::Duration;

use super::dhcp::{self, Did, Server};
use super::frames::Mac;
use super::lies::{self, Flood, Kind, Victim};
use super::link::{Announces, Checks, Link, claim};
use super::{BEYOND, NEIGHBOR, ROUTER, ROUTER_2, Took, in_prefix, is_renumbered};

/// The most frames before an echo request. The node's card holds 32.
pub const GROUP_MAX: usize = 16;
/// How long the node may take to answer it.
const ANSWER_WITHIN: Duration = Duration::from_secs(30);
/// The same after a flood, when the node may have lost it or its card's
/// driver: it is asked again every [`ASK_AGAIN`].
const ANSWER_AFTER_FLOOD: Duration = Duration::from_secs(60);
const ASK_AGAIN: Duration = Duration::from_secs(2);

/// A flood lasts this long at least, until so many echoes went back beside
/// it, and has at most so many frames.
const FLOOD: Duration = Duration::from_secs(10);
const FLOOD_ECHOES: usize = 10;
pub const FLOOD_MAX: u16 = 5_000;
/// So often the router and the neighbor must each hear beside it that the node
/// is there.
const FLOOD_CHECKS: usize = 3;
/// What a packet for a node behind a router may hold at an MTU of 100, less the
/// two headers.
const TOO_SMALL: usize = 52;

/// The DHCPv6 servers' addresses and cards.
pub const DHCP: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0xd);
const DHCP_CARD: Mac = [2, 0, 0, 0xc7, 5, 0xd];
pub const ROGUE: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0x66);
const ROGUE_CARD: Mac = [2, 0, 0, 0xc7, 5, 0x66];
/// The first address that the honest one gives, and the first that the rogue
/// offers.
pub const FIRST_LEASE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 5, 1);
const ROGUES_OFFER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 6, 1);
/// The name server that the honest one names. Nobody asks it anything.
pub const NAME_SERVER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 0, 0x53);

type Group = Vec<Vec<u8>>;

/// A scene. See [`SCENES`].
pub struct Scene {
    pub name: &'static str,
    /// Changes the link, and gives what goes to the node.
    begin: fn(&mut Link, Duration) -> Result<Vec<Group>, String>,
    /// What must have come before it is done, in words, and whether it has.
    until: Until,
    ends: Ends,
    /// How long it may take, in seconds.
    within: u64,
}

/// How a scene ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ends {
    /// At once: the node may not be there yet.
    Alone,
    /// The node answers once more.
    Answered,
    /// The same, after a flood.
    Flooded,
}

/// Where the scene began, in what was seen.
pub struct Mark {
    at: Duration,
    echoes: usize,
    defenses: usize,
    solicited: usize,
    /// How many echoes there were when the node had read all that the scene
    /// sent.
    read: usize,
}

/// What a scene waits for, in words, and whether it is there.
type Until = (&'static str, fn(&Link, &Mark, Duration) -> bool);

const NOTHING: Until = ("nothing", |_, _, _| true);
const LEASED: Until = (
    "a datagram from an address that a server gave",
    |l, m, _| since(l, m).any(|e| is_leased(l, e.from.0)),
);

/// The scenes that a script can ask for with `peer:NAME`.
pub const SCENES: &[Scene] = &[
    // The link as it is at first, for what follows: with the neighbor's
    // link-local address, and a node behind the router.
    Scene {
        name: "open",
        begin: |_, _| Ok(vec![]),
        until: NOTHING,
        ends: Ends::Alone,
        within: 10,
    },
    // The node must still answer.
    Scene {
        name: "over",
        begin: |_, _| Ok(vec![]),
        until: NOTHING,
        ends: Ends::Answered,
        within: 40,
    },
    // No router.
    Scene {
        name: "alone",
        begin: |l, _| {
            l.router = None;
            Ok(vec![])
        },
        until: NOTHING,
        ends: Ends::Alone,
        within: 10,
    },
    // The router comes, and another node has the first address that the node
    // makes itself.
    Scene {
        name: "taken",
        begin: |l, now| {
            l.objections = 1;
            l.router = Some(Announces::Plain);
            l.announce(now);
            Ok(vec![])
        },
        until: ("a datagram from the next address", |l, m, _| {
            !l.t.taken.is_empty() && since(l, m).any(|e| in_prefix(e.from.0))
        }),
        ends: Ends::Answered,
        within: 60,
    },
    // Another node says that it has the address in use.
    Scene {
        name: "claimed",
        begin: claimed,
        until: ("the address's defense", |l, m, _| {
            l.t.defenses.len() > m.defenses
        }),
        ends: Ends::Answered,
        within: 60,
    },
    // The same again within 10 s, which takes the address.
    Scene {
        name: "claimed-again",
        begin: claimed,
        until: ("a datagram from another address", |l, m, _| {
            let had = l.t.echoes[..m.echoes].last().map(|e| e.from.0);
            since(l, m).any(|e| in_prefix(e.from.0) && Some(e.from.0) != had)
        }),
        ends: Ends::Answered,
        within: 60,
    },
    // The same with the node's own card, and its own frames sent back.
    Scene {
        name: "echoed",
        begin: |l, _| {
            let v = victim(l)?;
            let mut all = vec![claim(v.ip, v.card)];
            for frame in &l.kept {
                all.push(frame.clone());
                // Once more as if it were for the node.
                let mut back = frame.clone();
                back[..6].copy_from_slice(&v.card);
                all.push(back);
            }
            Ok(groups(all))
        },
        until: NOTHING,
        ends: Ends::Answered,
        within: 120,
    },
    Scene {
        name: "bad",
        begin: |l, _| Ok(groups(only(lies::bad(victim(l)?)))),
        until: NOTHING,
        ends: Ends::Answered,
        within: 120,
    },
    Scene {
        name: "lies",
        begin: |l, _| {
            let v = victim(l)?;
            // A datagram: the only one of the node's kinds with UDP that is
            // kept is the first.
            let sent = l.kept.iter().find(|f| f[20] == super::frames::UDP);
            let sent = sent.ok_or("the node has sent no datagram")?;
            let lies = only(lies::lies(v, sent));
            l.lied = true;
            Ok(groups(lies))
        },
        // The routers are silent, so only the node itself can have seen
        // through all of them.
        until: (
            "a long datagram through the router, from the same address",
            |l, m, _| {
                let (before, after) = l.t.echoes.split_at(m.read);
                let same = |e: &&super::Echoed| Some(e.from.0) == wide_before(before);
                let mut through = after.iter().filter(same);
                through.any(|e| e.to.0 == BEYOND && e.length > TOO_SMALL)
            },
        ),
        ends: Ends::Answered,
        within: 120,
    },
    // Four routers and six networks that don't exist. The node has places for
    // three more routers, and asks each until it gives it up.
    Scene {
        name: "made-up",
        begin: |_, _| Ok(vec![lies::strangers()]),
        until: ("three solicitations for three of them", |l, m, _| {
            let asked = |n| {
                let (ip, _) = lies::made_up(n);
                let of = l.t.solicited[m.solicited..].iter();
                of.filter(|(_, target)| *target == ip).count()
            };
            (1..=4).filter(|&n| asked(n) >= 3).count() >= 3
        }),
        ends: Ends::Answered,
        within: 120,
    },
    // The same before the honest router, for a node that starts.
    Scene {
        name: "strangers",
        begin: |l, _| {
            l.router = None;
            l.strangers = lies::strangers();
            Ok(vec![])
        },
        until: ("a datagram through the honest router", |l, m, _| {
            since(l, m).any(|e| e.to.0 == BEYOND)
        }),
        ends: Ends::Answered,
        within: 300,
    },
    // A second router, and then the one in use dies.
    Scene {
        name: "second",
        begin: |l, now| {
            l.second = true;
            l.announce(now);
            Ok(vec![])
        },
        until: ("a solicitation for the second router", |l, m, _| {
            let mut asked = l.t.solicited[m.solicited..].iter();
            asked.any(|(_, target)| *target == ROUTER_2)
        }),
        ends: Ends::Answered,
        within: 150,
    },
    Scene {
        name: "dies",
        begin: |l, _| {
            let mut through = l.t.echoes.iter().rev().filter(|e| e.to.0 == BEYOND);
            let e = through.next().ok_or("no router is in use")?;
            let first = e.card == super::link::ROUTER_CARD;
            l.dead.push(if first { ROUTER } else { ROUTER_2 });
            Ok(vec![])
        },
        until: ("a datagram through the other router", |l, m, _| {
            // The dead one passes nothing on.
            since(l, m).any(|e| e.to.0 == BEYOND)
        }),
        ends: Ends::Answered,
        within: 150,
    },
    // The network gets another number, and nobody says that the old one ended.
    Scene {
        name: "renumbered",
        begin: |l, now| {
            l.router = Some(Announces::Renumbered);
            l.announce(now);
            Ok(vec![])
        },
        until: (
            "a datagram from an address in the new network",
            |l, m, _| since(l, m).any(|e| e.to.0 == BEYOND && is_renumbered(e.from.0)),
        ),
        ends: Ends::Answered,
        within: 150,
    },
    // Addresses come from DHCPv6, and a server gives them.
    Scene {
        name: "managed",
        begin: |l, _| {
            l.router = Some(Announces::Managed);
            l.servers = vec![honest()];
            Ok(vec![])
        },
        until: LEASED,
        ends: Ends::Answered,
        within: 300,
    },
    Scene {
        name: "renewed",
        begin: |_, _| Ok(vec![]),
        until: ("the answer to a Renew", |l, _, _| {
            l.t.did.iter().any(|d| matches!(d.2, Did::Extended(_)))
        }),
        ends: Ends::Answered,
        within: 120,
    },
    // Nothing comes from the link that the node didn't ask for.
    Scene {
        name: "quiet",
        begin: |l, _| {
            l.quiet = true;
            Ok(vec![])
        },
        until: NOTHING,
        ends: Ends::Answered,
        within: 40,
    },
    // A minute in which the link stays as it is.
    Scene {
        name: "minute",
        begin: |_, _| Ok(vec![]),
        until: ("a minute", |_, m, now| {
            now - m.at >= Duration::from_secs(60)
        }),
        ends: Ends::Answered,
        within: 120,
    },
    // DHCPv6 with no server.
    Scene {
        name: "no-server",
        begin: |l, _| {
            l.router = Some(Announces::Managed);
            Ok(vec![])
        },
        until: ("five Solicits", |l, _, _| {
            l.t.dhcp_of(dhcp::SOLICIT).count() >= 5
        }),
        ends: Ends::Answered,
        within: 300,
    },
    // A server comes, whose first address is another node's.
    Scene {
        name: "objected",
        begin: |l, _| {
            l.servers = vec![honest()];
            l.objections = 1;
            Ok(vec![])
        },
        until: LEASED,
        ends: Ends::Answered,
        within: 240,
    },
    // Another server is before it each time, and gives nothing. For a node
    // whose cable is out, which asks anew when it is in again.
    Scene {
        name: "rogue",
        begin: |l, _| {
            let rogue = Server::new(ROGUE, ROGUE_CARD, ROGUES_OFFER).rogue();
            l.servers.insert(0, rogue);
            Ok(vec![])
        },
        until: NOTHING,
        ends: Ends::Alone,
        within: 10,
    },
    Scene {
        name: "leased",
        begin: |_, _| Ok(vec![]),
        until: LEASED,
        ends: Ends::Answered,
        within: 240,
    },
    // A node makes its own address, and a server has the name servers. For a
    // node whose cable is out.
    Scene {
        name: "settings",
        begin: |l, _| {
            l.router = Some(Announces::Settings);
            l.servers = vec![honest()];
            Ok(vec![])
        },
        until: NOTHING,
        ends: Ends::Alone,
        within: 10,
    },
    // For the runs with time servers ([`super::outside`]): the router comes,
    // or the servers play another scene of their own.
    Scene {
        name: "there",
        begin: |l, now| {
            l.router = Some(Announces::Plain);
            l.announce(now);
            Ok(vec![])
        },
        until: NOTHING,
        ends: Ends::Alone,
        within: 10,
    },
    servers("disagree", |l, _| l.servers_play("disagree")),
    servers("honest", |l, _| l.servers_play("honest")),
    flood("bad-sums", |l, _| flooded(l, Kind::BadSums)),
    flood("askers", |l, _| flooded(l, Kind::Askers)),
    flood("routers", |l, _| flooded(l, Kind::Routers)),
];

const fn servers(
    name: &'static str,
    begin: fn(&mut Link, Duration) -> Result<Vec<Group>, String>,
) -> Scene {
    Scene {
        name,
        begin,
        until: NOTHING,
        ends: Ends::Alone,
        within: 10,
    }
}

const fn flood(
    name: &'static str,
    begin: fn(&mut Link, Duration) -> Result<Vec<Group>, String>,
) -> Scene {
    Scene {
        name,
        begin,
        until: (
            "ten echoes beside the flood, and answers to the router and the neighbor",
            |l, m, now| {
                let heard = l.checks.as_ref().map(|c| c.seen.answered);
                now - m.at >= FLOOD
                    && since(l, m).count() >= FLOOD_ECHOES
                    && heard.is_some_and(|n| n.iter().all(|n| *n >= FLOOD_CHECKS))
            },
        ),
        ends: Ends::Flooded,
        within: 180,
    }
}

fn flooded(l: &mut Link, kind: Kind) -> Result<Vec<Group>, String> {
    victim(l)?;
    l.flood = Some(Flood { kind, taken: 0 });
    l.checks = Some(Checks::default());
    Ok(vec![])
}

fn claimed(l: &mut Link, _: Duration) -> Result<Vec<Group>, String> {
    let v = victim(l)?;
    Ok(vec![vec![claim(v.ip, super::link::TAKER_CARD)]])
}

fn honest() -> Server {
    Server::new(DHCP, DHCP_CARD, FIRST_LEASE).names(NAME_SERVER)
}

fn is_leased(l: &Link, ip: Ipv6Addr) -> bool {
    let mut leases = l.servers.iter().flat_map(|s| s.leases());
    leases.any(|(_, had)| *had == ip)
}

/// The echoes since the scene began.
fn since<'l>(l: &'l Link, m: &Mark) -> impl Iterator<Item = &'l super::Echoed> {
    l.t.echoes[m.echoes..].iter()
}

/// The last address of these echoes that isn't link-local.
fn wide_before(echoes: &[super::Echoed]) -> Option<Ipv6Addr> {
    let mut all = echoes.iter().rev().map(|e| e.from.0);
    all.find(|ip| !ip.is_unicast_link_local())
}

fn victim(l: &Link) -> Result<Victim, String> {
    let ip = l.node.wide.ok_or("the node's address isn't known")?;
    let card = l.node.card;
    Ok(Victim { card, ip })
}

fn only(all: Vec<lies::Lie>) -> Vec<Vec<u8>> {
    all.into_iter().map(|(_, frame)| frame).collect()
}

fn groups(all: Vec<Vec<u8>>) -> Vec<Group> {
    all.chunks(GROUP_MAX).map(<[_]>::to_vec).collect()
}

/// The scene with this name.
pub fn named(name: &str) -> Option<&'static Scene> {
    SCENES.iter().find(|s| s.name == name)
}

/// A scene that is under way.
pub struct Playing {
    scene: &'static Scene,
    mark: Mark,
    groups: VecDeque<Group>,
    /// Whether the node has read them all, and [`Mark::read`] says since when.
    is_read: bool,
    /// The first number that the node must answer now, since when it is
    /// asked, and when it was last.
    asks: Option<(u16, Duration, Duration)>,
    /// Since when what it waited for is there.
    met: Option<Duration>,
}

impl Playing {
    /// The node answered the echo request with this number.
    pub fn heard(&mut self, number: u16) {
        self.asks.take_if(|(first, ..)| number >= *first);
    }
}

impl Link {
    /// Begins the scene.
    pub fn play(&mut self, scene: &'static Scene, now: Duration) {
        if let Some(p) = &self.playing {
            let why = format!("asked for during {}", p.scene.name);
            return self.fail(scene.name, &why);
        }
        self.wider = true;
        let mark = Mark {
            at: now,
            echoes: self.t.echoes.len(),
            defenses: self.t.defenses.len(),
            solicited: self.t.solicited.len(),
            read: self.t.echoes.len(),
        };
        match (scene.begin)(self, now) {
            Err(why) => self.fail(scene.name, &why),
            Ok(groups) => {
                assert!(groups.iter().all(|g| g.len() <= GROUP_MAX));
                self.playing = Some(Playing {
                    scene,
                    mark,
                    groups: groups.into(),
                    is_read: true,
                    asks: None,
                    met: None,
                });
                self.play_on(now);
            }
        }
    }

    /// The run fails, at once if its row rejects this line. `who` is a scene,
    /// or the node. Only the first line counts.
    pub fn fail(&mut self, who: &str, why: &str) {
        let why = format!("{who}: {why}");
        if self.t.failed.is_none() {
            self.lines.push(format!("link-peer: failed: {why}"));
            self.t.failed = Some(why);
        }
        self.flood = None;
    }

    /// Does what is next in the scene, if one is under way.
    pub fn play_on(&mut self, now: Duration) {
        let Some(mut p) = self.playing.take() else {
            return;
        };
        match self.step(&mut p, now) {
            Ok(false) => self.playing = Some(p),
            Ok(true) => {
                self.lied = false;
                let took = Took {
                    scene: p.scene.name,
                    began: p.mark.at,
                    met: p.met.unwrap_or(now),
                };
                self.t.scenes.push(took);
                self.lines.push(format!("link-peer: {} done", took.scene));
            }
            Err(why) => self.fail(p.scene.name, &why),
        }
    }

    /// Whether the scene is over.
    fn step(&mut self, p: &mut Playing, now: Duration) -> Result<bool, String> {
        let flooded = p.scene.ends == Ends::Flooded;
        if let Some((_, first, last)) = &mut p.asks {
            let within = if flooded {
                ANSWER_AFTER_FLOOD
            } else {
                ANSWER_WITHIN
            };
            if now - *first > within {
                return Err("the node didn't answer an echo request in time".into());
            }
            if flooded && now - *last >= ASK_AGAIN {
                *last = now;
                self.ask();
            }
            return Ok(false);
        }
        if let Some(group) = p.groups.pop_front() {
            self.out.extend(group);
            p.asks = Some((self.ask(), now, now));
            p.is_read = false;
            return Ok(false);
        }
        if !p.is_read {
            p.is_read = true;
            p.mark.read = self.t.echoes.len();
        }
        if p.met.is_some() {
            return Ok(true);
        }
        let (what, until) = p.scene.until;
        if !until(self, &p.mark, now) {
            if now - p.mark.at > Duration::from_secs(p.scene.within) {
                return Err(format!("waited in vain for {what}"));
            }
            return Ok(false);
        }
        p.met = Some(now);
        if p.scene.ends == Ends::Alone {
            return Ok(true);
        }
        if let Some(flood) = mem::take(&mut self.flood) {
            self.t.floods.push((flood.kind, flood.taken));
        }
        if let Some(checks) = self.checks.take() {
            self.t.checks.push(checks.seen);
        }
        p.asks = Some((self.ask(), now, now));
        Ok(false)
    }

    /// Asks the node for an answer, and gives the number.
    fn ask(&mut self) -> u16 {
        self.t.barriers += 1;
        self.barrier(self.t.barriers);
        self.t.barriers
    }

    /// The next frame of a flood, if there is one and it isn't at its end.
    pub fn junk(&self) -> Option<Vec<u8>> {
        let flood = self.flood.filter(|f| f.taken < FLOOD_MAX)?;
        Some(flood.next(victim(self).ok()?))
    }

    /// QEMU has taken it.
    pub fn junk_taken(&mut self) {
        if let Some(f) = &mut self.flood {
            f.taken += 1;
        }
    }
}

/// How often a neighbor that isn't there may be asked for in 3 s.
fn asked_too_often(l: &super::Tally, target: Ipv6Addr) -> bool {
    let at: Vec<_> = l.solicited.iter().filter(|s| s.1 == target).collect();
    // The peer reads late when the machine is busy, so a little less than 3 s.
    at.windows(4)
        .any(|w| w[3].0 - w[0].0 < Duration::from_millis(2500))
}

/// The addresses in [`super::PREFIX`] that the node's datagrams came from, each
/// once, in their order.
fn sources(t: &super::Tally) -> Vec<Ipv6Addr> {
    let mut all: Vec<_> = t.echoes.iter().map(|e| e.from.0).collect();
    all.retain(|ip| in_prefix(*ip));
    all.dedup();
    all
}

/// What holds in each run with scenes: `names` were done in this order, and
/// nothing failed ([`Link::fail`]).
fn played(t: &super::Tally, names: &[&str]) -> Result<(), String> {
    if let Some(why) = &t.failed {
        return Err(why.clone());
    }
    let done: Vec<_> = t.scenes.iter().map(|s| s.scene).collect();
    if done != names {
        return Err(format!("the scenes {done:?}, not {names:?}"));
    }
    let never = [
        (t.cut, "a datagram of QEMU's wasn't one whole frame"),
        (t.replies, "an answer to a bad echo request"),
        (t.errors, "an error message"),
        (t.unread, "a message for DHCPv6 that can't be read"),
        (t.over, "more frames than a run may have"),
    ];
    match never.iter().find(|(n, _)| *n > 0) {
        Some((n, what)) => Err(format!("{what}, {n} times")),
        None => Ok(()),
    }
}

/// The scenes of the runs with time servers, beside `alone`.
#[cfg(test)]
pub const SERVERS: &[&str] = &["there", "disagree", "honest"];

/// The scenes of `net-peer`, and what must be true of them.
pub const PEER: &[&str] = &[
    "alone", "taken", "claimed", "echoed", "bad", "lies", "made-up", "over",
];

pub fn peer(t: &super::Tally) -> Result<(), String> {
    played(t, PEER)?;
    if t.asked < 3 {
        return Err(format!("{} solicitations for a router, not 3", t.asked));
    }
    let used = sources(t);
    let ([taken], [ip]) = (&t.taken[..], &used[..]) else {
        return Err(format!("the addresses {used:?}, and {:?} taken", t.taken));
    };
    if taken == ip || t.strays.iter().any(|e| e.from.0 == *taken) {
        return Err(format!("{taken} is another node's, and was used"));
    }
    if !matches!(t.defenses[..], [(_, d)] if d == *ip) {
        return Err(format!("not one defense of {ip}: {:?}", t.defenses));
    }
    if t.of(BEYOND).count() < 10 || t.of(NEIGHBOR).count() < 10 {
        return Err("too few datagrams on both ways".into());
    }
    let dead = t.solicited.iter().any(|s| s.1 == super::DEAD);
    if !dead || asked_too_often(t, super::DEAD) {
        return Err("the dead neighbor was asked for never, or too often".into());
    }
    Ok(())
}

/// Those of `net-peer-routers`.
pub const ROUTERS: &[&str] = &[
    "strangers",
    "second",
    "dies",
    "claimed",
    "claimed-again",
    "renumbered",
    "over",
];

pub fn routers(t: &super::Tally) -> Result<(), String> {
    played(t, ROUTERS)?;
    // The node's own times are 60 s and 38 s. The rest is a slow machine's.
    let honest = t.honest.ok_or("no honest router came")?;
    let after = t.scenes[0].met.saturating_sub(honest);
    if after > Duration::from_secs(75) {
        return Err(format!("the honest router was in use after {after:?}"));
    }
    let Took { began, met, .. } = t.scenes[2];
    if met - began > Duration::from_secs(60) {
        return Err(format!(
            "the other router was in use after {:?}",
            met - began
        ));
    }
    let used = sources(t);
    if used.len() != 2 || t.defenses.len() != 1 || t.defenses[0].1 != used[0] {
        return Err(format!("the addresses {used:?}, defended {:?}", t.defenses));
    }
    Ok(())
}

/// What holds of every exchange over DHCPv6: the node has one name, which
/// doesn't hold its card's address, and asks from its link-local address.
fn asks_well(t: &super::Tally) -> Result<(), String> {
    let mut names: Vec<_> = t
        .dhcp
        .iter()
        .filter_map(|h| h.asked.client.as_ref())
        .collect();
    names.dedup();
    let [name] = names[..] else {
        return Err(format!("the names {names:?}, not one"));
    };
    if name.windows(6).any(|w| w == t.card) {
        return Err(format!("the name {name:?} holds the card's address"));
    }
    if let Some(h) = t.dhcp.iter().find(|h| !h.from.is_unicast_link_local()) {
        return Err(format!("asked from {}", h.from));
    }
    match t.strays.iter().find(|e| e.to.1 == dhcp::SERVER_PORT) {
        Some(e) => Err(format!("asked elsewhere: {e:?}")),
        None => Ok(()),
    }
}

/// Those of `net-dhcp`.
pub const LEASE: &[&str] = &["managed", "renewed", "over"];

pub fn lease(t: &super::Tally) -> Result<(), String> {
    played(t, LEASE)?;
    asks_well(t)?;
    if sources(t) != [FIRST_LEASE] {
        return Err(format!("the addresses {:?}", sources(t)));
    }
    let of = |did: Did| t.did.iter().filter(move |d| d.2 == did).map(|d| d.0);
    let granted = of(Did::Granted(FIRST_LEASE)).next_back();
    let renewed = of(Did::Extended(FIRST_LEASE)).next();
    let (Some(granted), Some(renewed)) = (granted, renewed) else {
        return Err(format!("no lease that was renewed: {:?}", t.did));
    };
    // T1 is 30 s, and the peer may hear the first question late.
    let after = renewed.saturating_sub(granted);
    if after < Duration::from_secs(25) || t.dhcp_of(dhcp::RENEW).count() == 0 {
        return Err(format!("renewed after {after:?}"));
    }
    if t.did.iter().any(|d| d.2 == Did::Refused) {
        return Err(format!("a server refused something: {:?}", t.did));
    }
    Ok(())
}

/// Those of `net-restart`.
pub const AGAIN: &[&str] = &["managed", "quiet", "over"];

/// The IP server, the card's driver and the bus were each started again, and
/// the node was restored. After each the node asked for a lease anew, by the
/// same name, and got the same address.
pub fn again(t: &super::Tally) -> Result<(), String> {
    played(t, AGAIN)?;
    asks_well(t)?;
    if sources(t) != [FIRST_LEASE] {
        return Err(format!("the addresses {:?}", sources(t)));
    }
    let granted = t.did.iter().filter(|d| d.2 == Did::Granted(FIRST_LEASE));
    match granted.count() {
        5.. => Ok(()),
        n => Err(format!("{n} leases, not 5: {:?}", t.did)),
    }
}

/// Those of `net-restart-load`.
pub const DRIVERS: &[&str] = &["open", "minute", "over"];

/// The card's driver was started again and again. The node kept its address,
/// and a datagram that the peer read whole is one that it sent.
pub fn drivers(t: &super::Tally) -> Result<(), String> {
    played(t, DRIVERS)?;
    match sources(t)[..] {
        [_] => Ok(()),
        _ => Err(format!("the addresses {:?}, not one", sources(t))),
    }
}

/// Those of `net-dhcp-lies`.
pub const LEASE_LIES: &[&str] = &[
    "no-server",
    "objected",
    "rogue",
    "leased",
    "settings",
    "over",
];

pub fn lease_lies(t: &super::Tally) -> Result<(), String> {
    played(t, LEASE_LIES)?;
    asks_well(t)?;
    let second = Ipv6Addr::from_bits(FIRST_LEASE.to_bits() + 1);
    let used = sources(t);
    if t.taken != [FIRST_LEASE] || used.len() != 2 || used[0] != second {
        return Err(format!("the addresses {used:?}, and {:?} taken", t.taken));
    }
    let did = |of: &dyn Fn(&(Duration, Ipv6Addr, Did)) -> bool| t.did.iter().any(of);
    for (what, holds) in [
        (
            "the rogue was asked",
            did(&|d| (d.1, d.2) == (ROGUE, Did::Refused)),
        ),
        (
            "the server heard who has it",
            did(&|d| d.2 == Did::Noted(FIRST_LEASE)),
        ),
        ("the settings were given", did(&|d| d.2 == Did::Told)),
    ] {
        if !holds {
            return Err(format!("not so: {what}: {:?}", t.did));
        }
    }
    let mut named = t
        .dhcp_of(dhcp::INFORMATION)
        .filter(|h| h.asked.client.is_some());
    match named.next() {
        Some(h) => Err(format!("it said who asks for settings: {h:?}")),
        None => Ok(()),
    }
}

/// Those of the two floods.
pub const FLOODS: &[&str] = &["open", "bad-sums", "askers", "routers", "over"];

pub fn floods(t: &super::Tally) -> Result<(), String> {
    played(t, FLOODS)?;
    let kinds: Vec<_> = t.floods.iter().map(|f| f.0).collect();
    // Fewer would be no flood on any machine.
    if kinds != lies::KINDS || t.floods.iter().any(|f| f.1 < 100) {
        return Err(format!("the floods {:?}", t.floods));
    }
    match sources(t)[..] {
        [_] => Ok(()),
        _ => Err(format!("the addresses {:?}, not one", sources(t))),
    }
}
