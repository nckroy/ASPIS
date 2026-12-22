// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The messages between a DHCPv6 client and a server (RFC 9915, sections 8
//! and 21): [`write()`] makes the six that we send, and [`read`] takes the
//! two that answer them, Advertise and Reply.
//!
//! **What the reader does with an option:**
//!
//! - It opens the groups of addresses (IA_NA) and the addresses in them, and
//!   nothing else. Options that lie deeper are skipped.
//! - An option that it doesn't know is skipped (section 16: must). So is one
//!   that it knows and that is wrong in itself, such as a status of one
//!   octet. The two identifiers are the exception: they decide whether the
//!   message counts at all.
//! - **A skipped option counts as if it weren't there.** Of one that may
//!   appear once and is there twice, the first that isn't skipped counts.
//!   The RFC doesn't say what to do with a second.
//!
//! No judgment is made here. A status that says no, and an address that
//! nobody can use, are the client's to judge. It needs the rest of such a
//! message too: the two longest waits count even then (sections 18.2.9 and
//! 18.2.10: must).

use core::net::Ipv6Addr;

use super::Ignored;
use crate::octets::{Writer, ip_at, u16_at, u32_at};

/// The longest message that is read: what a frame of 1,514 octets holds
/// after its Ethernet, IPv6 and UDP headers.
pub const MESSAGE_MAX: usize = 1452;

/// The most options in a message, its groups and its addresses together.
pub const OPTIONS_MAX: usize = 64;

/// How many addresses of a group are looked at.
pub const GRANTS_MAX: usize = 8;

/// How many name servers are looked at.
pub const NAME_SERVERS_MAX: usize = 8;

/// The most that is sent.
pub const SENT_MAX: usize = 320;

/// The longest waits that a server may set, in seconds (sections 21.24 and
/// 21.25). Others must be ignored.
const WAITS: core::ops::RangeInclusive<u32> = 60..=86_400;

// The kinds of messages (section 7.3).
const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;
const DECLINE: u8 = 9;
const INFORMATION_REQUEST: u8 = 11;

// The options (section 21, but for the name servers: RFC 3646, section 3).
const CLIENT_ID: u16 = 1;
const SERVER_ID: u16 = 2;
const IA_NA: u16 = 3;
const IA_ADDRESS: u16 = 5;
const OPTION_REQUEST: u16 = 6;
const PREFERENCE: u16 = 7;
const ELAPSED_TIME: u16 = 8;
const STATUS: u16 = 13;
const NAME_SERVERS: u16 = 23;
const REFRESH_TIME: u16 = 32;
const SOLICIT_WAIT: u16 = 82;
const INFORMATION_WAIT: u16 = 83;

/// The octets of an IA_NA before its options: its number, T1 and T2 (section
/// 21.4).
const GROUP: usize = 12;
/// The octets of an address before its options: the address and its two
/// lifetimes (section 21.6).
const ADDRESS: usize = 24;

/// The number of our only group of addresses. The same for every node, so it
/// says nothing about one (RFC 7844, section 4.5).
const IAID: u32 = 0;

/// The name that we give ourselves: a DHCP unique identifier made of a link
/// address and a time (section 11.2).
/// [`Keep::client_id`](crate::Keep::client_id) makes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClientId(pub [u8; 14]);

/// The name of a server: any octets of a length that such a name can have.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServerId {
    /// Zeros after its end.
    octets: [u8; Self::MAX],
    length: u8,
}

impl ServerId {
    /// The type and at least one octet (section 11.1).
    pub const MIN: usize = 3;
    /// The type and at most 128 octets (section 11.1).
    pub const MAX: usize = 130;

    /// None if it is too short or too long.
    pub fn new(octets: &[u8]) -> Option<Self> {
        if octets.len() < Self::MIN {
            return None;
        }
        let mut id = Self {
            octets: [0; Self::MAX],
            length: u8::try_from(octets.len()).ok()?,
        };
        id.octets.get_mut(..octets.len())?.copy_from_slice(octets);
        Some(id)
    }

    /// Its octets.
    pub fn octets(&self) -> &[u8] {
        self.octets.get(..usize::from(self.length)).unwrap_or(&[])
    }
}

impl core::fmt::Debug for ServerId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ServerId({:02x?})", self.octets())
    }
}

/// What we ask, and as whom.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Question {
    /// Which servers have an address for us (section 18.2.1).
    Solicit {
        /// Us.
        client: ClientId,
    },
    /// Give us the address that you offered (section 18.2.2).
    Request {
        /// Us.
        client: ClientId,
        /// The one server that is asked.
        server: ServerId,
        /// The address.
        address: Ipv6Addr,
    },
    /// Let us keep the address that you gave us (section 18.2.4).
    Renew {
        /// Us.
        client: ClientId,
        /// The one server that is asked.
        server: ServerId,
        /// The address.
        address: Ipv6Addr,
    },
    /// Whoever can, let us keep this address (section 18.2.5).
    Rebind {
        /// Us.
        client: ClientId,
        /// The address.
        address: Ipv6Addr,
    },
    /// Another node has the address that you gave us (section 18.2.8).
    Decline {
        /// Us.
        client: ClientId,
        /// The server that gave it.
        server: ServerId,
        /// The address.
        address: Ipv6Addr,
    },
    /// Which name servers there are (section 18.2.6). It doesn't say who asks
    /// (RFC 7844, section 4.3.1).
    Information,
}

impl Question {
    /// The kind of message that asks it.
    const fn kind(&self) -> u8 {
        match self {
            Self::Solicit { .. } => SOLICIT,
            Self::Request { .. } => REQUEST,
            Self::Renew { .. } => RENEW,
            Self::Rebind { .. } => REBIND,
            Self::Decline { .. } => DECLINE,
            Self::Information => INFORMATION_REQUEST,
        }
    }

    /// The kind of message that answers it. We never ask for the short
    /// exchange, so a Reply to a Solicit doesn't count (section 18.2.1).
    const fn answer(&self) -> u8 {
        match self {
            Self::Solicit { .. } => ADVERTISE,
            _ => REPLY,
        }
    }

    const fn client(&self) -> Option<&ClientId> {
        match self {
            Self::Solicit { client }
            | Self::Request { client, .. }
            | Self::Renew { client, .. }
            | Self::Rebind { client, .. }
            | Self::Decline { client, .. } => Some(client),
            Self::Information => None,
        }
    }

    const fn server(&self) -> Option<&ServerId> {
        match self {
            Self::Request { server, .. }
            | Self::Renew { server, .. }
            | Self::Decline { server, .. } => Some(server),
            Self::Solicit { .. } | Self::Rebind { .. } | Self::Information => None,
        }
    }

    const fn address(&self) -> Option<&Ipv6Addr> {
        match self {
            Self::Request { address, .. }
            | Self::Renew { address, .. }
            | Self::Rebind { address, .. }
            | Self::Decline { address, .. } => Some(address),
            Self::Solicit { .. } | Self::Information => None,
        }
    }
}

/// A question and the number that ties its answers to it. The repeats of one
/// question have the same number (section 16.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Exchange {
    /// The transaction number: random.
    pub transaction: [u8; 3],
    /// The question.
    pub question: Question,
}

/// What a server says about how it went (section 21.13). The text that comes
/// with it is dropped: it could hold anything.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Status(pub u16);

impl Status {
    /// It went well. This is also the status where none is given.
    pub const SUCCESS: Self = Self(0);
    /// The server has no address for us.
    pub const NO_ADDRESS: Self = Self(2);
    /// The server doesn't know that it gave us an address.
    pub const NO_BINDING: Self = Self(3);
}

/// An address that a server gives, for a time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Grant {
    /// The address. It can be any, also one that no node can have.
    pub address: Ipv6Addr,
    /// How long it is preferred, in seconds, and at most `valid`. All ones
    /// mean for ever.
    pub preferred: u32,
    /// How long it is valid, in seconds. Zero means no longer, and all ones
    /// for ever.
    pub valid: u32,
}

/// Our group of addresses (section 21.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Group {
    /// When to ask its server again, in seconds. Zero leaves it to us, and
    /// all ones mean never. Not above `t2`, unless that is 0.
    pub t1: u32,
    /// When to ask any server, in the same form.
    pub t2: u32,
    /// How it went for this group. The status of the whole message is
    /// another.
    pub status: Status,
    /// The first addresses, in the server's order.
    pub grants: [Option<Grant>; GRANTS_MAX],
}

/// A server's answer to our question.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Answer {
    /// The server.
    pub server: ServerId,
    /// How it went for the whole message.
    pub status: Status,
    /// How much this server is to be preferred: 0 if it doesn't say (section
    /// 21.8).
    pub preference: u8,
    /// Our addresses.
    pub group: Option<Group>,
    /// The first name servers, in the server's order.
    pub name_servers: [Option<Ipv6Addr>; NAME_SERVERS_MAX],
    /// When to ask for the settings again, in seconds: any value. All ones
    /// mean never (section 21.23).
    pub refresh: Option<u32>,
    /// The longest wait between two Solicits, in seconds, from 60 to 86,400
    /// (section 21.24). It counts also if the status says no.
    pub solicit_wait: Option<u32>,
    /// The same for Information-requests (section 21.25).
    pub information_wait: Option<u32>,
}

/// Reads a server's message, which must answer the open question.
///
/// It goes through the message once, and a group and its addresses are read
/// in their places. So the work is bounded by the message's length and by
/// [`OPTIONS_MAX`].
pub fn read(open: Option<&Exchange>, octets: &[u8]) -> Result<Answer, Ignored> {
    let open = open.ok_or(Ignored::Unexpected)?;
    let [a, b, c] = open.transaction;
    let expected = [open.question.answer(), a, b, c];
    let mut rest = match octets.split_first_chunk() {
        Some((header, rest)) if *header == expected && octets.len() <= MESSAGE_MAX => rest,
        _ => return Err(Ignored::Unexpected),
    };

    let (mut client, mut server) = (Identifier::default(), Identifier::default());
    let (mut status, mut preference, mut group, mut names) = (None, None, None, None);
    let (mut refresh, mut solicit_wait, mut information_wait) = (None, None, None);
    let mut seen = 0;
    while let Some((code, data)) = next(&mut rest, &mut seen)? {
        match code {
            CLIENT_ID => client.meet(data),
            SERVER_ID => server.meet(data),
            IA_NA => {
                // A later group is opened too, since its options count.
                let read = read_group(data, &mut seen)?;
                group = group.or(read);
            }
            PREFERENCE => preference = preference.or_else(|| exact(data).map(|[p]| p)),
            STATUS => status = status.or_else(|| read_status(data)),
            NAME_SERVERS => names = names.or_else(|| read_names(data)),
            REFRESH_TIME => refresh = refresh.or_else(|| seconds(data)),
            SOLICIT_WAIT => solicit_wait = solicit_wait.or_else(|| wait(data)),
            INFORMATION_WAIT => information_wait = information_wait.or_else(|| wait(data)),
            _ => {}
        }
    }

    // Section 16.3, and 16.10 for a Reply. That two identifiers count as
    // none is our own rule.
    let id = server.only(Ignored::ServerMissing, Ignored::ServerTwice)?;
    let id = ServerId::new(id).ok_or(Ignored::ServerLength)?;
    match open.question.client() {
        Some(us) => {
            let named = client.only(Ignored::ClientMissing, Ignored::ClientTwice)?;
            if named != us.0 {
                return Err(Ignored::ClientOther);
            }
        }
        None if client.first.is_some() => return Err(Ignored::ClientUnasked),
        None => {}
    }
    if open.question.server().is_some_and(|asked| *asked != id) {
        return Err(Ignored::ServerOther);
    }

    Ok(Answer {
        server: id,
        status: status.unwrap_or_default(),
        preference: preference.unwrap_or(0),
        group,
        name_servers: names.unwrap_or_default(),
        refresh,
        solicit_wait,
        information_wait,
    })
}

/// An identifier of a message.
#[derive(Default)]
struct Identifier<'a> {
    first: Option<&'a [u8]>,
    twice: bool,
}

impl<'a> Identifier<'a> {
    fn meet(&mut self, data: &'a [u8]) {
        self.twice = self.first.is_some();
        self.first = self.first.or(Some(data));
    }

    /// The only one there, or one of the reasons.
    fn only(&self, missing: Ignored, twice: Ignored) -> Result<&'a [u8], Ignored> {
        match self.first {
            None => Err(missing),
            Some(_) if self.twice => Err(twice),
            Some(first) => Ok(first),
        }
    }
}

/// The next option, its code and its data (section 21.1). None at the end.
fn next<'a>(rest: &mut &'a [u8], seen: &mut usize) -> Result<Option<(u16, &'a [u8])>, Ignored> {
    if rest.is_empty() {
        return Ok(None);
    }
    let (code, data, after) = cut(rest).ok_or(Ignored::OptionCut)?;
    if *seen == OPTIONS_MAX {
        return Err(Ignored::OptionCount);
    }
    *seen += 1;
    *rest = after;
    Ok(Some((code, data)))
}

/// The first option's code and data, and what comes after it. None if it
/// doesn't end here.
fn cut(octets: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (code, length) = (u16_at(octets, 0)?, u16_at(octets, 2)?);
    let (data, after) = octets.get(4..)?.split_at_checked(usize::from(length))?;
    Some((code, data, after))
}

/// Reads a group and what is in it. None if it is skipped: it is cut, or not
/// ours, or its T1 is after its T2 (section 21.4: the client discards it).
fn read_group(data: &[u8], seen: &mut usize) -> Result<Option<Group>, Ignored> {
    let (Some(number), Some(t1), Some(t2), Some(mut rest)) = (
        u32_at(data, 0),
        u32_at(data, 4),
        u32_at(data, 8),
        data.get(GROUP..),
    ) else {
        return Ok(None);
    };
    let (mut status, mut grants) = (None, [None; GRANTS_MAX]);
    let mut places = grants.iter_mut();
    while let Some((code, data)) = next(&mut rest, seen)? {
        match code {
            STATUS => status = status.or_else(|| read_status(data)),
            IA_ADDRESS => {
                if let Some(grant) = read_grant(data, seen)?
                    && let Some(place) = places.next()
                {
                    *place = Some(grant);
                }
            }
            _ => {}
        }
    }
    let group = Group {
        t1,
        t2,
        status: status.unwrap_or_default(),
        grants,
    };
    Ok((number == IAID && (t2 == 0 || t1 <= t2)).then_some(group))
}

/// Reads an address and what is in it. None if it is skipped: it is cut, or
/// preferred for longer than it is valid (section 21.6: the client must
/// discard it), or its own status says no.
fn read_grant(data: &[u8], seen: &mut usize) -> Result<Option<Grant>, Ignored> {
    let (Some(address), Some(preferred), Some(valid), Some(mut rest)) = (
        ip_at(data, 0),
        u32_at(data, 16),
        u32_at(data, 20),
        data.get(ADDRESS..),
    ) else {
        return Ok(None);
    };
    let mut status = None;
    while let Some((code, data)) = next(&mut rest, seen)? {
        if code == STATUS {
            status = status.or_else(|| read_status(data));
        }
    }
    let status: Status = status.unwrap_or_default();
    let grant = Grant {
        address,
        preferred,
        valid,
    };
    Ok((preferred <= valid && status == Status::SUCCESS).then_some(grant))
}

/// All of `data`, if it has just that length.
fn exact<const N: usize>(data: &[u8]) -> Option<[u8; N]> {
    data.try_into().ok()
}

/// A time, in seconds.
fn seconds(data: &[u8]) -> Option<u32> {
    exact(data).map(u32::from_be_bytes)
}

/// A longest wait, if a server may set it.
fn wait(data: &[u8]) -> Option<u32> {
    seconds(data).filter(|s| WAITS.contains(s))
}

/// A status, which any text may follow.
fn read_status(data: &[u8]) -> Option<Status> {
    u16_at(data, 0).map(Status)
}

/// One name server or more (RFC 3646, section 3).
fn read_names(data: &[u8]) -> Option<[Option<Ipv6Addr>; NAME_SERVERS_MAX]> {
    let (servers, []) = data.as_chunks::<16>() else {
        return None;
    };
    servers.first()?;
    let mut names = [None; NAME_SERVERS_MAX];
    for (place, server) in names.iter_mut().zip(servers) {
        *place = Some(Ipv6Addr::from(*server));
    }
    Some(names)
}

/// Writes a question into `out`, and gives its length: at most [`SENT_MAX`].
/// None if `out` is too short.
///
/// `elapsed` is the time since this question was first asked, in hundredths
/// of a second: 0 then. More than the field holds is written as its highest
/// value (section 21.9).
///
/// - **Options go in the order of their numbers.** RFC 7844, section 4.1
///   would rather have a random order, and allows this one.
/// - The times in a group are 0, as sections 21.4 and 21.6 ask.
/// - We ask for name servers and for the longest wait (section 21.24: must),
///   and with an Information-request for the time until the next one too
///   (section 21.23: must there, and must not elsewhere). A Decline asks for
///   nothing (section 21.7).
pub fn write(out: &mut [u8], exchange: &Exchange, elapsed: u64) -> Option<usize> {
    let question = &exchange.question;
    let room = out.len();
    let mut w = Writer { rest: out };
    w.put(&[question.kind()])?;
    w.put(&exchange.transaction)?;
    if let Some(client) = question.client() {
        option(&mut w, CLIENT_ID, client.0.len())?;
        w.put(&client.0)?;
    }
    if let Some(server) = question.server() {
        option(&mut w, SERVER_ID, server.octets().len())?;
        w.put(server.octets())?;
    }
    let asked: &[u16] = match question {
        Question::Information => &[NAME_SERVERS, REFRESH_TIME, INFORMATION_WAIT],
        Question::Decline { .. } => &[],
        _ => &[NAME_SERVERS, SOLICIT_WAIT],
    };
    if question.client().is_some() {
        let address = question.address();
        let inside = address.map_or(0, |_| 4 + ADDRESS);
        option(&mut w, IA_NA, GROUP + inside)?;
        w.put(&IAID.to_be_bytes())?;
        w.put(&[0; GROUP - 4])?;
        if let Some(address) = address {
            option(&mut w, IA_ADDRESS, ADDRESS)?;
            w.put(&address.octets())?;
            w.put(&[0; ADDRESS - 16])?;
        }
    }
    if !asked.is_empty() {
        option(&mut w, OPTION_REQUEST, 2 * asked.len())?;
        for code in asked {
            w.put(&code.to_be_bytes())?;
        }
    }
    option(&mut w, ELAPSED_TIME, 2)?;
    w.put(&u16::try_from(elapsed).unwrap_or(u16::MAX).to_be_bytes())?;
    Some(room - w.rest.len())
}

/// Writes an option's code and the length of its data.
fn option(w: &mut Writer<'_>, code: u16, length: usize) -> Option<()> {
    w.put(&code.to_be_bytes())?;
    w.put(&u16::try_from(length).ok()?.to_be_bytes())
}
