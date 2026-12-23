// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C34c's targets over `aspis-nts`, which asks public servers for the time
//! (ADR 0068, rules 4 and 5). Whoever is on the path decides what these
//! octets are.
//!
//! **`nts-wire`**: octet 0 picks what the rest is, modulo 3.
//!
//! - **0: a name server's answer** to a fixed question. The addresses that
//!   it gives stand in the message, and an answer made anew from them gives
//!   the same.
//! - **1: an answer with keys,** after an octet that says how much of it
//!   comes at once. In pieces it reads as it does whole, and one that is
//!   made anew from what was read gives the same.
//! - **2: an answer with the time.** Octet 1's lowest bit picks the cipher.
//!   If the next one is clear, the rest is the packet, and one that is taken
//!   has a tag that the harness makes anew. Otherwise the harness makes a
//!   good tag over the rest and puts it at the end, so that the fields and
//!   the header are reached. A second reading of the header says what the
//!   verdict must be.
//!
//! **`tcp-client`**: octet 0 picks, modulo 2.
//!
//! - **0: a script** of segments, of time that passes and of what the client
//!   does ([`script`]). Every octet of the server's stream is known by its
//!   place, so whatever the client gives on is a prefix of that stream, and
//!   whatever it sends is one of its own.
//! - **1: smoltcp's TCP at the other end** of a link that loses, repeats and
//!   delays segments as the input says ([`against_smoltcp`]). Both streams
//!   arrive whole, or the client gives up.

use std::collections::VecDeque;
use std::net::Ipv6Addr;

use aspis_crypto::outside::siv::{AesSivCmac256Key, AesSivCmac512Key};
use aspis_nts::dns::{self, Addresses, MAX_ADDRESSES, NoAddress};
use aspis_nts::ke::{self, Aead, BadAnswer, Host, MAX_COOKIE, MAX_COOKIES, Reader, record};
use aspis_nts::name::{Name, reaches};
use aspis_nts::ntp::{self, FRESH, Fresh, Keys, Kiss, MAX_DISTANCE, NotUsed, Told, Unfit, field};
use aspis_nts::tcp::{
    End, GIVE_UP, HEADER, MAX_RECEIVED, MAX_SEGMENT, MAX_SENT, Segment, State, Tcp, flag,
};
use smoltcp::{
    iface::{Config, Interface, SocketSet, SocketStorage},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State as Phase},
    time::Instant,
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv6Packet, TcpPacket},
};

use crate::KIB;

/// The servers' half of the protocols, from the crate's tests.
#[path = "../../../crates/nts/tests/common/mod.rs"]
mod common;

/// The longest input of `nts-wire`: more than any answer that is taken.
pub const WIRE_MAX: usize = ke::MAX_ANSWER + 2 * KIB;
/// The longest input of `tcp-client`.
pub const TCP_MAX: usize = 4 * KIB;

const NAME: &str = "time.example.test";
const ID: u16 = 7;

/// `nts-wire`'s kinds: what the input was, and what came of it.
pub const WIRE_KINDS: &[&str] = &[
    "dns",
    "dns-addresses",
    "dns-not-ours",
    "dns-malformed",
    "dns-refused",
    "dns-none",
    "keys",
    "keys-answer",
    "keys-not-whole",
    "keys-malformed",
    "keys-too-long",
    "keys-error",
    "keys-warning",
    "keys-critical",
    "keys-no-protocol",
    "keys-no-cipher",
    "keys-no-cookie",
    "keys-bad-server",
    "time",
    "time-sealed",
    "time-told",
    "time-not-ours",
    "time-kiss",
    "time-not-set",
    "time-stratum",
    "time-far",
];

/// `nts-wire`: any input as one of the three answers.
pub fn nts_wire(data: &[u8]) {
    wire_kinds(data);
}

/// The kinds an input reaches in `nts-wire`.
pub fn wire_kinds(data: &[u8]) -> Vec<&'static str> {
    let (form, rest) = data.split_first().unwrap_or((&0, &[]));
    match form % 3 {
        0 => vec!["dns", check_dns(rest)],
        1 => vec!["keys", check_keys(rest)],
        _ => check_time(rest),
    }
}

fn name() -> Name {
    Name::new(NAME.as_bytes()).expect("a name")
}

fn check_dns(message: &[u8]) -> &'static str {
    hold_dns(message, dns::answer(ID, &name(), message))
}

/// Holds what was read in a name server's answer to what must be true of it,
/// and gives its kind.
pub fn hold_dns(message: &[u8], got: Result<Addresses, NoAddress>) -> &'static str {
    let addresses = match got {
        Ok(addresses) => addresses,
        Err(NoAddress::NotOurs) => return "dns-not-ours",
        Err(NoAddress::Malformed) => return "dns-malformed",
        Err(NoAddress::Refused(code)) => {
            assert!((1..16).contains(&code));
            return "dns-refused";
        }
        Err(NoAddress::None) => return "dns-none",
    };
    let list = addresses.as_slice();
    assert!((1..=MAX_ADDRESSES).contains(&list.len()));
    for (n, address) in list.iter().enumerate() {
        assert!(reaches(address) && !list[..n].contains(address));
        let octets = address.octets();
        assert!(message.windows(16).any(|w| w == octets), "it isn't there");
    }
    let again = common::dns_addresses(ID, NAME, list);
    assert_eq!(dns::answer(ID, &name(), &again), Ok(addresses));
    "dns-addresses"
}

fn check_keys(rest: &[u8]) -> &'static str {
    let (size, octets) = rest.split_first().unwrap_or((&0, &[]));
    let whole = Reader::new().push(octets);
    let mut reader = Reader::new();
    let mut pieces = Ok(None);
    for piece in octets.chunks(usize::from(*size) + 1) {
        pieces = reader.push(piece);
        if pieces != Ok(None) {
            break;
        }
    }
    assert_eq!(pieces, whole, "in pieces");
    hold_keys(octets, whole)
}

/// The same for an answer with keys.
pub fn hold_keys(octets: &[u8], got: Result<Option<ke::Answer>, BadAnswer>) -> &'static str {
    let answer = match got {
        Ok(Some(answer)) => answer,
        Ok(None) => return "keys-not-whole",
        Err(why) => {
            return match why {
                BadAnswer::Malformed => "keys-malformed",
                BadAnswer::TooLong => "keys-too-long",
                BadAnswer::Error(_) => "keys-error",
                BadAnswer::Warning(_) => "keys-warning",
                BadAnswer::Critical(_) => "keys-critical",
                BadAnswer::NoProtocol => "keys-no-protocol",
                BadAnswer::NoCipher => "keys-no-cipher",
                BadAnswer::NoCookie => "keys-no-cookie",
                BadAnswer::BadServer => "keys-bad-server",
            };
        }
    };
    assert!((1..=MAX_COOKIES).contains(&answer.cookies.len()));
    assert!(answer.port != 0);
    for cookie in &answer.cookies {
        assert!((1..=MAX_COOKIE).contains(&cookie.len()));
        assert!(octets.windows(cookie.len()).any(|w| w == cookie));
    }
    let mut more = vec![common::ke_record(record::PORT, &answer.port.to_be_bytes())];
    match answer.server {
        Some(Host::Name(name)) => {
            more.push(common::ke_record(record::SERVER, name.as_str().as_bytes()));
        }
        Some(Host::Address(address)) => {
            assert!(reaches(&address));
            let text = address.to_string();
            more.push(common::ke_record(record::SERVER, text.as_bytes()));
        }
        None => {}
    }
    let again = common::ke_answer(answer.aead, &answer.cookies, &more);
    assert_eq!(Reader::new().push(&again), Ok(Some(answer)));
    "keys-answer"
}

/// The question whose answers are read: its random octets and its keys,
/// from the server's side the one for the answer.
fn question(aead: Aead) -> (Fresh, Keys, Vec<u8>) {
    let random: [u8; FRESH] = common::pattern(FRESH, 3).try_into().expect("its length");
    let (out, back) = (common::pattern(64, 1), common::pattern(64, 2));
    let keys = Keys::new(aead, &out, &back).expect("long enough");
    (Fresh::new(&random), keys, back)
}

/// What a packet with a good tag must come to, read a second time: the
/// first field that isn't whole or repeats our octets wrongly spoils it,
/// and then the header counts.
fn verdict(packet: &[u8], fresh: &Fresh) -> Result<(), NotUsed> {
    let header: &[u8; 48] = packet.first_chunk().ok_or(NotUsed::NotOurs)?;
    if header[0] & 0x3f != 0x24 || header[24..32] != fresh.transmit {
        return Err(NotUsed::NotOurs);
    }
    let word = |at: usize| u32::from_be_bytes(header[at..at + 4].try_into().expect("four"));
    let distance = (u128::from(word(4)) + 2 * u128::from(word(8))) * 1_000_000_000;
    let kiss = match &header[12..16] {
        b"DENY" | b"RSTR" => Some(Kiss::Deny),
        b"RATE" => Some(Kiss::Rate),
        _ => None,
    };
    if let Some(kiss) = kiss.filter(|_| header[1] == 0) {
        Err(NotUsed::Unfit(Unfit::Kiss(kiss)))
    } else if header[0] & 0xc0 == 0xc0 || word(40) == 0 && word(44) == 0 {
        Err(NotUsed::Unfit(Unfit::NotSet))
    } else if header[1] == 0 || header[1] > 15 {
        Err(NotUsed::Unfit(Unfit::Stratum(header[1])))
    } else if distance.div_ceil(1 << 17) > u128::from(MAX_DISTANCE) {
        Err(NotUsed::Unfit(Unfit::Far))
    } else {
        Ok(())
    }
}

fn check_time(rest: &[u8]) -> Vec<&'static str> {
    let (how, rest) = rest.split_first().unwrap_or((&0, &[]));
    let aead = [Aead::Siv256, Aead::Siv512][usize::from(how & 1)];
    let sealed = how & 2 != 0;
    let packet = if sealed {
        seal(aead, rest)
    } else {
        rest.to_vec()
    };
    let (fresh, keys, _) = question(aead);
    let got = ntp::answer(&keys, &fresh, &packet);
    let mut out = vec!["time"];
    out.extend(sealed.then_some("time-sealed"));
    out.push(hold_time(aead, &packet, got));
    out
}

/// Puts a good tag after what stands in the packet.
fn seal(aead: Aead, packet: &[u8]) -> Vec<u8> {
    let (_, _, back) = question(aead);
    let mut packet = packet.to_vec();
    packet.truncate(ntp::MAX_ANSWER - 40);
    let tag = common::tag_field(aead, &back, &common::pattern(16, 9), &packet, &[]);
    packet.extend(tag);
    packet
}

/// The same for an answer with the time.
pub fn hold_time(aead: Aead, packet: &[u8], got: Result<Told, NotUsed>) -> &'static str {
    let (fresh, keys, back) = question(aead);
    let kind = match got {
        Ok(told) => {
            assert!(told.distance <= MAX_DISTANCE);
            let header = packet.first_chunk::<48>().expect("a header");
            assert_eq!(told.transmit.to_be_bytes(), header[40..]);
            "time-told"
        }
        Err(NotUsed::NotOurs) => {
            let simple = common::ntp_field(field::UNIQUE, &fresh.unique);
            let simple = [packet.get(..48).unwrap_or_default(), &simple].concat();
            if packet == seal(aead, &simple) {
                // A header and our octets alone, with a good tag.
                assert_eq!(verdict(packet, &fresh), Err(NotUsed::NotOurs), "it is ours");
            }
            return "time-not-ours";
        }
        Err(NotUsed::Unfit(Unfit::Kiss(_))) => "time-kiss",
        Err(NotUsed::Unfit(Unfit::NotSet)) => "time-not-set",
        Err(NotUsed::Unfit(Unfit::Stratum(_))) => "time-stratum",
        Err(NotUsed::Unfit(Unfit::Far)) => "time-far",
        Err(NotUsed::Unfit(other)) => panic!("{other:?} isn't the packet's"),
    };
    assert_eq!(got.map(|_| ()), verdict(packet, &fresh));
    // Our octets stand once under the tag, which is good.
    let at = tagged(packet, &fresh).expect("fields up to a tag");
    let body = &packet[at + 4..];
    let len = |at: usize| usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    let (nonce, sealed) = (len(0), len(2));
    let start = 4 + nonce.next_multiple_of(4);
    let (nonce, sealed) = (&body[4..4 + nonce], &body[start..start + sealed]);
    let mut text = vec![0; sealed.len() - 16];
    let open = |text: &mut [u8]| match aead {
        Aead::Siv256 => AesSivCmac256Key::from_bytes(back.first_chunk().expect("a key")).open(
            nonce,
            &packet[..at],
            sealed,
            text,
        ),
        Aead::Siv512 => AesSivCmac512Key::from_bytes(back.first_chunk().expect("a key")).open(
            nonce,
            &packet[..at],
            sealed,
            text,
        ),
    };
    assert!(open(&mut text).is_ok(), "a tag that isn't good");
    // The same with nothing else in it.
    let mut again = packet[..48].to_vec();
    again.extend(common::ntp_field(field::UNIQUE, &fresh.unique));
    assert_eq!(ntp::answer(&keys, &fresh, &seal(aead, &again)), got);
    kind
}

/// Where the first tag is, if our octets stand before it once.
fn tagged(packet: &[u8], fresh: &Fresh) -> Option<usize> {
    let (mut at, mut found) = (48, 0);
    while let Some([k0, k1, l0, l1]) = packet.get(at..).and_then(<[u8]>::first_chunk) {
        let kind = u16::from_be_bytes([*k0, *k1]);
        if kind == field::TAG {
            return (found == 1).then_some(at);
        }
        let end = at + usize::from(u16::from_be_bytes([*l0, *l1]));
        if kind == field::UNIQUE {
            assert_eq!(packet.get(at + 4..end), Some(&fresh.unique[..]));
            found += 1;
        }
        assert!(end > at);
        at = end;
    }
    None
}

/// `nts-wire`'s generated seeds.
pub fn wire_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut put = |form: u8, name: &str, input: Vec<u8>| {
        let name = format!("{}-{name}", ["dns", "keys", "time"][usize::from(form)]);
        out.push((name, [&[form][..], &input].concat()));
    };
    let address = |n| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n);
    let many: Vec<_> = (0..16).map(address).collect();
    put(0, "one", common::dns_addresses(ID, NAME, &many[..1]));
    put(0, "sixteen", common::dns_addresses(ID, NAME, &many));
    put(0, "none", common::dns_addresses(ID, NAME, &[]));
    put(0, "other-id", common::dns_addresses(8, NAME, &many[..1]));
    put(
        0,
        "other-name",
        common::dns_addresses(ID, "a.test", &many[..1]),
    );
    put(0, "no-such-name", common::dns_answer(ID, 0x8183, NAME, &[]));
    let translated: Ipv6Addr = "64:ff9b::192.0.2.1".parse().expect("an address");
    let link: Ipv6Addr = "fe80::1".parse().expect("an address");
    let mixed = [link, translated, translated];
    put(0, "translated", common::dns_addresses(ID, NAME, &mixed));
    let other = common::labels("other.test");
    let aliases = [
        common::dns_record(&other, 28, &many[1].octets()),
        common::dns_record(&[0xc0, 12], 5, &other),
    ];
    put(0, "alias", common::dns_answer(ID, 0x8180, NAME, &aliases));
    let own = common::dns_record(&[0xc0, 12], 5, &[0xc0, 12]);
    put(
        0,
        "alias-of-itself",
        common::dns_answer(ID, 0x8180, NAME, &[own]),
    );
    let forward = common::dns_record(&[0xc0, 60], 28, &many[1].octets());
    put(
        0,
        "forward",
        common::dns_answer(ID, 0x8180, NAME, &[forward]),
    );
    let mut cut = common::dns_addresses(ID, NAME, &many[..2]);
    cut.pop();
    put(0, "cut", cut.clone());
    cut[2] |= 2;
    put(0, "cut-and-says-so", cut);

    let cookies: Vec<_> = (0..8).map(|n| common::pattern(100, n)).collect();
    let mut keys = |name: &str, size: u8, answer: Vec<u8>| {
        put(1, name, [&[size][..], &answer].concat());
    };
    let more = [
        common::ke_record(record::SERVER, b"ntp.example.test"),
        common::ke_record(record::PORT, &[0x10, 0]),
        common::ke_record(0x4000, b"unknown"),
    ];
    let good = |more: &[Vec<u8>]| common::ke_answer(Aead::Siv256, &cookies, more);
    keys("good", 255, good(&[]));
    keys(
        "512",
        0,
        common::ke_answer(Aead::Siv512, &cookies[..1], &[]),
    );
    keys("more", 6, good(&more));
    keys(
        "address",
        99,
        good(&[common::ke_record(record::SERVER, b"2001:db8::1")]),
    );
    keys(
        "bad-address",
        99,
        good(&[common::ke_record(record::SERVER, b"192.0.2.1")]),
    );
    let long = common::ke_record(record::COOKIE, &[1; MAX_COOKIE + 1]);
    keys(
        "long-cookie",
        255,
        common::ke_answer(Aead::Siv256, &[], &[long]),
    );
    for (name, kind, body) in [
        ("error", 0x8002, &[0, 1][..]),
        ("warning", 0x8003, &[0, 1]),
        ("critical", 0xc000, &[]),
        ("no-protocol", 0x8001, &[]),
        ("no-cipher", 4, &[0, 30]),
        ("twice", 0x8001, &[0, 0, 0, 0]),
        ("not-whole", 5, &[]),
    ] {
        keys(name, 1, common::ke_record(kind, body));
    }
    keys("too-long", 0, vec![0x40, 0, 0x40, 0]);

    for (n, aead) in [Aead::Siv256, Aead::Siv512].into_iter().enumerate() {
        let (fresh, _, back) = question(aead);
        let good = common::Header {
            first: 0x24,
            stratum: 2,
            delay: 0x400,
            dispersion: 0x600,
            source: *b"GPS\0",
            origin: fresh.transmit,
            transmit: common::ntp_time(1_800_000_000_000_000_000),
        };
        let answer = common::ntp_answer(aead, &back, &good, &fresh.unique);
        put(2, &format!("good-{n}"), [&[n as u8][..], &answer].concat());
        let mut bad = answer;
        bad[50] ^= 1;
        put(2, &format!("bad-{n}"), [&[n as u8][..], &bad].concat());
        let mut sealed = |name: &str, header: common::Header, fields: &[Vec<u8>]| {
            let mut input = vec![n as u8 | 2];
            input.extend(header.octets());
            input.extend(fields.concat());
            put(2, &format!("sealed-{name}-{n}"), input);
        };
        let unique = common::ntp_field(field::UNIQUE, &fresh.unique);
        let one = std::slice::from_ref(&unique);
        sealed("good", good, one);
        let with = |change: fn(&mut common::Header)| {
            let mut header = good;
            change(&mut header);
            header
        };
        sealed("not-set", with(|h| h.first = 0xe4), one);
        sealed("kiss", with(|h| h.stratum = 0), one);
        let deny = |h: &mut common::Header| (h.stratum, h.source) = (0, *b"DENY");
        let rate = |h: &mut common::Header| (h.stratum, h.source) = (0, *b"RATE");
        sealed("deny", with(deny), one);
        sealed("rate", with(rate), one);
        sealed("rstr", with(|h| h.source = *b"RSTR"), one);
        sealed("far", with(|h| h.delay = 0x8001), one);
        sealed("origin", with(|h| h.origin[0] ^= 1), one);
        sealed("twice", good, &[unique.clone(), unique.clone()]);
        let other = common::ntp_field(0x7777, &[1; 20]);
        sealed("more", good, &[other, unique.clone()]);
        sealed("none", good, &[]);
    }
    let mut longest = [&[1, 255][..], &good(&more)].concat();
    longest.resize(WIRE_MAX, 0xff);
    out.push(("max-len".into(), longest));
    out
}

/// Pieces for `nts-wire`'s dictionary.
pub(crate) fn wire_pieces() -> Vec<Vec<u8>> {
    let (fresh, ..) = question(Aead::Siv256);
    let mut out = vec![
        common::labels(NAME),
        vec![0xc0, 12],
        vec![0, 28, 0, 1],
        vec![0, 5, 0, 1],
        fresh.transmit.to_vec(),
        common::ntp_field(field::UNIQUE, &fresh.unique),
        field::COOKIE.to_be_bytes().to_vec(),
        field::TAG.to_be_bytes().to_vec(),
        b"DENY".to_vec(),
        b"RSTR".to_vec(),
        b"RATE".to_vec(),
        b"2001:db8::1".to_vec(),
        b"ntp.example.test".to_vec(),
    ];
    for (kind, body) in [
        (0x8000, &[][..]),
        (0x8001, &[0, 0]),
        (4, &[0, 15]),
        (4, &[0, 17]),
        (5, &[1]),
        (7, &[0, 123]),
        (0x8002, &[0, 0]),
        (0x8003, &[0, 0]),
        (6, b"a.b"),
    ] {
        out.push(common::ke_record(kind, body));
    }
    out
}

// ---- TCP ---------------------------------------------------------------

/// `tcp-client`'s kinds: the form, how it ended, and what it did.
pub const TCP_KINDS: &[&str] = &[
    "script",
    "smoltcp",
    "waits",
    "open",
    "closing",
    "closed",
    "refused",
    "reset",
    "timed-out",
    "too-much",
    "aborted",
    "gave",
    "ended",
];

/// `tcp-client`: any input as a script, or as what a link does.
pub fn tcp_client(data: &[u8]) {
    tcp_kinds(data);
}

/// The kinds an input reaches in `tcp-client`.
pub fn tcp_kinds(data: &[u8]) -> Vec<&'static str> {
    let (form, rest) = data.split_first().unwrap_or((&0, &[]));
    if form % 2 == 0 {
        let mut out = vec!["script"];
        out.extend(script(rest, |t, s| t.receive(s).to_vec(), Tcp::poll));
        return out;
    }
    let byte = |i: usize| rest.get(i).copied().map_or(0, usize::from);
    let decisions = rest.get(2..).unwrap_or_default();
    let end = against_smoltcp(16 * byte(0), 64 * byte(1), decisions);
    vec!["smoltcp", kind(end)]
}

fn kind(end: End) -> &'static str {
    match end {
        End::Closed => "closed",
        End::Refused => "refused",
        End::Reset => "reset",
        End::TimedOut => "timed-out",
        End::TooMuch => "too-much",
        End::Aborted => "aborted",
    }
}

/// The octet at a place of the server's stream, and of the client's.
fn theirs(at: usize) -> u8 {
    (at as u8).wrapping_mul(29) ^ (at >> 8) as u8
}

fn ours(at: usize) -> u8 {
    !theirs(at)
}

const FIRST: u32 = 0xffff_f800;
const THEIR_FIRST: u32 = 0x7fff_ff00;

/// Runs a script. Each step is an octet, modulo 8, and what it takes:
///
/// - 0, 1: a segment of the server, in four octets: how far its place is
///   from the one that is wanted (signed), its length in 6s, its flags, and
///   how far what it acknowledges is behind the last octet sent, in 16s.
///   The first segment of the server acknowledges the first of the client.
/// - 2: a segment of any numbers, in 12 octets: the two numbers, less what
///   the first ones are, the flags, the window, and one more.
/// - 3: time passes, in tenths of a second.
/// - 4: the client writes, in 16s of octets.
/// - 5: the client closes, or breaks it off if the next octet is odd.
/// - 6: the window that the server offers from now on, in 16s.
/// - 7: nothing.
///
/// `receive` and `poll` are [`Tcp`]'s, but in the oracle's own test.
pub fn script(
    script: &[u8],
    receive: impl Fn(&mut Tcp, &[u8]) -> Vec<u8>,
    poll: impl Fn(&mut Tcp, u64, &mut [u8; MAX_SEGMENT]) -> Option<usize>,
) -> Vec<&'static str> {
    let mut rest = script.iter().copied();
    let mut tcp = Tcp::open(FIRST);
    let (mut now, mut window) = (0u64, 8_000u16);
    let (mut wrote, mut sent, mut got) = (0usize, 0usize, 0usize);
    let mut segment = [0; 60 + 6 * 256];
    let mut out = [0; MAX_SEGMENT];
    loop {
        // What the client sends, which is all of its own, and not much.
        let mut segments = 0;
        while let Some(len) = poll(&mut tcp, now, &mut out) {
            segments += 1;
            assert!(segments <= 10, "it doesn't stop");
            let s = Segment::read(&out[..len]).expect("its own segment");
            if s.flags & flag::SYN != 0 {
                assert_eq!((s.seq, s.flags, got), (FIRST, flag::SYN, 0));
                continue;
            }
            assert_ne!(s.flags & flag::ACK, 0);
            let ack = THEIR_FIRST.wrapping_add(1 + got as u32 + u32::from(tcp.ended()));
            assert!(s.ack == ack || s.flags & flag::RST != 0, "{s:?}");
            let from = s.seq.wrapping_sub(FIRST).wrapping_sub(1) as usize;
            let end = from + s.data.len();
            assert!(from <= wrote + 1 && (s.data.is_empty() || end <= wrote));
            assert!(s.data.iter().zip(from..).all(|(b, at)| *b == ours(at)));
            sent = sent.max(end + usize::from(s.flags & flag::FIN != 0));
        }
        assert!(tcp.due(now).is_none_or(|t| t > now), "it is never done");
        let mut next = || rest.next();
        let Some(step) = next() else { break };
        let mut next = || usize::from(next().unwrap_or(0));
        let one = match step % 8 {
            0 | 1 => {
                let (off, len, flags, back) = (next(), next() * 6, next() as u8, next() * 16);
                let first = tcp.state() == State::SynSent;
                // The place of its first segment is where its stream begins.
                let off = if first { 0 } else { off as u8 as i8 };
                let off = isize::from(off);
                let Some(at) = (got + usize::from(tcp.ended())).checked_add_signed(off) else {
                    continue;
                };
                let data: Vec<u8> = (at..at + len).map(theirs).collect();
                let seq = THEIR_FIRST.wrapping_add(u32::from(!first) + at as u32);
                let ack = if first { 0 } else { sent.saturating_sub(back) };
                Segment {
                    seq,
                    ack: FIRST.wrapping_add(1 + ack as u32),
                    flags,
                    window,
                    mss: (flags & flag::SYN != 0).then_some(600),
                    data: &data,
                }
                .write(&mut segment)
            }
            2 => {
                let mut number = || (0..4).fold(0u32, |n, _| n << 8 | next() as u32);
                let (seq, ack) = (number(), number());
                // The first number is the stream's, or nothing is where the
                // oracle believes.
                let flags = next() as u8;
                let first = tcp.state() == State::SynSent;
                Segment {
                    seq: THEIR_FIRST.wrapping_add(if first { 0 } else { seq }),
                    ack: FIRST.wrapping_add(ack),
                    flags,
                    window: (next() << 8 | next()) as u16,
                    mss: Some(next() as u16),
                    data: &[],
                }
                .write(&mut segment)
            }
            3 => {
                now += next() as u64 * 100_000_000;
                None
            }
            4 => {
                let piece: Vec<u8> = (wrote..wrote + 16 * next()).map(ours).collect();
                let fits = piece.len() <= tcp.room();
                assert_eq!(tcp.write(&piece).is_ok(), fits);
                wrote += if fits { piece.len() } else { 0 };
                assert!(wrote <= MAX_SENT);
                None
            }
            5 => {
                if next() % 2 == 0 {
                    tcp.close();
                } else {
                    tcp.abort();
                }
                None
            }
            6 => {
                window = next() as u16 * 16;
                None
            }
            _ => None,
        };
        let Some(len) = one else { continue };
        let before = tcp.ended();
        let new = receive(&mut tcp, &segment[..len]);
        assert!(new.is_empty() || !before, "after the end");
        assert!(new.iter().zip(got..).all(|(b, at)| *b == theirs(at)));
        got += new.len();
        assert!(got <= MAX_RECEIVED);
    }
    let mut kinds = vec![match tcp.state() {
        State::SynSent => "waits",
        State::Open => "open",
        State::Closing => "closing",
        State::Done(end) => kind(end),
    }];
    if got > 0 {
        kinds.push("gave");
    }
    if tcp.ended() {
        kinds.push("ended");
    }
    kinds
}

/// smoltcp's network card: packets in, and packets out.
#[derive(Default)]
struct Card {
    into: VecDeque<Vec<u8>>,
    out: Vec<Vec<u8>>,
}

struct Into(Vec<u8>);
struct Out<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Into {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Out<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let got = f(&mut packet);
        self.0.push(packet);
        got
    }
}

impl Device for Card {
    type RxToken<'a> = Into;
    type TxToken<'a> = Out<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Into, Out<'_>)> {
        Some((Into(self.into.pop_front()?), Out(&mut self.out)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Out<'_>> {
        Some(Out(&mut self.out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1_280;
        c
    }
}

const NODE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const SERVER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
const PORTS: (u16, u16) = (50_000, 4_460);

/// Does what the network server does with a client's segment: it writes the
/// ports and the checksum, and an IPv6 header before it.
fn packet(segment: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60, 0, 0, 0];
    out.extend((segment.len() as u16).to_be_bytes());
    out.extend([6, 64]);
    out.extend(NODE.octets());
    out.extend(SERVER.octets());
    let mut segment = segment.to_vec();
    let mut tcp = TcpPacket::new_unchecked(&mut segment);
    tcp.set_src_port(PORTS.0);
    tcp.set_dst_port(PORTS.1);
    tcp.fill_checksum(&IpAddress::Ipv6(NODE), &IpAddress::Ipv6(SERVER));
    out.extend(segment);
    out
}

/// The segment in smoltcp's packet, which must be the flow's.
fn segment(packet: &[u8]) -> Vec<u8> {
    let ip = Ipv6Packet::new_checked(packet).expect("smoltcp's packet");
    assert_eq!((ip.src_addr(), ip.dst_addr()), (SERVER, NODE));
    let tcp = TcpPacket::new_checked(ip.payload()).expect("smoltcp's segment");
    assert_eq!((tcp.src_port(), tcp.dst_port()), (PORTS.1, PORTS.0));
    assert!(tcp.verify_checksum(&IpAddress::Ipv6(SERVER), &IpAddress::Ipv6(NODE)));
    ip.payload().to_vec()
}

/// The client sends `ours_len` octets and ends its stream. Then smoltcp
/// sends `theirs_len` and ends its own. Each segment on the way takes one of
/// `decisions`, whose lowest three bits say what becomes of it: 0 loses it, 1
/// sends it twice, and 2 delays it by the rest of the octet, in 40s of
/// milliseconds. The rest arrives after 5 ms, and so does everything once
/// there are no more. Says how the client's side ended. After
/// [`End::Closed`], both streams have arrived whole, unless the server took
/// longer than [`GIVE_UP`].
pub fn against_smoltcp(ours_len: usize, theirs_len: usize, decisions: &[u8]) -> End {
    let ours_len = ours_len.min(MAX_SENT);
    let theirs_len = theirs_len.min(MAX_RECEIVED);
    let mut decisions = decisions.iter().copied();
    let mut card = Card::default();
    let at = |now: u64| Instant::from_micros((now / 1_000) as i64);
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = 5;
    let mut interface = Interface::new(config, &mut card, at(0));
    interface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv6(SERVER), 64))
            .expect("room");
    });
    let (mut rx, mut tx) = (vec![0; 3_000], vec![0; 6_000]);
    let mut socket = Socket::new(
        SocketBuffer::new(&mut rx[..]),
        SocketBuffer::new(&mut tx[..]),
    );
    socket.listen(PORTS.1).expect("it listens");
    let mut storage = [SocketStorage::EMPTY];
    let mut sockets = SocketSet::new(&mut storage[..]);
    let handle = sockets.add(socket);

    let mut tcp = Tcp::open(FIRST);
    let mut now = 0;
    let mut way: Vec<(u64, bool, Vec<u8>)> = Vec::new();
    let (mut wrote, mut heard, mut said, mut got) = (0, 0, 0, 0);
    let mut out = [0; MAX_SEGMENT];
    let mut buf = [0; 2_000];
    for _ in 0..5_000 {
        way.sort_by_key(|w| w.0);
        while way.first().is_some_and(|w| w.0 <= now) {
            let (_, to_server, octets) = way.remove(0);
            if to_server {
                card.into.push_back(packet(&octets));
            } else {
                let segment = segment(&octets);
                let new = tcp.receive(&segment);
                assert!(new.iter().zip(got..).all(|(b, at)| *b == theirs(at)));
                got += new.len();
                assert!(got <= theirs_len);
            }
        }
        // The server answers once it has heard all.
        interface.poll(at(now), &mut card, &mut sockets);
        let server = sockets.get_mut::<Socket<'_>>(handle);
        while server.can_recv() {
            let len = server.recv_slice(&mut buf).expect("octets");
            assert!(buf[..len].iter().zip(heard..).all(|(b, at)| *b == ours(at)));
            heard += len;
        }
        assert!(heard <= ours_len);
        if heard == ours_len && server.state() == Phase::CloseWait {
            while said < theirs_len && server.can_send() {
                let end = theirs_len.min(said + buf.len());
                let piece: Vec<u8> = (said..end).map(theirs).collect();
                said += server.send_slice(&piece).expect("room");
            }
            if said == theirs_len {
                server.close();
            }
        }
        interface.poll(at(now), &mut card, &mut sockets);

        let piece: Vec<u8> = (wrote..ours_len.min(wrote + 700)).map(ours).collect();
        if !piece.is_empty() && tcp.write(&piece).is_ok() {
            wrote += piece.len();
        }
        if wrote == ours_len && tcp.state() == State::Open {
            tcp.close();
        }
        let mut sends: Vec<_> = card.out.drain(..).map(|p| (false, p)).collect();
        while let Some(len) = tcp.poll(now, &mut out) {
            assert!(len >= HEADER && sends.len() < 100);
            sends.push((true, out[..len].to_vec()));
        }
        for (to_server, octets) in sends {
            let decision = decisions.next().unwrap_or(7);
            let late = match decision & 7 {
                0 => continue,
                2 => u64::from(decision >> 3) * 40_000_000,
                _ => 5_000_000,
            };
            if decision & 7 == 1 {
                way.push((now + late + 1_000_000, to_server, octets.clone()));
            }
            way.push((now + late, to_server, octets));
        }
        if let State::Done(end) = tcp.state() {
            match end {
                End::Closed if tcp.ended() => {
                    assert_eq!((heard, got), (ours_len, theirs_len));
                }
                // It gave up, or the server never ended.
                End::Closed | End::TimedOut => assert!(now >= GIVE_UP),
                other => panic!("{other:?} by a server that is right"),
            }
            return end;
        }
        let arrives = way.iter().map(|w| w.0).min();
        let server = interface.poll_at(at(now), &sockets);
        let server = server.map(|t| t.total_micros() as u64 * 1_000);
        let mine = tcp.due(now);
        let soon = (wrote < ours_len && tcp.room() > 0).then_some(now + 1_000_000);
        let next = [arrives, server, mine, soon].into_iter().flatten().min();
        now = next.expect("somebody waits").max(now + 1_000);
    }
    panic!("no end after 5,000 turns: {:?}", tcp.state());
}

/// `tcp-client`'s generated seeds.
pub fn tcp_seeds() -> Vec<(String, Vec<u8>)> {
    const ACK: u8 = flag::ACK;
    let accept = [0, 0, 0, flag::SYN | ACK, 0];
    let with = |steps: &[&[u8]]| [&[0][..], &accept, &steps.concat()].concat();
    let fin = ACK | flag::FIN;
    let mut much = Vec::new();
    for _ in 0..28 {
        much.push(&[0u8, 0, 250, ACK, 0][..]);
    }
    let mut out: Vec<(String, Vec<u8>)> = [
        ("nothing", vec![0]),
        ("no-answer", vec![0, 3, 151]),
        ("refused", vec![0, 0, 0, 0, flag::RST | ACK, 0]),
        ("open", with(&[])),
        ("octets", with(&[&[0, 0, 100, ACK, 0], &[0, 0, 9, ACK, 0]])),
        (
            "out-of-order",
            with(&[
                &[0, 60, 10, ACK, 0],
                &[0, 0, 10, ACK, 0],
                &[0, 200, 20, ACK, 0],
            ]),
        ),
        ("reset", with(&[&[0, 0, 0, flag::RST, 0]])),
        ("reset-inside", with(&[&[0, 9, 0, flag::RST, 0]])),
        ("syn-again", with(&[&[0, 0, 0, flag::SYN | ACK, 0]])),
        ("too-much", with(&much)),
        (
            "sends",
            with(&[
                &[4, 100],
                &[3, 10],
                &[0, 0, 0, ACK, 40],
                &[3, 10],
                &[0, 0, 0, ACK, 0],
            ]),
        ),
        ("given-up", with(&[&[4, 1], &[3, 151]])),
        (
            "closed-window",
            with(&[
                &[6, 0],
                &[0, 0, 0, ACK, 0],
                &[4, 9],
                &[3, 11],
                &[6, 9],
                &[0, 0, 0, ACK, 0],
            ]),
        ),
        (
            "closes",
            with(&[&[4, 2], &[5, 0], &[0, 0, 5, ACK, 0], &[0, 0, 0, fin, 0]]),
        ),
        ("closes-first", with(&[&[5, 0], &[3, 9]])),
        (
            "server-ends",
            with(&[&[0, 0, 5, fin, 0], &[0, 0, 5, ACK, 0]]),
        ),
        ("aborts", with(&[&[5, 1]])),
        (
            "any-numbers",
            with(&[
                &[2, 0, 0, 0, 9, 0, 0, 0, 1, ACK, 1, 0, 9],
                &[2, 0, 0, 0, 1, 0, 0, 9, 9, ACK],
            ]),
        ),
        ("smoltcp-good", vec![1, 40, 60]),
        ("smoltcp-nothing", vec![1, 0, 0]),
        ("smoltcp-silent", [&[1, 2, 2][..], &[0; 40]].concat()),
        ("smoltcp-long", vec![1, 255, 255]),
    ]
    .map(|(name, input)| (name.to_string(), input))
    .into();
    let bad = |n: usize| (n * n + 3 * n) as u8;
    for (n, start) in [3, 90, 200].into_iter().enumerate() {
        let mut input = vec![1, 60, 80];
        input.extend((start..start + 60).map(bad));
        out.push((format!("smoltcp-bad-{n}"), input));
    }
    let mut longest = with(&[]);
    longest.resize(TCP_MAX, 7);
    out.push(("max-len".into(), longest));
    out
}

/// Pieces for `tcp-client`'s dictionary: steps of a script.
pub(crate) fn tcp_pieces() -> Vec<Vec<u8>> {
    let ack = flag::ACK;
    let mut out: Vec<Vec<u8>> = [
        flag::SYN | ack,
        ack,
        ack | flag::PSH,
        ack | flag::FIN,
        flag::RST,
        flag::RST | ack,
    ]
    .iter()
    .flat_map(|f| [vec![0, 0, 0, *f, 0], vec![0, 0, 100, *f, 0]])
    .collect();
    out.extend([
        vec![3, 11],
        vec![3, 151],
        vec![4, 40],
        vec![5, 0],
        vec![5, 1],
    ]);
    out.push(vec![6, 0]);
    out
}
