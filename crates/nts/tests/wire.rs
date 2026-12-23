// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! DNS, the key establishment and NTP, case by case: what is taken, and
//! what isn't, on both sides of each limit.

mod common;

use std::net::Ipv6Addr;

use aspis_nts::dns::{self, Addresses, MAX_ADDRESSES, MAX_ALIASES, NoAddress};
use aspis_nts::ke::{
    self, Aead, BadAnswer, Host, MAX_COOKIE, MAX_COOKIES, REQUEST, Reader, Way, record,
};
use aspis_nts::name::{Name, reaches};
use aspis_nts::ntp::{self, Fresh, Keys, Kiss, NotUsed, Unfit, since_1970};
use aspis_time::Date;
use common::*;

const NAME: &str = "time.example.test";

fn name(name: &str) -> Name {
    Name::new(name.as_bytes()).unwrap()
}

fn address(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)
}

fn read(message: &[u8]) -> Result<Vec<Ipv6Addr>, NoAddress> {
    dns::answer(7, &name(NAME), message).map(|a| a.as_slice().to_vec())
}

#[test]
fn names() {
    assert_eq!(name("Time.Example.TEST.").as_str(), NAME);
    for bad in [
        "",
        ".",
        "a",
        "a..b",
        "a.b..",
        "::1",
        "a b.c",
        "-a.b",
        "192.0.2.1",
    ] {
        assert_eq!(Name::new(bad.as_bytes()), None, "{bad}");
    }
    assert_eq!(Name::new(b"\xff.test"), None);
    let long = [["a"; 125].join("."), "abc".into()].join(".");
    assert_eq!(long.len(), 253);
    assert!(Name::new(long.as_bytes()).is_some());
    assert_eq!(Name::new(format!("{long}d").as_bytes()), None);
}

#[test]
fn addresses_that_are_asked() {
    for good in [
        "2000::",
        "3fff:ffff::1",
        "2001:db8::1",
        "64:ff9b::192.0.2.1",
    ] {
        assert!(reaches(&good.parse().unwrap()), "{good}");
    }
    for bad in [
        "::",
        "::1",
        "fe80::1",
        "fd00::1",
        "ff02::1",
        "1fff::1",
        "4000::",
        "::ffff:192.0.2.1",
        "64:ff9b:1::1",
        "64:ff9b::1:0:1",
    ] {
        assert!(!reaches(&bad.parse().unwrap()), "{bad}");
    }
}

#[test]
fn a_question_for_addresses() {
    let mut out = [0; dns::MAX_QUESTION];
    let len = dns::question(0x1234, &name("a.test"), &mut out);
    let want = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x1c\x00\x01";
    assert_eq!(out[..len], want[..]);
    let long = [["a"; 125].join("."), "abc".into()].join(".");
    let len = dns::question(0, &name(&long), &mut out);
    assert_eq!(len, dns::MAX_QUESTION);
    assert_eq!(out[len - 4..], [0, 28, 0, 1]);
}

#[test]
fn an_answer_with_addresses() {
    let two = [address(1), address(2)];
    assert_eq!(read(&dns_addresses(7, NAME, &two)), Ok(two.to_vec()));
    // In other letters, as some clients ask.
    let message = dns_addresses(7, "tIMe.exAMPle.TEST", &two);
    assert_eq!(read(&message), Ok(two.to_vec()));
    // The same twice, and one that isn't asked.
    let link: Ipv6Addr = "fe80::1".parse().unwrap();
    let message = dns_addresses(7, NAME, &[link, address(1), address(1)]);
    assert_eq!(read(&message), Ok(vec![address(1)]));
    let message = dns_addresses(7, NAME, &[link]);
    assert_eq!(read(&message), Err(NoAddress::None));
    assert_eq!(read(&dns_addresses(7, NAME, &[])), Err(NoAddress::None));
    let many: Vec<_> = (0..16).map(address).collect();
    let message = dns_addresses(7, NAME, &many);
    assert_eq!(message.len(), 12 + 23 + 16 * 28);
    assert_eq!(read(&message), Ok(many));
    assert_eq!(MAX_ADDRESSES, 16);
    assert_eq!(Addresses::one(link), Addresses::NONE);
}

#[test]
fn an_answer_to_something_else() {
    let good = dns_addresses(7, NAME, &[address(1)]);
    let with = |at: usize, octet: u8| {
        let mut message = good.clone();
        message[at] = octet;
        message
    };
    let mut long = good.clone();
    long.resize(513, 0);
    for bad in [
        vec![],
        good[..11].to_vec(),
        good[..20].to_vec(),
        good[..12 + 19 + 3].to_vec(),
        with(1, 8),
        // A question, another kind of question, and two questions.
        with(2, 1),
        with(2, 0x89),
        with(5, 2),
        // Another name, type and class.
        with(13, b'x'),
        with(12 + 19 + 1, 1),
        with(12 + 19 + 3, 3),
        long.clone(),
    ] {
        assert_eq!(read(&bad), Err(NoAddress::NotOurs), "{bad:?}");
    }
    long.truncate(512);
    assert_eq!(read(&long), Ok(vec![address(1)]), "what follows isn't read");
    assert_eq!(read(&with(3, 0x83)), Err(NoAddress::Refused(3)));
    // Cut in the middle of a record: that is malformed, unless it says so.
    let mut cut = dns_addresses(7, NAME, &[address(1), address(2)]);
    cut.truncate(cut.len() - 1);
    assert_eq!(read(&cut), Err(NoAddress::Malformed));
    cut[2] |= 2;
    assert_eq!(read(&cut), Ok(vec![address(1)]));
}

#[test]
fn aliases() {
    // Each points to the next, in the wrong order, so each needs a pass.
    let chain = |n: usize| {
        let named = |i: usize| match i {
            0 => labels(NAME),
            i => labels(&format!("a{i}.test")),
        };
        let mut records = vec![dns_record(&named(n), 28, &address(5).octets())];
        records.extend(
            (0..n)
                .rev()
                .map(|i| dns_record(&named(i), 5, &named(i + 1))),
        );
        dns_answer(7, 0x8180, NAME, &records)
    };
    for n in 0..=MAX_ALIASES {
        assert_eq!(read(&chain(n)), Ok(vec![address(5)]), "{n}");
    }
    assert_eq!(read(&chain(MAX_ALIASES + 1)), Err(NoAddress::None));
    // One that points to itself.
    let own = dns_record(&[0xc0, 12], 5, &[0xc0, 12]);
    let message = dns_answer(7, 0x8180, NAME, &[own]);
    assert_eq!(read(&message), Err(NoAddress::None));
    // Addresses of somebody else.
    let other = dns_record(&labels("b.test"), 28, &address(1).octets());
    let message = dns_answer(7, 0x8180, NAME, &[other]);
    assert_eq!(read(&message), Err(NoAddress::None));
    // More data than the name has, and an address that is too short.
    let more = dns_record(&[0xc0, 12], 5, &[1, b'a', 0, 0]);
    let short = dns_record(&[0xc0, 12], 28, &[0x20; 15]);
    for bad in [more, short] {
        let message = dns_answer(7, 0x8180, NAME, &[bad]);
        assert_eq!(read(&message), Err(NoAddress::Malformed));
    }
}

#[test]
fn names_that_point() {
    // The first record begins here.
    let first = 12 + 19 + 4;
    let bad = |owner: &[u8]| {
        let record = dns_record(owner, 28, &address(1).octets());
        read(&dns_answer(7, 0x8180, NAME, &[record]))
    };
    // To itself, forward, into itself after a label, and out of the message.
    assert_eq!(bad(&[0xc0, first]), Err(NoAddress::Malformed));
    assert_eq!(bad(&[0xc0, first + 2]), Err(NoAddress::Malformed));
    assert_eq!(bad(&[1, b'a', 0xc0, first]), Err(NoAddress::Malformed));
    assert_eq!(bad(&[0xff, 0xff]), Err(NoAddress::Malformed));
    // The two kinds of labels that nobody uses.
    assert_eq!(bad(&[0x40, 0]), Err(NoAddress::Malformed));
    assert_eq!(bad(&[0x80, 0]), Err(NoAddress::Malformed));
    // A label, and the rest of the question's name.
    let record = dns_record(b"\x04time\xc0\x11", 28, &address(1).octets());
    let message = dns_answer(7, 0x8180, NAME, &[record]);
    assert_eq!(read(&message), Ok(vec![address(1)]));
    // A name of 256 octets, put together from pieces.
    let label = [&[63][..], &[b'a'; 63]].concat();
    let long = [&label[..], &label, &label, &label, &[0]].concat();
    assert_eq!(long.len(), 257);
    assert_eq!(bad(&long), Err(NoAddress::Malformed));
}

fn keys(answer: &[u8]) -> Result<Option<ke::Answer>, BadAnswer> {
    let whole = Reader::new().push(answer);
    // Octet by octet it is the same.
    let mut reader = Reader::new();
    let mut slow = Ok(None);
    for octet in answer {
        slow = reader.push(&[*octet]);
        if slow != Ok(None) {
            break;
        }
    }
    assert_eq!(slow, whole);
    whole
}

#[test]
fn the_request_for_keys() {
    let mut want = ke_record(0x8001, &[0, 0]);
    want.extend(ke_record(0x8004, &[0, 17, 0, 15]));
    want.extend(ke_record(0x8000, &[]));
    assert_eq!(REQUEST[..], want[..]);
    assert_eq!(ke::context(Aead::Siv256, Way::Out), [0, 0, 0, 15, 0]);
    assert_eq!(ke::context(Aead::Siv512, Way::Back), [0, 0, 0, 17, 1]);
}

#[test]
fn an_answer_with_keys() {
    let cookies: Vec<_> = (0..8).map(|n| pattern(100, n)).collect();
    let got = keys(&ke_answer(Aead::Siv256, &cookies, &[]));
    let mut want = ke::Answer {
        aead: Aead::Siv256,
        cookies: cookies.clone(),
        server: None,
        port: 123,
    };
    assert_eq!(got, Ok(Some(want.clone())));
    // With all that may be there, something unknown, and octets after it.
    let more = [
        ke_record(record::SERVER, b"NTP.Example.test."),
        ke_record(record::PORT, &[0x12, 0x34]),
        ke_record(0x4000, b"unknown"),
    ];
    let mut answer = ke_answer(Aead::Siv512, &cookies, &more);
    answer.extend([1, 2, 3]);
    want.aead = Aead::Siv512;
    want.server = Some(Host::Name(name("ntp.example.test")));
    want.port = 0x1234;
    assert_eq!(keys(&answer), Ok(Some(want)));
    // Nine cookies, an empty one, and those of the longest and more.
    let mut many = vec![vec![], vec![1; MAX_COOKIE + 1], vec![1; MAX_COOKIE]];
    many.extend(cookies);
    let got = keys(&ke_answer(Aead::Siv256, &many, &[])).unwrap().unwrap();
    assert_eq!(got.cookies.len(), MAX_COOKIES);
    assert_eq!(got.cookies, many[2..10]);
    // Not whole yet.
    let answer = ke_answer(Aead::Siv256, &many, &[]);
    assert_eq!(keys(&answer[..answer.len() - 1]), Ok(None));
}

#[test]
fn an_answer_without_keys() {
    let cookie = || ke_record(record::COOKIE, &[1; 64]);
    let protocol = || ke_record(0x8001, &[0, 0]);
    let cipher = || ke_record(4, &[0, 15]);
    let end = || ke_record(0x8000, &[]);
    let with = |one: Vec<u8>| [protocol(), cipher(), cookie(), one, end()].concat();
    let server = |s: &str| with(ke_record(record::SERVER, s.as_bytes()));
    for (answer, why) in [
        (with(ke_record(0x8002, &[0, 1])), BadAnswer::Error(1)),
        (with(ke_record(0x8002, &[0])), BadAnswer::Malformed),
        (with(ke_record(0x8003, &[1, 0])), BadAnswer::Warning(256)),
        (with(ke_record(0xc123, &[])), BadAnswer::Critical(0x4123)),
        (with(protocol()), BadAnswer::Malformed),
        (with(cipher()), BadAnswer::Malformed),
        (with(ke_record(7, &[0])), BadAnswer::Malformed),
        (with(ke_record(7, &[0, 0])), BadAnswer::Malformed),
        (with(ke_record(7, &[0, 1]).repeat(2)), BadAnswer::Malformed),
        (with(ke_record(6, b"a.b").repeat(2)), BadAnswer::Malformed),
        (with(ke_record(0, &[])), BadAnswer::Malformed),
        (with(ke_record(0x8000, &[0])), BadAnswer::Malformed),
        (server("192.0.2.1"), BadAnswer::BadServer),
        (server("fe80::1"), BadAnswer::BadServer),
        (server("2001:db8::1%en0"), BadAnswer::BadServer),
        (server(""), BadAnswer::BadServer),
        ([cipher(), cookie(), end()].concat(), BadAnswer::Malformed),
        ([protocol(), cookie(), end()].concat(), BadAnswer::Malformed),
        ([protocol(), cipher(), end()].concat(), BadAnswer::NoCookie),
        // Nothing in common, more than was offered, and another protocol.
        (ke_record(0x8001, &[]), BadAnswer::NoProtocol),
        (ke_record(0x8001, &[0, 0, 0x80, 1]), BadAnswer::Malformed),
        (ke_record(0x8001, &[0x80, 1]), BadAnswer::Malformed),
        (ke_record(1, &[0, 0]), BadAnswer::Malformed),
        (ke_record(4, &[]), BadAnswer::NoCipher),
        (ke_record(4, &[0, 15, 0, 17]), BadAnswer::Malformed),
        // AES-128-GCM-SIV, which one real server names though it wasn't
        // offered.
        (ke_record(4, &[0, 30]), BadAnswer::NoCipher),
    ] {
        assert_eq!(keys(&answer), Err(why), "{answer:?}");
    }
    let got = keys(&server("2001:db8::9")).unwrap().unwrap();
    assert_eq!(got.server, Some(Host::Address(address(9))));
}

#[test]
fn an_answer_that_is_too_long() {
    // A record that would end past the limit is refused at its head.
    let head = [0x40, 0, 0x40, 0];
    assert_eq!(keys(&head), Err(BadAnswer::TooLong));
    let fits = [0x40, 0, 0x3f, 0xfc];
    assert_eq!(keys(&fits), Ok(None));
    // Many short ones.
    let many = ke_record(0x4000, &[]).repeat(ke::MAX_ANSWER / 4);
    assert_eq!(Reader::new().push(&many), Ok(None));
    let more = [&many[..], &[0]].concat();
    assert_eq!(Reader::new().push(&more), Err(BadAnswer::TooLong));
    // An end within the limit counts, whatever follows.
    let good = ke_answer(Aead::Siv256, &[vec![1; 64]], &[]);
    let more = [&good[..], &many].concat();
    assert!(matches!(Reader::new().push(&more), Ok(Some(_))));
}

/// One question, with all that belongs to it.
struct Case {
    aead: Aead,
    back: Vec<u8>,
    keys: Keys,
    fresh: Fresh,
    header: Header,
}

impl Case {
    fn new(aead: Aead) -> Case {
        let (out, back) = (pattern(64, 1), pattern(64, 2));
        let random = pattern(ntp::FRESH, 3);
        let fresh = Fresh::new(random[..].try_into().unwrap());
        Case {
            aead,
            keys: Keys::new(aead, &out, &back).unwrap(),
            back,
            header: Header {
                first: 0x24,
                stratum: 1,
                delay: 0x100,
                dispersion: 0x200,
                source: *b"GPS\0",
                origin: fresh.transmit,
                transmit: ntp_time(1_800_000_000_500_000_000),
            },
            fresh,
        }
    }

    fn read(&self, packet: &[u8]) -> Result<ntp::Told, NotUsed> {
        ntp::answer(&self.keys, &self.fresh, packet)
    }

    fn answer(&self) -> Vec<u8> {
        ntp_answer(self.aead, &self.back, &self.header, &self.fresh.unique)
    }

    fn told(&self) -> Result<ntp::Told, NotUsed> {
        self.read(&self.answer())
    }
}

#[test]
fn a_question_for_the_time() {
    for aead in [Aead::Siv256, Aead::Siv512] {
        let case = Case::new(aead);
        for len in [1, 11, 12, 13, 100, MAX_COOKIE] {
            let cookie = pattern(len, 5);
            let mut out = [0; ntp::MAX_QUESTION];
            let n = ntp::question(&case.keys, &cookie, &case.fresh, &mut out).unwrap();
            assert_eq!(n, 48 + 36 + 4 + len.next_multiple_of(4).max(12) + 40);
            let asked = Asked::read(&out[..n]);
            assert_eq!(asked.unique, case.fresh.unique);
            assert_eq!(asked.transmit, case.fresh.transmit);
            assert_eq!(asked.cookie[..len], cookie);
            assert!(asked.cookie[len..].iter().all(|b| *b == 0));
            assert!(asked.authentic(aead, &pattern(64, 1), &out[..n]));
        }
        let mut out = [0; ntp::MAX_QUESTION];
        let long = [1; MAX_COOKIE + 1];
        assert_eq!(
            ntp::question(&case.keys, &long, &case.fresh, &mut out),
            None
        );
        assert!(Keys::new(aead, &[0; 31], &[0; 64]).is_none());
    }
}

#[test]
fn an_answer_with_the_time() {
    for aead in [Aead::Siv256, Aead::Siv512] {
        let case = Case::new(aead);
        let told = case.told().unwrap();
        assert_eq!(told.transmit, case.header.transmit);
        // (0x100 / 2 + 0x200) / 65,536 of a second, rounded up.
        assert_eq!(told.distance, 9_765_625);
        // What follows the tag isn't read, whatever it is.
        let mut packet = case.answer();
        packet.extend([0xff; 3]);
        assert_eq!(case.read(&packet), Ok(told));
        // Something unknown under the tag.
        let mut packet = case.header.octets();
        packet.extend(ntp_field(0x7777, &[1; 4]));
        packet.extend(ntp_field(ntp::field::UNIQUE, &case.fresh.unique));
        let tag = tag_field(aead, &case.back, &[5], &packet, &[]);
        packet.extend(tag);
        assert_eq!(case.read(&packet), Ok(told));
    }
}

/// Kisses of death: the two that end the asking, the one that slows it, and
/// others that mean nothing more than a clock that isn't set.
#[test]
fn a_kiss_of_death() {
    let told = |first, stratum, source, transmit| {
        let mut case = Case::new(Aead::Siv512);
        (case.header.first, case.header.stratum) = (first, stratum);
        (case.header.source, case.header.transmit) = (source, transmit);
        case.told()
    };
    // Servers set neither the leap indicator nor the time in one alike.
    for (first, transmit) in [(0x24, 5 << 32), (0xe4, 0), (0xe4, 5 << 32), (0x24, 0)] {
        for (source, kiss) in [
            (*b"DENY", Kiss::Deny),
            (*b"RSTR", Kiss::Deny),
            (*b"RATE", Kiss::Rate),
        ] {
            let want = Err(NotUsed::Unfit(Unfit::Kiss(kiss)));
            assert_eq!(told(first, 0, source, transmit), want);
            // With a stratum it is a source's name.
            assert_ne!(told(first, 1, source, transmit), want);
        }
    }
    let stratum = Err(NotUsed::Unfit(Unfit::Stratum(0)));
    for source in [*b"STEP", *b"XRAT", *b"deny", *b"NTSN", [0; 4]] {
        assert_eq!(told(0x24, 0, source, 5 << 32), stratum);
        let not_set = Err(NotUsed::Unfit(Unfit::NotSet));
        assert_eq!(told(0xe4, 0, source, 5 << 32), not_set);
    }
    // Without the server's tag it is nobody's.
    let mut case = Case::new(Aead::Siv256);
    (case.header.stratum, case.header.source) = (0, *b"DENY");
    let mut packet = case.answer();
    *packet.last_mut().unwrap() ^= 1;
    assert_eq!(case.read(&packet), Err(NotUsed::NotOurs));
    case.back[0] ^= 1;
    assert_eq!(case.told(), Err(NotUsed::NotOurs));
}

#[test]
fn an_answer_that_shows_nothing() {
    let case = Case::new(Aead::Siv256);
    let good = case.answer();
    // Every octet counts: the header, our random octets, and the tag. The
    // padding doesn't, and there is none here.
    for at in 0..good.len() {
        let mut packet = good.clone();
        packet[at] ^= 1;
        assert_eq!(case.read(&packet), Err(NotUsed::NotOurs), "octet {at}");
        assert_eq!(case.read(&good[..at]), Err(NotUsed::NotOurs), "{at} octets");
    }
    let mut unique = case.header.octets();
    unique.extend(ntp_field(ntp::field::UNIQUE, &case.fresh.unique));
    // No tag; the tag of the other way; our octets after the tag; twice.
    assert_eq!(case.read(&unique), Err(NotUsed::NotOurs));
    let tag = |key: &[u8], over: &[u8]| tag_field(case.aead, key, &[1; 16], over, &[]);
    let other = [&unique[..], &tag(&pattern(64, 1), &unique)].concat();
    assert_eq!(case.read(&other), Err(NotUsed::NotOurs));
    let header = case.header.octets();
    let late = [&header[..], &tag(&case.back, &header), &unique[48..]].concat();
    assert_eq!(case.read(&late), Err(NotUsed::NotOurs));
    let twice = [&unique[..], &unique[48..]].concat();
    let twice = [&twice[..], &tag(&case.back, &twice)].concat();
    assert_eq!(case.read(&twice), Err(NotUsed::NotOurs));
    // An empty nonce, a field of no octets, one that isn't whole words.
    let mut empty = unique.clone();
    empty.extend(ntp_field(
        ntp::field::TAG,
        &[&[0, 0, 0, 16][..], &[0; 16]].concat(),
    ));
    assert_eq!(case.read(&empty), Err(NotUsed::NotOurs));
    for len in [0, 3, 5, 0xffff] {
        let mut bad = unique.clone();
        bad.extend([0x77, 0x77]);
        bad.extend(u16::to_be_bytes(len));
        bad.extend([0; 8]);
        assert_eq!(case.read(&bad), Err(NotUsed::NotOurs), "{len}");
    }
    // Longer than any packet that comes.
    let mut long = good.clone();
    long.resize(ntp::MAX_ANSWER, 0);
    assert!(case.read(&long).is_ok());
    long.push(0);
    assert_eq!(case.read(&long), Err(NotUsed::NotOurs));
}

#[test]
fn an_answer_that_is_no_good() {
    let mut case = Case::new(Aead::Siv512);
    let good = case.header;
    let mut with = |change: &dyn Fn(&mut Header)| {
        case.header = good;
        change(&mut case.header);
        case.told().map(|t| t.distance)
    };
    let unfit = |u| Err(NotUsed::Unfit(u));
    assert_eq!(with(&|h| h.first = 0xe4), unfit(Unfit::NotSet));
    assert_eq!(with(&|h| h.transmit = 0), unfit(Unfit::NotSet));
    assert_eq!(with(&|h| h.stratum = 0), unfit(Unfit::Stratum(0)));
    assert_eq!(with(&|h| h.stratum = 16), unfit(Unfit::Stratum(16)));
    assert!(with(&|h| h.stratum = 15).is_ok());
    // The two warnings of a leap second are no failure.
    assert!(with(&|h| h.first = 0x64).is_ok());
    assert!(with(&|h| h.first = 0xa4).is_ok());
    // Version 3, and a client's packet.
    assert_eq!(with(&|h| h.first = 0x1c), Err(NotUsed::NotOurs));
    assert_eq!(with(&|h| h.first = 0x23), Err(NotUsed::NotOurs));
    // A quarter of a second, in both ways, and a bit more.
    let far =
        |delay, dispersion| move |h: &mut Header| (h.delay, h.dispersion) = (delay, dispersion);
    assert_eq!(with(&far(0x8000, 0)), Ok(250_000_000));
    assert_eq!(with(&far(0, 0x4000)), Ok(250_000_000));
    assert_eq!(with(&far(0x4000, 0x2000)), Ok(250_000_000));
    assert_eq!(with(&far(0x8001, 0)), unfit(Unfit::Far));
    assert_eq!(with(&far(0, 0x4001)), unfit(Unfit::Far));
    assert_eq!(with(&far(u32::MAX, u32::MAX)), unfit(Unfit::Far));
}

#[test]
fn seconds_that_start_again_in_2036() {
    let build = |s: i64| Date::new(s, 0).unwrap();
    let second = 1_000_000_000i128;
    // 7 February 2036, 06:28:16 UTC, is the 2^32nd second of NTP's count.
    let wrap = 2_085_978_496i64;
    let at = |s: i64, b: i64| since_1970(ntp_time(i128::from(s) * second), build(b)) / second;
    // An image of 2026 reads times on both sides of it, as one of 2035 and
    // one of 2040 do.
    for b in [1_797_897_600, wrap - 1, wrap, wrap + 100_000_000] {
        for s in [b - 86_400, b, wrap + 100_000_001, b + (1 << 32) - 86_401] {
            assert_eq!(at(s, b), s.into(), "image {b}, time {s}");
        }
        // The first that is too old is taken for one 136 years later.
        assert_eq!(at(b - 86_401, b), i128::from(b) - 86_401 + (1 << 32));
    }
    let b = 1_797_897_600;
    assert_eq!(at(wrap - 1, b), i128::from(wrap) - 1);
    assert_eq!(at(wrap, b), wrap.into());
    // The parts of a second.
    assert_eq!(
        since_1970(0x8000_0000, build(b)),
        i128::from(wrap) * second + second / 2
    );
}
