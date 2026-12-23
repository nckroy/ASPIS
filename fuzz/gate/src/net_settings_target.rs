// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C75's target `net-settings` (ADR 0068, rules 1, 4 and 5): what an operator
//! sets for a node's network, such as `address=[2001:db8::7]/64`.
//!
//! A kernel argument can give a setting, so its text comes from outside. The
//! input is one variable of an environment: a name, `=` and a value. With no
//! `=` it is a name whose value is empty.
//!
//! **There are two oracles.** `grammars/net-settings.abnf` says whether a
//! variable is written well, by the reference matcher. A second reader,
//! `second`, says what it means, or which of the parser's two reasons
//! refuses it. It is written from RFC 4291 and the grammar's comments, reads
//! an address by itself, and calls nothing of `crates/net`'s nor `core::net`'s
//! parser. What is taken is also written again, and must read back the same.

use std::net::Ipv6Addr;

use aspis_net::{
    addresses::DNS_SERVERS,
    settings::{Setting, SettingError},
};

use crate::{KIB, oracle, seeds};

/// The longest input: the longest variable that is written well is `dns`
/// with three addresses, with 147 octets, and 1 KiB more.
pub const SETTINGS_MAX: usize = 147 + KIB;

kinds! {
    /// What an input can be besides a setting that is taken or refused.
    pub const SETTINGS_KINDS = [
        "name-not-text",
        "somebody-elses",
        "ipv4-tail",
        "gap",
        "link-of-two",
    ];
    fn taken(setting: &Setting) {
        Setting::Address { .. } => "address",
        Setting::Gateway(_) => "gateway",
        Setting::Dns(_) => "dns",
        Setting::Peer { .. } => "peer",
    }
    fn refused(why: SettingError) {
        SettingError::Form => "form",
        SettingError::Address => "wrong-address",
    }
}

/// A setting in plain numbers: which it is, its address, its prefix's length
/// or its port, its prefix's address, the other node's authority, and the
/// name servers in their order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Plain {
    which: u8,
    ip: [u8; 16],
    number: u16,
    prefix: [u8; 16],
    authority: [u8; 16],
    names: [Option<[u8; 16]>; DNS_SERVERS],
}

const NONE: [u8; 16] = [0; 16];

/// What the parser's setting says.
fn plain(setting: &Setting) -> Plain {
    let one = |which, ip: &Ipv6Addr| Plain {
        which,
        ip: ip.octets(),
        number: 0,
        prefix: NONE,
        authority: NONE,
        names: [None; DNS_SERVERS],
    };
    match setting {
        Setting::Address { ip, prefix } => Plain {
            number: prefix.length().into(),
            prefix: prefix.address().octets(),
            ..one(0, ip)
        },
        Setting::Gateway(ip) => one(1, ip),
        Setting::Dns(names) => Plain {
            names: names.map(|name| name.map(|ip| ip.octets())),
            ..one(3, &Ipv6Addr::UNSPECIFIED)
        },
        Setting::Peer {
            authority,
            location,
        } => Plain {
            number: location.port(),
            authority: authority.octets(),
            ..one(2, location.ip())
        },
    }
}

/// The variable's name and its value.
fn split(input: &[u8]) -> (&[u8], &[u8]) {
    match input.iter().position(|b| *b == b'=') {
        Some(at) => (&input[..at], &input[at + 1..]),
        None => (input, b""),
    }
}

/// A number with no leading zero, from 1 to `most`.
fn number(text: &[u8], most: u32) -> Option<u16> {
    let digits = !text.is_empty() && text.len() <= 5 && text.iter().all(u8::is_ascii_digit);
    if !digits || text[0] == b'0' {
        return None;
    }
    let n = text.iter().fold(0, |n, b| n * 10 + u32::from(b - b'0'));
    u16::try_from(n).ok().filter(|_| n <= most)
}

/// 1 to 4 hexadecimal digits.
fn group(text: &[u8]) -> Option<[u8; 2]> {
    if !(1..=4).contains(&text.len()) {
        return None;
    }
    let mut n = 0u16;
    for b in text {
        n = n << 4 | char::from(*b).to_digit(16)? as u16;
    }
    Some(n.to_be_bytes())
}

/// Groups with a colon between each two, the last of which can be an IPv4
/// address if `last`.
fn groups(text: &[u8], last: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if text.is_empty() {
        return Some(out);
    }
    let parts: Vec<&[u8]> = text.split(|b| *b == b':').collect();
    for (i, part) in parts.iter().enumerate() {
        if last && i + 1 == parts.len() && part.contains(&b'.') {
            let four: Vec<&[u8]> = part.split(|b| *b == b'.').collect();
            if four.len() != 4 {
                return None;
            }
            for octet in four {
                let zero = octet == b"0";
                let n = if zero { 0 } else { number(octet, 255)? };
                out.push(u8::try_from(n).ok()?);
            }
        } else {
            out.extend(group(part)?);
        }
    }
    Some(out)
}

/// An address as RFC 4291, section 2.2 writes it.
fn address(text: &[u8]) -> Option<[u8; 16]> {
    let gap = text.windows(2).position(|w| w == b"::");
    let octets = match gap {
        None => groups(text, true)?,
        Some(at) => {
            let mut left = groups(&text[..at], false)?;
            let right = groups(&text[at + 2..], true)?;
            // The gap stands for one group at least.
            let zeros = 16usize.checked_sub(left.len() + right.len())?;
            if zeros < 2 {
                return None;
            }
            left.resize(left.len() + zeros, 0);
            left.extend(right);
            left
        }
    };
    octets.try_into().ok()
}

/// What is between the brackets, and what follows them.
fn bracketed(text: &[u8]) -> Option<([u8; 16], &[u8])> {
    let text = text.strip_prefix(b"[")?;
    let end = text.iter().position(|b| *b == b']')?;
    Some((address(&text[..end])?, &text[end + 1..]))
}

/// Whether a node can have the address: not a group, `::`, `::1` or an IPv4
/// address in IPv6's form (RFC 4291, sections 2.5 to 2.7).
fn a_nodes(ip: &[u8; 16]) -> bool {
    let low = u128::from_be_bytes(*ip);
    ip[0] != 0xff && low > 1 && low >> 32 != 0xffff
}

/// An authority: a UUID of version 8, in lower case.
fn authority(text: &[u8]) -> Option<[u8; 16]> {
    let lower = |b: &u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let right = text.len() == 36
        && text.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            14 => *b == b'8',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => lower(b),
        });
    if !right {
        return None;
    }
    let digits: Vec<u8> = text.iter().filter(|b| **b != b'-').copied().collect();
    let octets: Option<Vec<u8>> = digits
        .chunks(2)
        .map(|two| group(two).map(|[_, low]| low))
        .collect();
    octets?.try_into().ok()
}

/// The second reader. None if the name is somebody else's.
fn second(name: &[u8], value: &[u8]) -> Option<Result<Plain, SettingError>> {
    let one = |which, ip| Plain {
        which,
        ip,
        number: 0,
        prefix: NONE,
        authority: NONE,
        names: [None; DNS_SERVERS],
    };
    let read = match name {
        b"address" => bracketed(value).and_then(|(ip, rest)| {
            let length = number(rest.strip_prefix(b"/")?, 128)?;
            let bits = u128::from_be_bytes(ip);
            let rest = 128 - u32::from(length);
            let prefix = bits >> rest << rest;
            let ours = ip[0] == 0xfe && ip[1] & 0xc0 == 0x80;
            let good = a_nodes(&ip) && !ours && (length > 126 || prefix != bits);
            let said = Plain {
                number: length,
                prefix: prefix.to_be_bytes(),
                ..one(0, ip)
            };
            Some((said, good))
        }),
        b"gateway" => bracketed(value)
            .filter(|(_, rest)| rest.is_empty())
            .map(|(ip, _)| (one(1, ip), a_nodes(&ip))),
        // One to three, the first one first.
        b"dns" => {
            let all: Option<Vec<[u8; 16]>> = value
                .split(|b| *b == b',')
                .map(|one| bracketed(one).filter(|(_, rest)| rest.is_empty()))
                .map(|one| one.map(|(ip, _)| ip))
                .collect();
            all.filter(|all| all.len() <= 3).map(|all| {
                let mut said = one(3, NONE);
                for (name, ip) in said.names.iter_mut().zip(&all) {
                    *name = Some(*ip);
                }
                (said, all.iter().all(a_nodes))
            })
        }
        _ => {
            let peer = number(name.strip_prefix(b"peer-")?, 64);
            peer.and_then(|_| {
                let at = value.iter().position(|b| *b == b'@')?;
                let authority = authority(&value[..at])?;
                let (ip, rest) = bracketed(&value[at + 1..])?;
                let said = Plain {
                    number: number(rest.strip_prefix(b":")?, 65_535)?,
                    authority,
                    ..one(2, ip)
                };
                Some((said, a_nodes(&ip)))
            })
        }
    };
    Some(match read {
        None => Err(SettingError::Form),
        Some((_, false)) => Err(SettingError::Address),
        Some((said, true)) => Ok(said),
    })
}

/// A setting in the form that the grammar's examples have.
fn write(setting: &Setting) -> (String, String) {
    match setting {
        Setting::Address { ip, prefix } => {
            ("address".into(), format!("[{ip}]/{}", prefix.length()))
        }
        Setting::Gateway(ip) => ("gateway".into(), format!("[{ip}]")),
        Setting::Dns(names) => {
            let names = names.iter().flatten().map(|ip| format!("[{ip}]"));
            ("dns".into(), names.collect::<Vec<_>>().join(","))
        }
        Setting::Peer {
            authority,
            location,
        } => (
            "peer-1".into(),
            format!("{authority}@[{}]:{}", location.ip(), location.port()),
        ),
    }
}

/// `net-settings`.
pub fn settings(input: &[u8]) {
    settings_kinds(input);
}

/// The kinds an input reaches in `net-settings`.
pub fn settings_kinds(input: &[u8]) -> Vec<&'static str> {
    let (name, value) = split(input);
    let Ok(text) = str::from_utf8(name) else {
        // An environment's names are text, so the parser never sees this.
        return vec!["name-not-text"];
    };
    judge_settings(input, Setting::parse(text, value))
}

/// Holds what the parser says of a variable, `got`, to the grammar and to
/// the second reader, and gives the kinds that it reaches.
/// `tests/oracles.rs` gives it wrong answers too.
pub fn judge_settings(
    input: &[u8],
    got: Option<Result<Setting, SettingError>>,
) -> Vec<&'static str> {
    let (name, value) = split(input);
    let formed = matches!(got, Some(Ok(_) | Err(SettingError::Address)));
    assert_eq!(
        formed,
        oracle::grammar_accepts("net-settings", "net-setting", input),
        "the parser and the grammar differ"
    );
    let said = got.map(|got| got.map(|setting| plain(&setting)));
    assert_eq!(said, second(name, value), "the two readers differ");
    let setting = match got {
        None => return vec!["somebody-elses"],
        Some(Err(why)) => return vec![refused(why)],
        Some(Ok(setting)) => setting,
    };
    let (name, text) = write(&setting);
    assert_eq!(
        Setting::parse(&name, text.as_bytes()),
        Some(Ok(setting)),
        "{name}={text}"
    );
    let two = matches!(&setting, Setting::Address { ip, prefix } if prefix.address() == ip);
    let has = [
        (value.contains(&b'.'), "ipv4-tail"),
        (value.windows(2).any(|w| w == b"::"), "gap"),
        (two, "link-of-two"),
    ];
    let mut kinds = vec![taken(&setting)];
    kinds.extend(has.into_iter().filter_map(|(is, kind)| is.then_some(kind)));
    kinds
}

/// `net-settings`' generated seeds: every vector line of
/// `grammars/net-settings.vectors`, an address's as a gateway's, names that
/// are somebody else's or no text, and the longest variable and input.
pub fn settings_seeds() -> Vec<(String, Vec<u8>)> {
    let grammar = crate::repo::GRAMMARS
        .iter()
        .find(|g| g.name == "net-settings")
        .expect("the grammar");
    let mut out: Vec<(String, Vec<u8>)> = seeds::vector_lines(grammar)
        .into_iter()
        .map(|v| {
            let octets = match v.rule.as_str() {
                "ipv6-address" => [b"gateway=[", &v.octets[..], b"]"].concat(),
                _ => v.octets,
            };
            (format!("net-settings-vectors-{}", v.line), octets)
        })
        .collect();
    let mut add = |name: &str, octets: &[u8]| out.push((name.into(), octets.to_vec()));
    add("no-value", b"address");
    add("somebody-elses", b"log=debug");
    add("name-not-text", b"\xff=[fe80::1]");
    add("value-not-text", b"gateway=[fe80::1\xff]");
    let node = "5c146b14-3c52-8afd-938a-375d0df1fbf6";
    let ip = "2001:0db8:0001:0002:0003:0004:255.255.255.255";
    add(
        "longest-peer",
        format!("peer-64={node}@[{ip}]:65535").as_bytes(),
    );
    add("longest", format!("dns=[{ip}],[{ip}],[{ip}]").as_bytes());
    add("four-names", b"dns=[fe80::1],[fe80::2],[fe80::3],[fe80::4]");
    add("long-peer", &[&b"peer-"[..], &[b'1'; 1000]].concat());
    add("longest-input", &[b'['; SETTINGS_MAX]);
    out
}
