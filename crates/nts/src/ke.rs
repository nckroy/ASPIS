// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key establishment of Network Time Security (NTS-KE, RFC 8915,
//! section 4): what is sent over TLS before a server is asked for the time.
//! No erratum of that RFC was known on 2026-12-22.
//!
//! [`REQUEST`] is all that a client says. [`Reader`] takes the answer, in
//! pieces of any size, and gives an [`Answer`] once it is whole. The keys
//! aren't in it: both sides draw them from the TLS connection, with
//! [`LABEL`] and [`context`].
//!
//! **What it is strict about:** the server must have chosen NTPv4 and one
//! cipher **that was offered**, since one real server names another when it
//! doesn't have what it was asked for. An error, a warning, or a record that
//! is unknown and marked as critical ends it. So does any record that may
//! come once and comes twice.

use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::name::{Name, reaches};

/// The TCP port of the key establishment.
pub const PORT: u16 = 4460;
/// The name of the protocol in TLS's negotiation (ALPN).
pub const ALPN: &[u8] = b"ntske/1";
/// The label of TLS's exporter for both keys (RFC 8915, section 5.1).
pub const LABEL: &[u8] = b"EXPORTER-network-time-security";
/// The longest answer that is taken. RFC 8915, section 4 asks for 64 KiB,
/// and real ones have about 1 KiB.
pub const MAX_ANSWER: usize = 16 * 1_024;
/// How many cookies are kept.
pub const MAX_COOKIES: usize = 8;
/// The longest cookie that is kept.
pub const MAX_COOKIE: usize = 512;
/// The port for the time if the answer names none.
pub const NTP_PORT: u16 = 123;

/// The records' numbers.
pub mod record {
    pub const END: u16 = 0;
    pub const PROTOCOL: u16 = 1;
    pub const ERROR: u16 = 2;
    pub const WARNING: u16 = 3;
    pub const AEAD: u16 = 4;
    pub const COOKIE: u16 = 5;
    pub const SERVER: u16 = 6;
    pub const PORT: u16 = 7;
    /// The bit that says that whoever doesn't know the record must stop.
    pub const CRITICAL: u16 = 0x8000;
}

/// The protocol NTPv4, for the keys and in [`record::PROTOCOL`].
const NTPV4: [u8; 2] = [0, 0];

/// The whole request: NTPv4, AES-SIV-CMAC-512 or else -256, and the end.
pub const REQUEST: [u8; 18] = [
    0x80, 1, 0, 2, 0, 0, // the protocol
    0x80, 4, 0, 4, 0, 17, 0, 15, // the ciphers, the better one first
    0x80, 0, 0, 0,
];

/// The cipher for the time's packets, by IANA's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aead {
    /// AEAD_AES_SIV_CMAC_256: AES-128 twice.
    Siv256,
    /// AEAD_AES_SIV_CMAC_512: AES-256 twice.
    Siv512,
}

impl Aead {
    pub const fn number(self) -> u16 {
        match self {
            Aead::Siv256 => 15,
            Aead::Siv512 => 17,
        }
    }

    /// The length of each of the two keys, in octets.
    pub const fn key_len(self) -> usize {
        match self {
            Aead::Siv256 => 32,
            Aead::Siv512 => 64,
        }
    }

    fn of(number: u16) -> Option<Aead> {
        [Aead::Siv512, Aead::Siv256]
            .into_iter()
            .find(|a| a.number() == number)
    }
}

/// Which of the two keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// From the client to the server.
    Out,
    /// From the server to the client.
    Back,
}

/// The context of TLS's exporter for one key (RFC 8915, section 5.1).
pub const fn context(aead: Aead, way: Way) -> [u8; 5] {
    let [high, low] = aead.number().to_be_bytes();
    let way = match way {
        Way::Out => 0,
        Way::Back => 1,
    };
    [NTPV4[0], NTPV4[1], high, low, way]
}

/// Where the time is to be asked for, if not where the keys were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant, reason = "there is one, for a moment")]
pub enum Host {
    Name(Name),
    Address(Ipv6Addr),
}

/// What a server grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub aead: Aead,
    /// From 1 to [`MAX_COOKIES`], each of 1 to [`MAX_COOKIE`] octets.
    pub cookies: Vec<Vec<u8>>,
    /// None: the server that was asked.
    pub server: Option<Host>,
    pub port: u16,
}

/// Why an answer is of no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadAnswer {
    /// A record isn't what its kind must be, comes twice, or is missing.
    Malformed,
    /// Longer than [`MAX_ANSWER`].
    TooLong,
    /// An error of the server, by its number.
    Error(u16),
    /// A warning, by its number. None is known.
    Warning(u16),
    /// A record that must be understood, and isn't.
    Critical(u16),
    /// The server doesn't speak NTPv4 with these keys.
    NoProtocol,
    /// It has none of the ciphers, or chose one that wasn't offered.
    NoCipher,
    /// Every cookie is empty or too long, or there is none.
    NoCookie,
    /// It names a server that can't be asked, as one with an IPv4 address.
    BadServer,
}

/// Reads an answer as it comes. After an error or an answer it is of no
/// further use.
#[derive(Debug, Default)]
pub struct Reader {
    octets: Vec<u8>,
    /// How much of them was read.
    at: usize,
    protocol: bool,
    aead: Option<Aead>,
    cookies: Vec<Vec<u8>>,
    server: Option<Host>,
    port: Option<u16>,
}

impl Reader {
    pub fn new() -> Reader {
        Reader::default()
    }

    /// Adds what came. The answer is there once its last record is, and
    /// nothing after that is looked at.
    pub fn push(&mut self, octets: &[u8]) -> Result<Option<Answer>, BadAnswer> {
        let room = MAX_ANSWER.saturating_sub(self.octets.len());
        let (octets, more) = octets.split_at_checked(room).unwrap_or((octets, &[]));
        self.octets.extend_from_slice(octets);
        while let Some((kind, critical, body, next)) = self.record()? {
            self.at = next;
            // The body is copied, since it is kept or short.
            if self.take(kind, critical, body)? {
                return self.whole().map(Some);
            }
        }
        if more.is_empty() {
            Ok(None)
        } else {
            Err(BadAnswer::TooLong)
        }
    }

    /// The next record, if it is whole: its kind, whether it is critical,
    /// where its body is, and where the one after it begins.
    #[allow(clippy::type_complexity, reason = "one caller takes it apart")]
    fn record(&self) -> Result<Option<(u16, bool, core::ops::Range<usize>, usize)>, BadAnswer> {
        let rest = self.octets.get(self.at..).unwrap_or_default();
        let Some((head, body)) = rest.split_first_chunk::<4>() else {
            return Ok(None);
        };
        let [k0, k1, l0, l1] = *head;
        let kind = u16::from_be_bytes([k0, k1]);
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let start = self.at.saturating_add(head.len());
        let end = start.saturating_add(len);
        if end > MAX_ANSWER {
            return Err(BadAnswer::TooLong);
        }
        if body.len() < len {
            return Ok(None);
        }
        let critical = kind & record::CRITICAL != 0;
        Ok(Some((kind & !record::CRITICAL, critical, start..end, end)))
    }

    /// Takes one record, and says whether it was the last.
    fn take(
        &mut self,
        kind: u16,
        critical: bool,
        body: core::ops::Range<usize>,
    ) -> Result<bool, BadAnswer> {
        let body = self.octets.get(body).unwrap_or_default();
        let number = || {
            let octets = <[u8; 2]>::try_from(body).map_err(|_| BadAnswer::Malformed)?;
            Ok(u16::from_be_bytes(octets))
        };
        match kind {
            record::END => {
                if !critical || !body.is_empty() {
                    return Err(BadAnswer::Malformed);
                }
                return Ok(true);
            }
            record::PROTOCOL => {
                if self.protocol || !critical {
                    return Err(BadAnswer::Malformed);
                }
                // It was the only one offered.
                match body {
                    b if *b == NTPV4 => self.protocol = true,
                    [] => return Err(BadAnswer::NoProtocol),
                    _ => return Err(BadAnswer::Malformed),
                }
            }
            record::ERROR => return Err(BadAnswer::Error(number()?)),
            record::WARNING => return Err(BadAnswer::Warning(number()?)),
            record::AEAD => {
                if self.aead.is_some() {
                    return Err(BadAnswer::Malformed);
                }
                if body.is_empty() {
                    return Err(BadAnswer::NoCipher);
                }
                self.aead = Some(Aead::of(number()?).ok_or(BadAnswer::NoCipher)?);
            }
            record::COOKIE => {
                if self.cookies.len() < MAX_COOKIES && (1..=MAX_COOKIE).contains(&body.len()) {
                    self.cookies.push(body.to_vec());
                }
            }
            record::SERVER => {
                if self.server.is_some() {
                    return Err(BadAnswer::Malformed);
                }
                self.server = Some(host(body).ok_or(BadAnswer::BadServer)?);
            }
            record::PORT => {
                let port = number()?;
                if self.port.is_some() || port == 0 {
                    return Err(BadAnswer::Malformed);
                }
                self.port = Some(port);
            }
            _ if critical => return Err(BadAnswer::Critical(kind)),
            _ => {}
        }
        Ok(false)
    }

    /// What the records came to.
    fn whole(&mut self) -> Result<Answer, BadAnswer> {
        if !self.protocol {
            return Err(BadAnswer::Malformed);
        }
        let aead = self.aead.ok_or(BadAnswer::Malformed)?;
        let cookies = core::mem::take(&mut self.cookies);
        if cookies.is_empty() {
            return Err(BadAnswer::NoCookie);
        }
        Ok(Answer {
            aead,
            cookies,
            server: self.server,
            port: self.port.unwrap_or(NTP_PORT),
        })
    }
}

/// A server as the answer names it: an address in text, or a name.
fn host(text: &[u8]) -> Option<Host> {
    let text = core::str::from_utf8(text).ok()?;
    if text.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    match text.parse::<Ipv6Addr>() {
        Ok(address) => reaches(&address).then_some(Host::Address(address)),
        Err(_) => Name::new(text.as_bytes()).map(Host::Name),
    }
}
