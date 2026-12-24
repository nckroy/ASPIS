// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the program writes into its log.
//!
//! **Nothing that a server says is in it,** but for numbers. A server is
//! named as the list has it. **There are few lines:** each server has one
//! each time it is asked in vain, and its delays grow, and a session has one
//! when it goes and one when it is back.

use core::fmt;

use aspis_nts::choice::Agreed;
use aspis_nts::dns::NoAddress;
use aspis_nts::ke::BadAnswer;
use aspis_nts::ntp::{Kiss, Unfit};
use aspis_nts::round::{Broken, NotTaken, Note, Why};
use aspis_nts::tcp::End;
use aspis_public_cert::servers::Server;
use aspis_random::Error as NoRandom;
use aspis_time::Date;
use aspis_time::clock::NotAgreed;

/// One line.
#[derive(Clone, Copy, Debug)]
pub enum Line<'a> {
    /// The program asks nobody, since a setting says so.
    Off,
    /// The setting `servers` has a value that isn't known. The program goes
    /// on without it.
    BadSetting,
    /// There is a session with the network's server, or there is none.
    Network(bool),
    /// The same with the time service.
    Time(bool),
    /// There are no random numbers for a round, and it waits.
    NoRandom(NoRandom),
    /// There are some again.
    Random,
    /// The machine was restored, or it can't be known, so the round is
    /// dropped.
    Restored,
    /// Of the round, with the list that its numbers are of.
    Round(Note, &'a [Server<'a>]),
}

/// A server of the list, by its number.
struct Named<'a>(usize, &'a [Server<'a>]);

impl fmt::Display for Named<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.1.get(self.0) {
            Some(server) => write!(f, "{} ({})", server.name, server.operator),
            None => write!(f, "server {}", self.0),
        }
    }
}

impl fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Line::Off => f.write_str("the time isn't asked for: servers=none"),
            Line::BadSetting => {
                f.write_str("`servers` has a value that isn't known, and isn't followed")
            }
            Line::Network(true) => f.write_str("the network's server is there"),
            Line::Network(false) => f.write_str("there is no session with the network's server"),
            Line::Time(true) => f.write_str("the time service is there"),
            Line::Time(false) => f.write_str("there is no session with the time service"),
            Line::NoRandom(e) => write!(f, "no server is asked without random numbers: {e}"),
            Line::Random => f.write_str("there are random numbers again"),
            Line::Restored => f.write_str(
                "the machine was restored, or that can't be known: the servers are asked again",
            ),
            Line::Round(note, servers) => round(f, *note, servers),
        }
    }
}

fn round(f: &mut fmt::Formatter<'_>, note: Note, servers: &[Server<'_>]) -> fmt::Result {
    match note {
        Note::Failed { server, why } => {
            write!(f, "no time from {}: ", Named(server, servers))?;
            failed(f, why)
        }
        Note::Kissed { server, kiss } => {
            write!(f, "{} gave the time, and ", Named(server, servers))?;
            f.write_str(kissed(kiss))
        }
        Note::Wrong { server } => write!(
            f,
            "{} gave a time that the others don't agree with",
            Named(server, servers)
        ),
        Note::Taken { number, agreed } => {
            write!(
                f,
                "the servers agree, and the clock is set (number {number}): "
            )?;
            span(f, &agreed)
        }
        Note::Refused(NotTaken::Gone) => {
            f.write_str("the servers agree, and the time service can't be reached")
        }
        Note::Refused(NotTaken::Refused(why)) => {
            f.write_str("the servers agree, and the time service refuses their time: ")?;
            refused(f, why)
        }
        Note::TooOld => f.write_str("what the servers said is too old by now"),
        Note::NoAnswer => f.write_str("too few servers gave a time"),
        Note::Disagree => f.write_str("the servers don't agree on a time"),
        Note::OneRoot => {
            f.write_str("the servers that agree are all vouched for by one certificate authority")
        }
        Note::Over => f.write_str(
            "too many servers want no more questions: nobody is asked for the time again in this run",
        ),
    }
}

fn kissed(kiss: Kiss) -> &'static str {
    match kiss {
        Kiss::Deny => "wants no more questions: it isn't asked again",
        Kiss::Rate => "wants fewer questions: it is asked again in two hours",
    }
}

fn failed(f: &mut fmt::Formatter<'_>, why: Why) -> fmt::Result {
    match why {
        Why::NoAddress(NoAddress::Refused(code)) => {
            write!(f, "the name server says no, with the code {code}")
        }
        Why::NoAddress(NoAddress::None) => f.write_str("no name server gave an address for it"),
        Why::NoAddress(NoAddress::Malformed | NoAddress::NotOurs) => {
            f.write_str("a name server's answer can't be read")
        }
        Why::Tcp(end) => f.write_str(match end {
            End::Closed => "it closed the connection",
            End::Refused => "it takes no connection",
            End::Reset => "it broke the connection off",
            End::TimedOut => "it doesn't answer",
            End::TooMuch => "it sent too much",
            End::Aborted => "the connection was given up",
        }),
        Why::NoWay => f.write_str("there is no way to its address"),
        Why::Tls(Broken::Certificate(e)) => write!(f, "its certificates aren't good: {e}"),
        Why::Tls(Broken::Protocol) => f.write_str("TLS failed"),
        Why::Keys(bad) => keys(f, bad),
        Why::Unfit(unfit) => self::unfit(f, unfit),
        Why::NoTime => f.write_str("it gave the keys and never the time"),
        Why::Slow => f.write_str("it took too long"),
    }
}

fn keys(f: &mut fmt::Formatter<'_>, bad: BadAnswer) -> fmt::Result {
    match bad {
        BadAnswer::Error(n) => write!(f, "it gives no keys, with the error {n}"),
        BadAnswer::Warning(n) => write!(f, "it gives no keys, with the warning {n}"),
        BadAnswer::Critical(n) => write!(f, "its keys come with a record {n} that isn't known"),
        BadAnswer::Malformed => f.write_str("its answer about the keys can't be read"),
        BadAnswer::TooLong => f.write_str("its answer about the keys is too long"),
        BadAnswer::NoProtocol => f.write_str("it doesn't speak NTPv4 with these keys"),
        BadAnswer::NoCipher => f.write_str("it has none of the ciphers"),
        BadAnswer::NoCookie => f.write_str("it gave no cookie that can be used"),
        BadAnswer::BadServer => f.write_str("it names a server that can't be asked"),
    }
}

fn unfit(f: &mut fmt::Formatter<'_>, unfit: Unfit) -> fmt::Result {
    match unfit {
        Unfit::Kiss(kiss) => write!(f, "it {}", kissed(kiss)),
        Unfit::NotSet => f.write_str("its clock isn't set"),
        Unfit::Stratum(n) => write!(f, "it is too far from a clock, with the stratum {n}"),
        Unfit::Far => f.write_str("its clock may be too far off"),
        Unfit::Slow => f.write_str("the way there and back took too long"),
        Unfit::Certificate => f.write_str("its time isn't inside its certificates' dates"),
    }
}

fn refused(f: &mut fmt::Formatter<'_>, why: NotAgreed) -> fmt::Result {
    match why {
        NotAgreed::Loading => f.write_str("it still reads its record"),
        NotAgreed::BadMoment => f.write_str("the moment can't be used"),
        NotAgreed::TooWide => f.write_str("it is too uncertain"),
        NotAgreed::ClockMoved => f.write_str("the node's clock jumped meanwhile"),
        NotAgreed::BeforeFloor(floor) => {
            f.write_str("it is before ")?;
            civil(f, floor)
        }
        NotAgreed::FarAhead(floor) => {
            f.write_str("it is too far after ")?;
            civil(f, floor)
        }
        NotAgreed::PersonDiffers => f.write_str("a person confirmed another one"),
    }
}

fn span(f: &mut fmt::Formatter<'_>, agreed: &Agreed) -> fmt::Result {
    match Date::from_nanos(agreed.middle()) {
        Ok(date) => civil(f, date)?,
        Err(_) => f.write_str("no date")?,
    }
    write!(f, ", give or take {} ms", agreed.uncertainty() / 1_000_000)
}

/// A date as RFC 3339 writes it, in whole seconds of UTC.
fn civil(f: &mut fmt::Formatter<'_>, date: Date) -> fmt::Result {
    let seconds = i64::try_from(date.as_nanos().div_euclid(1_000_000_000)).unwrap_or(0);
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Howard Hinnant's `civil_from_days`, with March as the first month, so
    // that a leap day is a year's last. A date's year has four digits, so
    // nothing here comes near an overflow.
    let days = days.saturating_add(719_468);
    let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let less = |n: i64, by: i64| n.saturating_sub(by);
    let year = less(
        less(day, day / 1_460).saturating_add(day / 36_524),
        day / 146_096,
    ) / 365;
    let before = less(
        year.saturating_mul(365).saturating_add(year / 4),
        year / 100,
    );
    let day = less(day, before);
    let month = day.saturating_mul(5).saturating_add(2) / 153;
    let day = less(day, month.saturating_mul(153).saturating_add(2) / 5).saturating_add(1);
    let (month, next) = match month {
        0..=9 => (month.saturating_add(3), 0),
        _ => (less(month, 9), 1),
    };
    let year = era
        .saturating_mul(400)
        .saturating_add(year)
        .saturating_add(next);
    let (hour, minute, second) = (rest / 3_600, rest / 60 % 60, rest % 60);
    write!(
        f,
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    )
}
