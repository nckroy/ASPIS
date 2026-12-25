// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person reads: each question in plain words, what is wrong with an
//! answer, and why the ceremony stops.
//!
//! **A question's text comes from the octets of its facts,** the very ones
//! that the answer repeats. So a person never answers for something else than
//! what they read. Each text says what the question is, what was found, how to
//! answer, what can't be undone, and what the default is, or that there is
//! none.
//!
//! A text is several lines, with no line break after the last. Only names
//! that were checked and numbers are put into it, so nothing in it can pass
//! for a line of the program's own.

use core::fmt::{self, Display, Formatter, Write};

use aspis_interfaces::aspis::ceremony::record::v1::types;
use aspis_object_id::{ObjectId, Uuid};
use idl_rt::view::Array;

use super::{KeyState, Number, Purpose, Question, Stop, Why, Wrong};
use crate::{disk::decode, world::Network};

impl Number {
    /// The question in one line.
    pub const fn title(self) -> &'static str {
        match self {
            Number::Session => "What shall this session do?",
            Number::Name => "What is the realm called? The name can never be changed.",
            Number::Time => "What time is it?",
            Number::Administrator => "Who is the realm's first administrator?",
            Number::PolicyNumber => "Which enterprise number do the realm's policies stand under?",
            Number::Leftovers => "May these keys be destroyed? Nobody can bring them back.",
            Number::RootFile => {
                "May the root key that is saved on this disk be replaced? Nobody can bring it back."
            }
            Number::Before => "Was there ever a realm on this node's disk?",
        }
    }
}

impl Display for Question {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(f, "Question {}: {}", self.number as u8, self.number.title())?;
        let facts = &self.facts[..];
        let written = match self.number {
            Number::Session => decode(facts, types::SessionFacts::decode).map(|x| session(f, &x)),
            Number::Name => decode(facts, types::NameFacts::decode).map(|x| name(f, &x)),
            Number::Time => decode(facts, types::TimeFacts::decode).map(|x| time(f, &x)),
            Number::Administrator => {
                decode(facts, types::AdministratorFacts::decode).map(|x| administrator(f, &x))
            }
            Number::PolicyNumber => {
                decode(facts, types::NumberFacts::decode).map(|x| policy_number(f, &x))
            }
            Number::Leftovers => {
                decode(facts, types::LeftoversFacts::decode).map(|x| leftovers(f, &x))
            }
            Number::RootFile => decode(facts, types::FileFacts::decode).map(|x| file(f, &x)),
            Number::Before => decode(facts, types::BeforeFacts::decode).map(|x| before(f, &x)),
        };
        // `ask` writes the facts, so they always decode.
        written.unwrap_or_else(|| writeln!(f, "  Its facts can't be read. Don't answer it."))?;
        if let Some(said) = self.said {
            network(f, said)?;
        }
        write!(f, "  {}", self.why)
    }
}

fn node(f: &mut Formatter<'_>, node: &[u8; 16]) -> fmt::Result {
    writeln!(f, "  This node: {}", Uuid::from_octets(*node))
}

fn session(f: &mut Formatter<'_>, facts: &types::SessionFacts) -> fmt::Result {
    node(f, &facts.node)?;
    f.write_str("  The realm on its disk: ")?;
    let answer = match (facts.standing, facts.realm) {
        (types::Standing::Realm, Some(realm)) => {
            writeln!(f, "{}", ObjectId::from_octets(realm))?;
            "\"crl\", to make a new revocation list with the saved root key. No second realm can \
             be founded."
        }
        (types::Standing::NoRealm, _) => {
            writeln!(f, "none, and it is certain that there was none.")?;
            "\"found\", to found a realm. Its name, its ID and its root stay for good."
        }
        _ => {
            writeln!(f, "none now, and there may have been one.")?;
            "\"found\", to found a realm. Its name, its ID and its root stay for good."
        }
    };
    writeln!(f, "  The one answer that can be taken: {answer}")?;
    writeln!(f, "  There is no default.")
}

fn name(f: &mut Formatter<'_>, facts: &types::NameFacts<'_>) -> fmt::Result {
    node(f, &facts.node)?;
    match &facts.bound {
        Some(bound) => writeln!(
            f,
            "  The node's identity is bound to this name already, and takes no other: {}",
            &**bound
        )?,
        None => writeln!(f, "  The node's identity isn't bound to a name yet.")?,
    }
    f.write_str(
        "  Answer with a domain name in lowercase, and with the same name again.\n  \
         It will be in every certificate and every identity of the realm. A realm with a wrong\n  \
         name must be given up, and its node needs a new identity.\n  \
         There is no default.\n",
    )
}

fn time(f: &mut Formatter<'_>, facts: &types::TimeFacts) -> fmt::Result {
    node(f, &facts.node)?;
    f.write_str(if facts.trusted {
        "  Somebody vouched for the node's clock already.\n"
    } else {
        "  Nobody has vouched for the node's clock yet.\n"
    })?;
    f.write_str(
        "  Answer with the earliest and the latest time, in UTC, at which this answer will be\n  \
         read, at most an hour apart, and with the seconds to add to what the clock says.\n",
    )?;
    if facts.trusted {
        f.write_str(
            "  If those aren't 0, the two times must be closer together than that many seconds.\n",
        )?;
    }
    f.write_str(
        "  The first certificates get their dates from it, and a wrong date stays in them.\n  \
         The default is to add 0 seconds, for a clock that is right.\n  \
         \"go_back\" is normally no. Yes lets the time be before one that was confirmed\n  \
         earlier. It is only for undoing a date in the future that was confirmed by mistake.\n",
    )
}

/// What public time servers have said. It isn't one of the facts.
fn network(f: &mut Formatter<'_>, said: Network) -> fmt::Result {
    let said = match said {
        Network::Absent => "nobody has asked them",
        Network::Off => "the node was told to ask none",
        Network::Trying => "the node is still asking them",
        Network::NoAddress => "the node has no address that reaches them",
        Network::NoNameServer => "the node knows no name server",
        Network::NoAnswer => "too few of them answered",
        Network::Disagree => "they don't agree on a time",
        Network::Agreed => "they agreed on a time, and it isn't stored yet",
        Network::Refused => "they agreed on a time, and the node refused it",
    };
    writeln!(f, "  Public time servers: {said}.")?;
    f.write_str("  That isn't one of the facts, so an answer counts whatever they say later.\n")
}

fn administrator(f: &mut Formatter<'_>, facts: &types::AdministratorFacts<'_>) -> fmt::Result {
    node(f, &facts.node)?;
    writeln!(f, "  The realm: {}", &*facts.domain)?;
    f.write_str(
        "  Answer with the name that this person types to log in, such as alice: 1 to 63\n  \
         lowercase letters, digits and hyphens, with no hyphen first or last.\n  \
         It goes into the person's record in the realm, which every node has, and into the\n  \
         log. There is no default.\n",
    )
}

fn policy_number(f: &mut Formatter<'_>, facts: &types::NumberFacts<'_>) -> fmt::Result {
    writeln!(f, "  The realm: {}", &*facts.domain)?;
    f.write_str(
        "  The one answer that can be taken: \"documentation\", the number that is kept for\n  \
         examples. A realm with it is a test realm for good, and can't become a real one.\n  \
         There is no default.\n",
    )
}

fn leftovers(f: &mut Formatter<'_>, facts: &types::LeftoversFacts<'_>) -> fmt::Result {
    node(f, &facts.node)?;
    f.write_str("  These keys are left in the node's key table, and belong to no realm on it:\n")?;
    for leftover in facts.leftovers.iter() {
        write!(f, "  - Row {}: ", leftover.row)?;
        f.write_str(match leftover.state {
            KeyState::LIVE => "it can sign",
            KeyState::LOCKED => "it is locked, as a former identity's",
            KeyState::DAMAGED => "it is damaged, so what it says of itself may be wrong",
            _ => "its state is unknown",
        })?;
        f.write_str(match leftover.purpose {
            Some(Purpose::OPERATIONAL) => ". The node's own key",
            Some(Purpose::RPC_CA) => {
                ". The key of a realm's certificate authority for calls between nodes"
            }
            Some(Purpose::HTTPS_CA) => ". The key of a realm's certificate authority for HTTPS",
            Some(Purpose::TREE) => ". The key that signs a realm's authorization tree",
            Some(Purpose::TOKEN) => ". The key that signs a realm's tokens",
            Some(Purpose::SESSION) => ". The key with which a realm's logins prove who they are",
            Some(_) => ". It is for something that this version doesn't know",
            None => ". It doesn't say what it is for",
        })?;
        match leftover.key {
            Some(key) => writeln!(f, ": {}", ObjectId::from_octets(key))?,
            None => writeln!(f, ", or which key it is.")?,
        }
    }
    f.write_str(
        "  An interrupted ceremony may have left them. They may also be the only keys of a\n  \
         realm whose authorization tree was lost. Without them nobody can sign for that realm\n  \
         again, except with its saved root key.\n  \
         Only yes lets a realm be founded here. There is no default: if you don't know, stop.\n",
    )
}

fn file(f: &mut Formatter<'_>, facts: &types::FileFacts<'_>) -> fmt::Result {
    for (what, hash) in [
        ("The encrypted root key", &facts.file),
        ("Its recovery key", &facts.recovery_key),
    ] {
        match hash {
            Some(hash) => writeln!(f, "  {what}: there, with the SHA3-256 {}", Hex(hash))?,
            None => writeln!(f, "  {what}: not there")?,
        }
    }
    f.write_str(
        "  Either may be another realm's, and the only copy. A root key can't be opened without\n  \
         its own recovery key, and nobody can make another one for it. If either is lost, that\n  \
         realm can never replace its certificate authorities or renew its revocation list.\n  \
         Whatever else was locked with this root key and its recovery key can't be opened any\n  \
         more either, such as the realm's crash copies or a saved copy of its access rules.\n  \
         Only yes lets a realm be founded here. There is no default: if you don't know, stop,\n  \
         and copy the disk.\n",
    )
}

fn before(f: &mut Formatter<'_>, facts: &types::BeforeFacts) -> fmt::Result {
    node(f, &facts.node)?;
    match facts.former {
        Some(former) => {
            let former = Uuid::from_octets(former);
            writeln!(f, "  The authority that it had before this one: {former}")?;
        }
        None => f.write_str("  No authority is known that it had before this one.\n")?,
    }
    f.write_str(
        "  Answer no, or yes with the authority that the node had when there was a realm.\n  \
         If no is wrong, the old authorization tree stays on the disk for good, unread. It\n  \
         takes up to 49 MiB that nobody can get back, and keys that are left over may be that\n  \
         realm's.\n  \
         There is no default: if you don't know, stop.\n",
    )
}

/// 32 octets in hexadecimal.
struct Hex<'a, 'b>(&'a Array<'b, u8, 32>);

impl Display for Hex<'_, '_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|octet| write!(f, "{octet:02x}"))
    }
}

impl Display for Why {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Why::Missing => f.write_str("It has no answer yet."),
            Why::OtherFacts => f.write_str(
                "The answer on the disk was given for other facts, another node's or older ones, \
                 so it doesn't count.",
            ),
            Why::Wrong(wrong) => write!(f, "The answer on the disk can't be taken: {wrong}."),
        }
    }
}

impl Display for Wrong {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Wrong::Session => {
                "a realm is founded only where there is none, and a revocation list needs one"
            }
            Wrong::Domain(error) => return write!(f, "a realm can't have this name: {error}"),
            Wrong::Again => "the name wasn't given twice in the same way",
            Wrong::Bound => "the node's identity is bound to another name",
            Wrong::Window => {
                "the two times aren't dates, or the second is before the first or more than an \
                 hour after it"
            }
            Wrong::Offset => {
                "the clock is trusted already, so the two times must be closer together than the \
                 seconds to add, or those could be added twice"
            }
            Wrong::Administrator => {
                "the administrator's name isn't 1 to 63 lowercase letters, digits and hyphens \
                 with no hyphen first or last, or it has the form of a UUID"
            }
            Wrong::No => "it isn't yes, so no realm can be founded here",
            Wrong::Authority => {
                "yes needs an authority that isn't the node's present one, and no needs none"
            }
        })
    }
}

impl Display for Stop {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Stop::NoRoom(rows) => {
                f.write_str(
                    "The key table has too little room for a realm's keys. The ceremony may not \
                     clear these rows: ",
                )?;
                for (n, row) in rows.iter().enumerate() {
                    if n > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{row}")?;
                }
                f.write_char('.')?;
            }
            Stop::Table => f.write_str(
                "The key service listed a key table that can't be: it has too many rows, or one \
                 twice.",
            )?,
        }
        f.write_str(" Nothing was asked, and nothing was changed.")
    }
}
