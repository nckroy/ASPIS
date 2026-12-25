// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What each stored key is for (ADR 0086, rule 7).

use aspis_interfaces::aspis::keys::record::v1::types;

/// The one thing a stored key signs. The genesis key isn't one of them: it
/// is in the slot, and nobody may ask for it.
///
/// **All but [`Purpose::Tree`] have the empty context,** which certificates
/// (RFC 10073, section 5.2), TLS 1.3 and tokens (ADR 0015, rule 3) need. So a
/// context doesn't tell their signatures apart. What does is that each purpose
/// has a key of its own, and that whoever checks a signature takes only the
/// key for that purpose. A request to sign names neither: the session's grant
/// says which purpose it is for (`aspis-key-sessions`), and the key's row the
/// context.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Purpose {
    /// The node's operational key (ADR 0029).
    Operational,
    /// The realm's certificate authority for remote procedure calls (ADR
    /// 0020).
    RpcCa,
    /// The realm's certificate authority for HTTPS.
    HttpsCa,
    /// The roots of the authorization tree (ADR 0084, rule 11).
    Tree,
    /// The realm's tokens, which its provider issues (ADR 0015, rule 3).
    Token,
    /// The proofs that a login session makes when it binds. Its tokens name
    /// this key as their holder's (ADR 0015, rules 2 and 3), and the node's
    /// display manager has it sign.
    Session,
}

impl Purpose {
    /// Every purpose, by number.
    pub const ALL: [Purpose; 6] = [
        Purpose::Operational,
        Purpose::RpcCa,
        Purpose::HttpsCa,
        Purpose::Tree,
        Purpose::Token,
        Purpose::Session,
    ];

    /// Its number in a record and on the wire.
    pub const fn number(self) -> types::Purpose {
        match self {
            Purpose::Operational => types::Purpose::OPERATIONAL,
            Purpose::RpcCa => types::Purpose::RPC_CA,
            Purpose::HttpsCa => types::Purpose::HTTPS_CA,
            Purpose::Tree => types::Purpose::TREE,
            Purpose::Token => types::Purpose::TOKEN,
            Purpose::Session => types::Purpose::SESSION,
        }
    }

    /// The purpose with this number, if there is one.
    pub fn from_number(number: types::Purpose) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.number() == number)
    }

    /// The context of every signature by a key for this purpose (RFC 10073,
    /// section 2.2).
    pub const fn context(self) -> &'static [u8] {
        match self {
            Purpose::Operational
            | Purpose::RpcCa
            | Purpose::HttpsCa
            | Purpose::Token
            | Purpose::Session => b"",
            Purpose::Tree => aspis_tree::root::CONTEXT,
        }
    }
}
