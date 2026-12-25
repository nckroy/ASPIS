// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the registry remembers of a node's operational keys, and what it says
//! to a request by it (ADR 0095, rule 11).
//!
//! **Two machines may have one node's identity:** a disk was copied, or
//! restored while the first machine went on. Each request proves the key that
//! the node had before, so the order of the keys shows it:
//!
//! | The earlier key, as proved | What happens |
//! |---|---|
//! | Any, and the new key is the newest already | The same certificate again |
//! | The newest | An ordinary renewal |
//! | One that was *left* within the last 14 days | Both machines run. The node is suspended |
//! | Any other, or none | A certificate and a warning. The key that was the newest is *left* |
//!
//! So a node that was restored, or that lost its store, comes back by itself.
//! The other machine, if there is one, then proves a key that was left.
//!
//! **Each machine is heard by itself** ([`History::is_news`]), so one that asks
//! all the time can't hide another one's key from the person who chooses.
//!
//! **After a suspension a person chooses one key** ([`History::resume`]).
//! From then on only the newest key counts, for good or until a person
//! chooses again.
//!
//! All of it is a function of what is remembered and what is asked. **Nothing
//! is changed in place,** since the policy decision point (PDP) may still say
//! no to a request that this module lets through.

use alloc::vec::Vec;

use aspis_interfaces::aspis::registry::v1::consts;
pub use aspis_interfaces::aspis::registry::v1::types::{Suspension, Warning};
use aspis_x509::UnixTime;

use crate::request::{Address, Proven};

/// Most keys that are remembered of one node, the newest included.
pub const MAX_KEYS: usize = consts::MAX_KEYS as usize;

/// Most other keys that are remembered, of machines that got nothing.
pub const MAX_OTHERS: usize = consts::MAX_OTHERS as usize;

/// How long nothing more is stored of a key that asked and got nothing new,
/// in seconds.
pub const HEARD: u64 = 30;

/// How long a key that was left is remembered as one, in seconds: 14 days,
/// twice the life of a node's certificate.
pub const LEFT: i64 = 14 * 86_400;

/// Whether a node is stopped until a person decides, if two machines have its
/// identity. That is the project owner's rule (ADR 0095, rule 11). A sixth key
/// that was left counts as a sign of it. Without this the registry would only
/// warn, and both would go on.
pub const SUSPENDS: bool = true;

/// A key's name: the SHA3-256 of its public half.
pub type KeyHash = [u8; 32];

/// An operational key that a node has or had.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KnownKey {
    /// The key.
    pub key: KeyHash,
    /// When another key pushed it aside that didn't prove it.
    pub left: Option<UnixTime>,
    /// When a request last proved it, or was for it.
    pub asked: UnixTime,
    /// Where that request said that the node is.
    pub address: Option<Address>,
}

/// A request, as far as the history needs it. Its proofs were checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Asked {
    /// The key that is to have a certificate.
    pub new: KeyHash,
    /// The key that the node had before, if it proved one.
    pub proved: Option<KeyHash>,
    /// How often the node has started, by its own count.
    pub boots: u64,
    /// Where it says that it is.
    pub address: Option<Address>,
    /// The date.
    pub now: UnixTime,
    /// Whether the certificate of the node's newest key is in force: the
    /// registry has it, the tree lists it, and it hasn't ended.
    pub in_force: bool,
    /// Whether the tree says that the node had a certificate before. It tells
    /// a node that joins from one whose history was lost.
    pub known: bool,
}

impl Asked {
    /// What a request proved. **An earlier key of another node isn't one of
    /// this node's:** that is what the node was before it took a new
    /// identity.
    pub fn new(proven: &Proven, now: UnixTime, in_force: bool, known: bool) -> Self {
        let earlier = proven.earlier.filter(|earlier| earlier.node == proven.node);
        Self {
            new: aspis_crypto::hash::sha3_256(&proven.key.to_bytes()),
            proved: earlier.map(|earlier| earlier.key),
            boots: proven.boots,
            address: proven.addresses.first().copied(),
            now,
            in_force,
            known,
        }
    }

    /// The key by which a person knows the machine: the one that it proved, or
    /// else the one that it wants.
    fn speaker(&self) -> KeyHash {
        self.proved.unwrap_or(self.new)
    }
}

/// What the history says to a request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// The node gets the certificate that it has already. Its answer was
    /// lost.
    Same,
    /// The new key may have a certificate, if the PDP says so too.
    Issue {
        /// The key that is left now. Its certificate is to be deleted from
        /// the tree in the same change.
        aside: Option<KeyHash>,
    },
    /// The new key was used before. The node makes another.
    UsedKey,
    /// A person chose another key.
    Refused,
    /// The node is to be suspended.
    Suspend(Suspension),
    /// It is suspended already.
    Suspended,
}

/// Why no key was chosen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResumeError {
    /// The node isn't suspended, and nobody has chosen a key for it.
    NotSuspended,
    /// The key isn't one of the node's, as far as the registry remembers.
    UnknownKey,
}

/// What the registry remembers of a node's keys.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct History {
    /// The keys, the oldest first. The last is the newest.
    pub keys: Vec<KnownKey>,
    /// The keys of the last machines that were refused, or that asked while
    /// the node was suspended, if they aren't among `keys`.
    pub others: Vec<KnownKey>,
    /// Whether only the newest key counts, since a person chose it.
    pub bound: bool,
    /// Why the node is suspended, if it is.
    pub suspended: Option<Suspension>,
    /// How often the node has started, by its own count.
    pub boots: u64,
    /// How often it came back without a certificate in force.
    pub returns: u32,
    /// When it did last.
    pub returned: Option<UnixTime>,
    /// What was odd about the last request that was.
    pub warning: Warning,
    /// When that was.
    pub warned: Option<UnixTime>,
}

impl History {
    /// That of a node of which only the key of its last certificate is known,
    /// from the tree, and since when: the founding node, whose first
    /// certificate the ceremony signed, and every node after the store was
    /// lost.
    pub fn begun(key: KeyHash, since: UnixTime) -> Self {
        let first = KnownKey {
            key,
            left: None,
            asked: since,
            address: None,
        };
        Self {
            keys: alloc::vec![first],
            ..Self::default()
        }
    }

    /// The newest key.
    pub fn newest(&self) -> Option<&KnownKey> {
        self.keys.last()
    }

    /// Whether the key is one of those that are remembered.
    pub fn knows(&self, key: &KeyHash) -> bool {
        self.keys.iter().chain(&self.others).any(|k| k.key == *key)
    }

    /// Whether a request that gets nothing new is worth storing, by this
    /// history as it is stored. Each key has its own time, so that no machine
    /// keeps another one from being heard, and nobody who asks often writes
    /// the store as often.
    pub fn is_news(&self, asked: &Asked, verdict: Verdict) -> bool {
        let key = match verdict {
            Verdict::Same => asked.new,
            _ => asked.speaker(),
        };
        let is_old = |k: &KnownKey| asked.now.seconds().abs_diff(k.asked.seconds()) >= HEARD;
        let mut known = self.keys.iter().chain(&self.others);
        match known.find(|known| known.key == key) {
            Some(known) => is_old(known),
            None => self.others.len() < MAX_OTHERS || self.others.iter().any(is_old),
        }
    }

    /// What this request gets, and what is to be remembered then. For
    /// [`Verdict::Issue`] that holds once the certificate was signed, and is
    /// stored with it. For every other verdict it holds at once.
    #[must_use = "the history isn't changed in place"]
    pub fn ask(&self, asked: &Asked) -> (Self, Verdict) {
        let mut next = self.clone();
        next.forget(asked.now);
        let verdict = next.judge(asked);
        (next, verdict)
    }

    fn judge(&mut self, asked: &Asked) -> Verdict {
        if self.suspended.is_some() {
            self.heard(asked);
            return Verdict::Suspended;
        }
        let newest = self.newest().map(|newest| newest.key);
        if newest == Some(asked.new) {
            if asked.in_force {
                self.touch(&asked.new, asked);
                return Verdict::Same;
            }
            // It has the key already, and its certificate ended or is gone.
            return self.issue(asked, Warning::default(), None);
        }
        if self.keys.iter().any(|known| known.key == asked.new) {
            return Verdict::UsedKey;
        }
        let odd = match asked.proved {
            Some(_) => Warning::OTHER_KEY,
            None => Warning::NO_KEY,
        };
        let Some(newest) = newest else {
            // A node that joins has no earlier key, and nothing is odd.
            let joins = asked.proved.is_none() && !asked.known;
            let odd = if joins { Warning::default() } else { odd };
            return self.issue(asked, odd, None);
        };
        if asked.proved == Some(newest) {
            return self.issue(asked, Warning::default(), None);
        }
        if self.bound {
            self.heard(asked);
            self.warn(both(odd, Warning::REFUSED), asked);
            return Verdict::Refused;
        }
        let was_left = |known: &&KnownKey| known.left.is_some();
        let two = self
            .keys
            .iter()
            .filter(was_left)
            .any(|known| Some(known.key) == asked.proved);
        // The newest would be one more.
        let too_often = self.keys.iter().filter(was_left).count() + 1 >= MAX_KEYS;
        if SUSPENDS && (two || too_often) {
            let why = match two {
                true => Suspension::TWO_MACHINES,
                false => Suspension::TOO_OFTEN,
            };
            self.heard(asked);
            self.warn(odd, asked);
            self.suspended = Some(why);
            return Verdict::Suspend(why);
        }
        self.issue(asked, odd, Some(newest))
    }

    /// The new key becomes the newest.
    fn issue(&mut self, asked: &Asked, odd: Warning, aside: Option<KeyHash>) -> Verdict {
        let comes_back = asked.known || !self.keys.is_empty();
        if comes_back && !asked.in_force {
            self.returns = self.returns.saturating_add(1);
            self.returned = Some(asked.now);
        }
        let fewer = match asked.boots < self.boots {
            true => Warning::FEWER_STARTS,
            false => Warning::default(),
        };
        self.warn(both(odd, fewer), asked);
        self.boots = asked.boots;
        if let Some(proved) = &asked.proved {
            self.touch(proved, asked);
        }
        if let (Some(_), Some(newest)) = (aside, self.keys.last_mut()) {
            newest.left = Some(asked.now);
        }
        if self.newest().is_some_and(|newest| newest.key == asked.new) {
            self.touch(&asked.new, asked);
        } else {
            self.remember(KnownKey {
                key: asked.new,
                left: None,
                asked: asked.now,
                address: asked.address,
            });
        }
        Verdict::Issue { aside }
    }

    /// Ends a suspension, for the machine that has this key. The key is the
    /// newest from now on, and only a request that proves it counts. If it
    /// wasn't the newest before, the node has no certificate now: those of
    /// all its other keys are to be deleted from the tree.
    pub fn resume(&self, key: &KeyHash) -> Result<Self, ResumeError> {
        if self.suspended.is_none() && !self.bound {
            return Err(ResumeError::NotSuspended);
        }
        let mut known = self.keys.iter().chain(&self.others);
        let chosen = known.find(|known| known.key == *key).copied();
        let chosen = chosen.ok_or(ResumeError::UnknownKey)?;
        let mut next = self.clone();
        next.keys.retain(|known| known.key != *key);
        // Who pushed whom aside is decided.
        for known in &mut next.keys {
            known.left = None;
        }
        next.remember(KnownKey {
            left: None,
            ..chosen
        });
        (next.bound, next.suspended) = (true, None);
        Ok(next)
    }

    /// Whether it can be one that this module made.
    pub fn is_sound(&self) -> bool {
        let differ = |(n, known): (usize, &KnownKey)| {
            self.keys.iter().skip(n + 1).all(|k| k.key != known.key)
        };
        let all = both(
            both(Warning::OTHER_KEY, Warning::NO_KEY),
            both(Warning::FEWER_STARTS, Warning::REFUSED),
        );
        self.keys.len() <= MAX_KEYS
            && self.keys.iter().enumerate().all(differ)
            && self.newest().is_none_or(|newest| newest.left.is_none())
            && self.others.len() <= MAX_OTHERS
            && self.others.iter().enumerate().all(|(n, other)| {
                let rest = self.keys.iter().chain(self.others.iter().skip(n + 1));
                other.left.is_none() && rest.into_iter().all(|k| k.key != other.key)
            })
            && !(self.bound && (self.suspended.is_some() || self.keys.is_empty()))
            && self
                .suspended
                .is_none_or(|why| why == Suspension::TWO_MACHINES || why == Suspension::TOO_OFTEN)
            && (self.returns == 0) == self.returned.is_none()
            && self.warning.0 & !all.0 == 0
            && (self.warning.0 == 0) == self.warned.is_none()
    }

    /// A key that was left long ago is one that the node had, and no more. If
    /// the clock went back it stays left.
    fn forget(&mut self, now: UnixTime) {
        for known in &mut self.keys {
            let is_old = |left: &UnixTime| now.seconds().saturating_sub(left.seconds()) >= LEFT;
            known.left = known.left.filter(|left| !is_old(left));
        }
    }

    /// Adds the newest key. The oldest one that wasn't left makes room.
    fn remember(&mut self, key: KnownKey) {
        self.others.retain(|other| other.key != key.key);
        while self.keys.len() >= MAX_KEYS {
            let old = self.keys.iter().position(|known| known.left.is_none());
            self.keys.remove(old.unwrap_or(0));
        }
        self.keys.push(key);
    }

    /// A key asked, if it is a remembered one.
    fn touch(&mut self, key: &KeyHash, asked: &Asked) -> bool {
        let mut all = self.keys.iter_mut().chain(&mut self.others);
        let found = all.find(|known| known.key == *key);
        let Some(known) = found else { return false };
        (known.asked, known.address) = (asked.now, asked.address);
        true
    }

    /// A machine asked that gets nothing. A person has to find its key. The
    /// one that asked longest ago makes room.
    fn heard(&mut self, asked: &Asked) {
        let key = asked.speaker();
        if self.touch(&key, asked) {
            return;
        }
        while self.others.len() >= MAX_OTHERS {
            let all = self.others.iter().enumerate();
            let oldest = all.min_by_key(|(_, other)| other.asked.seconds());
            self.others.remove(oldest.map_or(0, |(n, _)| n));
        }
        self.others.push(KnownKey {
            key,
            left: None,
            asked: asked.now,
            address: asked.address,
        });
    }

    fn warn(&mut self, odd: Warning, asked: &Asked) {
        if odd != Warning::default() {
            (self.warning, self.warned) = (odd, Some(asked.now));
        }
    }
}

const fn both(a: Warning, b: Warning) -> Warning {
    Warning(a.0 | b.0)
}
