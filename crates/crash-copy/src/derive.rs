// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A copy's secrets, and the 32 random octets that they come from (the
//! crate's documentation has the exact inputs).

use aspis_crypto::Zeroizing;
use aspis_crypto::aead::{KEY_LEN, NONCE_LEN};
use aspis_crypto::hash::{Sha3_256, Shake256};
use aspis_crypto::xwing::RANDOMNESS_LEN;
use zeroize::Zeroize;

use crate::{Name, types::KeyKind};

/// How many random octets a copy takes.
pub const RANDOM_LEN: usize = 32;
/// How many octets of secrets are made of them.
pub const SECRETS_LEN: usize = KEY_LEN + 2 * RANDOMNESS_LEN;

/// The labels. Each has 16 octets, and none is another.
const DRAW: &[u8; 16] = b"aspis-crash1-drw";
const WRAP: &[u8; 16] = b"aspis-crash1-wrp";

/// What makes one copy's secrets differ from another's, besides the random
/// octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment<'a> {
    /// The server's name.
    pub server: &'a Name,
    /// Which run of the server it is.
    pub run: u32,
    /// The copy's sequence number.
    pub sequence: u64,
    /// The clock's count when the copy was begun.
    pub clock: u64,
}

/// Everything secret about one copy, but what is in it. It clears itself on
/// drop.
///
/// It lies on the stack, so it is only for use inside `stack::wiped`.
pub struct Secrets(Zeroizing<[u8; SECRETS_LEN]>);

impl Secrets {
    /// SHAKE256 of the label, the random octets and the moment.
    pub fn draw(random: &[u8; RANDOM_LEN], moment: &Moment<'_>) -> Self {
        let mut hash = Shake256::new();
        hash.update(DRAW);
        hash.update(random);
        hash.update(&[moment.server.length()]);
        hash.update(moment.server.padded());
        hash.update(&moment.run.to_be_bytes());
        hash.update(&moment.sequence.to_be_bytes());
        hash.update(&moment.clock.to_be_bytes());
        let mut out = Zeroizing::new([0; SECRETS_LEN]);
        hash.finalize_xof().read(&mut out[..]);
        Self(out)
    }

    /// The octets, for tests.
    pub fn octets(&self) -> &[u8; SECRETS_LEN] {
        &self.0
    }

    fn part<const N: usize>(&self, at: usize) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0; N]);
        for (to, octet) in out.iter_mut().zip(self.0.iter().skip(at)) {
            *to = *octet;
        }
        out
    }

    /// The copy's key, which its pieces are encrypted under.
    pub(crate) fn key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.part(0)
    }

    /// The random octets of the X-Wing encapsulation to the pair of `kind`.
    pub(crate) fn encapsulation(&self, kind: KeyKind) -> Zeroizing<[u8; RANDOMNESS_LEN]> {
        self.part(match kind {
            KeyKind::Administrator => KEY_LEN,
            KeyKind::Emergency => KEY_LEN + RANDOMNESS_LEN,
        })
    }
}

/// The key that the copy's key is encrypted under for the pair of `kind`.
/// SHA3-256 leaves its state on the stack: only for use inside
/// `stack::wiped`, or by a program that relies on its process's isolation.
pub(crate) fn wrap_key(kind: KeyKind, shared: &[u8; 32]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut hash = Sha3_256::new();
    hash.update(WRAP);
    hash.update(&[kind.value()]);
    hash.update(shared);
    Zeroizing::new(hash.finalize())
}

/// The nonce that a copy's key is wrapped with. Each wrapping key is used
/// once.
pub(crate) const WRAP_NONCE: [u8; NONCE_LEN] = [0; NONCE_LEN];

/// A piece's nonce: its number, three zeros, and whether it is the last.
pub(crate) fn piece_nonce(piece: u16, last: bool) -> [u8; NONCE_LEN] {
    let [a, b] = piece.to_be_bytes();
    [0, 0, 0, 0, 0, 0, a, b, 0, 0, 0, u8::from(last)]
}

/// How long to wait before the entropy service is asked again for octets that
/// it didn't give, in seconds.
pub const ASK_AGAIN_S: u64 = 5;
/// How often to look at the entropy service's generation word while a set is
/// there, in seconds.
pub const LOOK_S: u64 = 60;
/// How long a copy may wait for a new set, if the old one's generation has
/// passed, in seconds.
pub const BEFORE_COPY_S: u64 = 2;

/// The 32 random octets for the next copy, drawn before anything crashes.
///
/// They are kept in advance because the entropy service may be what crashed.
/// So a virtual machine's saved state can hold them, and two machines started
/// from it have the same. Against that, the set keeps the entropy service's
/// generation word, which changes with each reseed, and a set of an older
/// generation is replaced. If the entropy service is silent, the old set
/// stays: a copy under it is better than none, and [`Moment`] still keeps two
/// machines' keys apart.
///
/// The octets are used once. [`crate::copy()`] clears them, whether it made a
/// copy or gave up.
pub struct Spare {
    random: [u8; RANDOM_LEN],
    generation: u64,
    there: bool,
}

/// All zeros, which nobody drew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zeros;

impl Spare {
    /// No set yet.
    pub const fn empty() -> Self {
        Self {
            random: [0; RANDOM_LEN],
            generation: 0,
            there: false,
        }
    }

    /// Whether there is a set.
    pub fn is_there(&self) -> bool {
        self.there
    }

    /// Whether to ask the entropy service for a set, whose generation word is
    /// `generation` now: there is none, or it is of another generation.
    pub fn is_wanted(&self, generation: u64) -> bool {
        !self.there || self.generation != generation
    }

    /// In how many seconds to look again, if the last look saw `generation`.
    pub fn look_in(&self, generation: u64) -> u64 {
        if self.is_wanted(generation) {
            ASK_AGAIN_S
        } else {
            LOOK_S
        }
    }

    /// Takes a new set, which was drawn while the generation word was
    /// `generation`, and clears `random`. Read the word before the octets are
    /// asked for: if it changes in between, the set is replaced once more.
    ///
    /// Zeros are refused, and what was there stays.
    pub fn fill(&mut self, random: &mut [u8; RANDOM_LEN], generation: u64) -> Result<(), Zeros> {
        if random.iter().fold(0, |all, o| all | o) == 0 {
            return Err(Zeros);
        }
        self.random.copy_from_slice(random);
        self.generation = generation;
        self.there = true;
        random.zeroize();
        Ok(())
    }

    /// The octets, if there are any.
    pub(crate) fn random(&self) -> Option<&[u8; RANDOM_LEN]> {
        self.there.then_some(&self.random)
    }

    /// Forgets the set.
    pub fn clear(&mut self) {
        self.random.zeroize();
        self.generation = 0;
        self.there = false;
    }

    /// Whether nothing of a set is left, for tests.
    pub fn is_clear(&self) -> bool {
        !self.there && self.random == [0; RANDOM_LEN]
    }
}

impl Drop for Spare {
    fn drop(&mut self) {
        self.clear();
    }
}

impl core::fmt::Debug for Spare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Spare")
            .field("there", &self.there)
            .field("random", &format_args!(".."))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_and_labels() {
        assert_eq!(piece_nonce(0, false), [0; 12]);
        assert_eq!(
            piece_nonce(0x0102, true),
            [0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 1]
        );
        // The administrator's pair in aspis-seal has the third label.
        let labels = [DRAW, WRAP, b"aspis-crash1-adm"];
        for (i, a) in labels.iter().enumerate() {
            assert!(!labels[i + 1..].contains(a));
        }
    }

    /// Three parts, one after another, that make up the whole.
    #[test]
    fn the_secrets_parts_are_apart() {
        let server = Name::new("one").unwrap();
        let moment = Moment {
            server: &server,
            run: 1,
            sequence: 2,
            clock: 3,
        };
        let secrets = Secrets::draw(&[7; 32], &moment);
        let mut all = secrets.key().to_vec();
        all.extend_from_slice(&secrets.encapsulation(KeyKind::Administrator)[..]);
        all.extend_from_slice(&secrets.encapsulation(KeyKind::Emergency)[..]);
        assert_eq!(all, secrets.octets());
    }

    #[test]
    fn a_set_is_replaced_when_its_generation_has_passed() {
        let mut spare = Spare::empty();
        assert!(spare.is_wanted(0) && !spare.is_there() && spare.is_clear());
        assert_eq!(spare.look_in(0), ASK_AGAIN_S);
        assert_eq!(spare.random(), None);

        let mut random = [1; 32];
        spare.fill(&mut random, 4).unwrap();
        assert_eq!(random, [0; 32]);
        assert!(!spare.is_wanted(4) && spare.is_wanted(5) && spare.is_wanted(3));
        assert_eq!((spare.look_in(4), spare.look_in(5)), (LOOK_S, ASK_AGAIN_S));

        // A silent entropy service changes nothing: the old set is there.
        assert_eq!(spare.random(), Some(&[1; 32]));
        // Nor do zeros.
        assert_eq!(spare.fill(&mut [0; 32], 5), Err(Zeros));
        assert_eq!(spare.random(), Some(&[1; 32]));
        assert!(spare.is_wanted(5));

        spare.fill(&mut [2; 32], 5).unwrap();
        assert_eq!(spare.random(), Some(&[2; 32]));
        assert!(!spare.is_wanted(5));
        assert!(!format!("{spare:?}").contains('2'));
        spare.clear();
        assert!(spare.is_clear() && spare.is_wanted(5));
    }
}
