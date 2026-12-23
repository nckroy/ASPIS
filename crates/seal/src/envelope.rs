// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The envelope: a data key wrapped under the passphrase, a body sealed
//! under the data key, and the mark beside them. The crate's documentation
//! has the exact format, and what the caller must hand in as the record.

use alloc::vec::Vec;

use aspis_crypto::aead::{NONCE_LEN, TAG_LEN};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::shared::{KEY_LEN, label, wiped};
use crate::{DataKey, Error, Nonce, Salt, SealCost, Step, UnlockKey, WrappingKey};

/// The one format there is.
pub const FORMAT: u16 = 1;
/// The one method of sealing there is: a passphrase.
pub const METHOD_PASSPHRASE: u8 = 1;
/// The length of a wrapped data key: the key and its tag.
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;
/// The length of a mark.
pub const MARK_LEN: usize = 32;
/// The most octets a sealed body has, its tag included.
pub const MOST_BODY: usize = 7900;

/// The octets that a wrapped key is bound to, after the label.
const BOUND: usize = 2 + 1 + 4 + 4 + Salt::LEN + Step::LEN;

/// The head of a stored record, as it was read: nothing about it is trusted.
/// It is made once for each data key, and then copied octet for octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// [`FORMAT`].
    pub format: u16,
    /// [`METHOD_PASSPHRASE`].
    pub method: u8,
    /// Argon2id's memory in KiB.
    pub memory_kib: u32,
    /// Argon2id's passes.
    pub passes: u32,
    /// Argon2id's salt.
    pub salt: [u8; Salt::LEN],
    /// What the wrapping key is derived with.
    pub step: [u8; Step::LEN],
    /// The nonce of `wrapped_key`.
    pub key_nonce: [u8; Nonce::LEN],
    /// The data key and its tag.
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
}

/// What it takes to derive the key of a head that was judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Judged {
    /// The cost, within the bounds.
    pub cost: SealCost,
    /// The salt.
    pub salt: Salt,
    /// The step.
    pub step: Step,
}

impl Head {
    /// Judges format, method and cost, in this order, then that no random
    /// value is zeros. Nothing is derived or reserved before it.
    pub fn judge(&self) -> Result<Judged, Error> {
        self.judge_with(SealCost::check)
    }

    /// [`Self::judge`], which also accepts [`SealCost::weak_for_tests`].
    #[cfg(feature = "testing")]
    pub fn judge_allowing_the_weak_cost_for_tests(&self) -> Result<Judged, Error> {
        self.judge_with(|memory_kib, passes| {
            let weak = SealCost::weak_for_tests();
            if (memory_kib, passes) == (weak.memory_kib(), weak.passes()) {
                return Ok(weak);
            }
            SealCost::check(memory_kib, passes)
        })
    }

    fn judge_with(
        &self,
        cost: impl FnOnce(u32, u32) -> Result<SealCost, Error>,
    ) -> Result<Judged, Error> {
        self.known()?;
        let cost = cost(self.memory_kib, self.passes)?;
        let (salt, step, _) = self.values()?;
        Ok(Judged { cost, salt, step })
    }

    fn known(&self) -> Result<(), Error> {
        if self.format != FORMAT {
            return Err(Error::Format);
        }
        if self.method != METHOD_PASSPHRASE {
            return Err(Error::Method);
        }
        Ok(())
    }

    fn values(&self) -> Result<(Salt, Step, Nonce), Error> {
        Ok((
            Salt::new(self.salt)?,
            Step::new(self.step)?,
            Nonce::new(self.key_nonce)?,
        ))
    }

    /// Opens the data key. [`Error::Refused`] for the wrong key, and for any
    /// field that was changed. The cost isn't judged, since a wrapping key in
    /// hand needs no derivation.
    pub fn unwrap(&self, key: &WrappingKey) -> Result<DataKey, Error> {
        self.known()?;
        let (_, _, nonce) = self.values()?;
        DataKey::unwrap_with(|out| {
            let bound = self.bound();
            wiped(|| {
                key.cipher()
                    .open(nonce.as_bytes(), &bound, &self.wrapped_key, out)
            })?;
            Ok(())
        })
    }

    /// The associated data of `wrapped_key`.
    fn bound(&self) -> [u8; label::WRAPPED_KEY.len() + BOUND] {
        let mut out = [0; label::WRAPPED_KEY.len() + BOUND];
        let mut rest = &mut out[..];
        for part in [
            label::WRAPPED_KEY,
            &self.format.to_be_bytes(),
            &[self.method],
            &self.memory_kib.to_be_bytes(),
            &self.passes.to_be_bytes(),
            &self.salt,
            &self.step,
        ] {
            let (here, after) = rest.split_at_mut(part.len());
            here.copy_from_slice(part);
            rest = after;
        }
        debug_assert!(rest.is_empty());
        out
    }
}

/// What the next envelope is made with: what the stub hands on, so that the
/// key service can wrap one new data key without the passphrase.
#[derive(Debug, PartialEq, Eq)]
pub struct Next {
    pub(crate) memory_kib: u32,
    pub(crate) passes: u32,
    pub(crate) salt: Salt,
    pub(crate) step: Step,
    pub(crate) key: WrappingKey,
}

impl Next {
    /// The next envelope under `unlock`, which was derived with `cost` and
    /// `salt`. `step` is new.
    pub fn new(unlock: &UnlockKey, cost: SealCost, salt: Salt, step: Step) -> Self {
        Self {
            memory_kib: cost.memory_kib(),
            passes: cost.passes(),
            salt,
            step,
            key: unlock.wrapping_key(&step),
        }
    }

    /// Wraps `data` under a new `nonce`, which gives the head of every record
    /// that is written under this data key.
    pub fn wrap(&self, data: &DataKey, nonce: Nonce) -> Result<Head, Error> {
        let mut head = Head {
            format: FORMAT,
            method: METHOD_PASSPHRASE,
            memory_kib: self.memory_kib,
            passes: self.passes,
            salt: *self.salt.as_bytes(),
            step: *self.step.as_bytes(),
            key_nonce: *nonce.as_bytes(),
            wrapped_key: [0; WRAPPED_KEY_LEN],
        };
        let bound = head.bound();
        let out = &mut head.wrapped_key;
        wiped(|| {
            self.key
                .cipher()
                .seal(nonce.as_bytes(), &bound, data.octets(), out)
        })?;
        Ok(head)
    }

    /// Whether `head` belongs to this envelope: it has its salt and step.
    pub fn made(&self, head: &Head) -> bool {
        head.salt == *self.salt.as_bytes() && head.step == *self.step.as_bytes()
    }

    /// Opens the data key of a head that this envelope [`Self::made`].
    pub fn unwrap(&self, head: &Head) -> Result<DataKey, Error> {
        head.unwrap(&self.key)
    }
}

/// The associated data of a body.
fn bound_body(record: &[u8]) -> Vec<u8> {
    [label::BODY, record].concat()
}

/// Seals `inside` and gives the `body` field. `record` is the encoded record
/// with `body` empty and without `mark`, and must hold `nonce`, which is new
/// for each call. [`Error::Length`] if the body would have more than
/// [`MOST_BODY`] octets.
pub fn seal_body(
    data: &DataKey,
    nonce: Nonce,
    record: &[u8],
    inside: &[u8],
) -> Result<Vec<u8>, Error> {
    if inside.len() > MOST_BODY - TAG_LEN {
        return Err(Error::Length);
    }
    let mut body = alloc::vec![0; inside.len() + TAG_LEN];
    let bound = bound_body(record);
    wiped(|| {
        data.body_cipher()
            .seal(nonce.as_bytes(), &bound, inside, &mut body)
    })?;
    Ok(body)
}

/// Opens a `body`. `record` is as for [`seal_body`]. [`Error::Refused`] for
/// the wrong key, and if anything was changed.
pub fn open_body(
    data: &DataKey,
    nonce: &[u8; NONCE_LEN],
    record: &[u8],
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let nonce = Nonce::new(*nonce)?;
    if !(TAG_LEN..=MOST_BODY).contains(&body.len()) {
        return Err(Error::Length);
    }
    let mut inside = Zeroizing::new(alloc::vec![0; body.len() - TAG_LEN]);
    let bound = bound_body(record);
    wiped(|| {
        data.body_cipher()
            .open(nonce.as_bytes(), &bound, body, &mut inside)
    })?;
    Ok(inside)
}

/// The mark "must renew" of a stored record. `record` is the encoded record,
/// with its `body` and without `mark`.
pub fn mark(data: &DataKey, record: &[u8]) -> [u8; MARK_LEN] {
    wiped(|| data.mark(record))
}

/// Checks a mark. [`Error::Refused`] for one that wasn't made with this data
/// key for this record. It compares in constant time.
pub fn check_mark(data: &DataKey, record: &[u8], mark: &[u8; MARK_LEN]) -> Result<(), Error> {
    // The right mark is a secret for as long as nobody has written it.
    let same: bool = wiped(|| data.mark(record)[..].ct_eq(&mark[..]).into());
    if same { Ok(()) } else { Err(Error::Refused) }
}
