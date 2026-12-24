// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The administrator's key pair for the copies of crashed servers' memory
//! (feature `crash`).
//!
//! Such a copy is encrypted to public keys alone (`aspis-crash-copy`). One of
//! them is this pair's. So whoever knows the node's passphrase can open the
//! copy, and nothing on the node can: the boot stub works out the pair while
//! it has the unlock key in hand, passes the public key on and forgets the
//! rest. Nothing on a node uses it yet.
//!
//! The pair is X-Wing's (`aspis_crypto::xwing`). Its secret key is SHA3-256 of
//! 48 octets: the label `aspis-crash1-adm`, which has 16 octets and no zero at
//! its end, then the unlock key's 32. No other label of this crate starts with
//! it, and it starts none of them, so none of the unlock key's other uses can
//! give the same key.
//!
//! **It lasts as long as the unlock key:** a new passphrase, or a new salt,
//! makes another pair. An older copy opens with the older passphrase alone, so
//! each copy names its salt and cost.
//!
//! **It is worth a guess of the passphrase, as every envelope is.** Whoever has
//! the public key, the salt and the cost can test guesses, each for the price
//! of one derivation. So the public key isn't for everybody.

use aspis_crypto::hash::Sha3_256;
use aspis_crypto::stack;
use aspis_crypto::xwing::{XWingPublicKey, XWingSecretKey};
use zeroize::Zeroizing;

use crate::{Error, UnlockKey};

/// The label, all of it.
const LABEL: &[u8; 16] = b"aspis-crash1-adm";

/// How much stack below its own frame each function here overwrites, in
/// octets. Making a pair goes deeper than the rest of this crate, which
/// overwrites [`crate::STACK`]: about 32 KiB in the host tests' build. The
/// tests in `crates/rt/tests/crash_stack.rs` measure it, and check that it is
/// less than a third of this. A caller's stack needs this much and a little
/// more, which is most of the 128 KiB that UEFI promises a boot stub.
pub const STACK: usize = 112 << 10;

/// The secret key of the administrator's pair, for whoever opens a copy.
///
/// The stack that this used is overwritten, and the key is on the heap. The
/// key's own operations overwrite nothing.
pub fn secret_key(unlock: &UnlockKey) -> Result<XWingSecretKey, Error> {
    stack::wiped::<STACK, _>(|| made(unlock))
}

/// The public key of the administrator's pair, which copies are encrypted to.
/// The secret key is gone when this returns, from the stack too.
pub fn public_key(unlock: &UnlockKey) -> Result<XWingPublicKey, Error> {
    stack::wiped::<STACK, _>(|| Ok(made(unlock)?.public_key()))
}

/// It leaves the hash's state on the stack, from which the unlock key can be
/// worked out: only for use inside [`stack::wiped`].
fn made(unlock: &UnlockKey) -> Result<XWingSecretKey, Error> {
    let mut hash = Sha3_256::new();
    hash.update(LABEL);
    hash.update(unlock.octets());
    Ok(XWingSecretKey::from_bytes(&Zeroizing::new(
        hash.finalize(),
    ))?)
}

#[cfg(test)]
mod tests {
    use super::LABEL;
    use crate::shared::label;

    /// The hash's inputs start apart from every other use of the crate.
    #[test]
    fn the_label_starts_no_other_and_no_other_starts_it() {
        for other in [
            label::DISK_WRAPPED_KEY,
            label::DISK_WRAPPING_KEY,
            label::SLOT_IV,
            label::SLOT_BODY_KEY,
            label::SLOT,
            label::SLOT_KEY,
            label::WRAPPING_KEY,
            label::BODY_KEY,
            label::MARK_KEY,
            label::MARK,
            label::WRAPPED_KEY,
            label::BODY,
        ] {
            assert!(!other.starts_with(LABEL) && !LABEL.starts_with(other));
        }
    }
}
