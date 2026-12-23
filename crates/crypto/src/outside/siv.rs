// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! AES-SIV-CMAC (RFC 5297), as an AEAD with one nonce.
//!
//! **The nonce goes in as the last associated data**, after the caller's
//! (RFC 5297, section 3), and so does RFC 8915's (section 5.6, by way of
//! RFC 5116). Both types take one `aad` and one nonce. RFC 5297's nonce has
//! at least one octet and no fixed length. NTS says 16 or more for what a
//! client sends.
//!
//! **Repeating a nonce** shows only that the same message was sent again
//! (RFC 5297, section 1). It doesn't break the key, as it would for GCM.
//!
//! The names count the whole key, as RFC 5297, section 6 does. Half of it
//! is CMAC's and half is the counter mode's, so
//! [`AesSivCmac256Key`] is AES-128 twice and [`AesSivCmac512Key`] is
//! AES-256 twice.
//!
//! The tag, RFC 5297's synthetic initialization vector, stands **before**
//! the ciphertext in the standard's own form, which [`AesSivCmac256Key::seal`]
//! and [`AesSivCmac256Key::open`] use. The other AEADs of this crate have
//! theirs after it.
//!
//! The library decrypts first and checks the tag then, since the tag is
//! computed over the plaintext. If it doesn't verify, the output is zeroed
//! before the error returns, so no unauthenticated octets reach the
//! caller.

use aes_siv::KeyInit;
use aes_siv::aead::inout::InOutBuf;
use aes_siv::siv::{Aes128Siv, Aes256Siv};
use zeroize::Zeroize;

use crate::Error;
use crate::secret::Secret;

/// AES-SIV-CMAC-256's key length in octets.
pub const KEY_256_LEN: usize = 32;
/// AES-SIV-CMAC-512's key length in octets.
pub const KEY_512_LEN: usize = 64;
/// The tag's length in octets.
pub const TAG_LEN: usize = 16;

/// Defines a key type over one of the library's ciphers.
macro_rules! siv_key {
    ($(#[$doc:meta])* $name:ident, $inner:ty, $key_len:expr) => {
        $(#[$doc])*
        ///
        /// It is a secret: it clears itself on drop, isn't `Clone`, has no
        /// equality, and prints `..`. The library changes its state as it
        /// works, so the type keeps the key's octets and sets the cipher up
        /// for each message, which the library then clears.
        pub struct $name(Secret<{ $key_len }>);

        impl $name {
            /// The key from its octets, which the caller takes from a key
            /// schedule or the entropy service (ADR 0069, rule 3).
            pub fn from_bytes(key: &[u8; $key_len]) -> Self {
                Self(Secret::new(key))
            }

            /// Encrypts `buf` in place, and returns the tag. An empty
            /// nonce gives [`Error::Length`], with `buf` untouched: RFC
            /// 5297, section 6 asks for at least one octet.
            pub fn seal_in_place(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buf: &mut [u8],
            ) -> Result<[u8; TAG_LEN], Error> {
                if nonce.is_empty() {
                    return Err(Error::Length);
                }
                self.seal_vector(&[aad, nonce], buf)
            }

            /// [`Self::seal_in_place`] with RFC 5297's vector of
            /// associated data, whose last element is the nonce. It is
            /// crate-private, for the standard's own examples: one has no
            /// nonce, and the other three elements. The library takes at
            /// most 126, and more give [`Error::OutputLength`].
            pub(crate) fn seal_vector(
                &self,
                vector: &[&[u8]],
                buf: &mut [u8],
            ) -> Result<[u8; TAG_LEN], Error> {
                <$inner>::new(self.0.as_bytes().into())
                    .encrypt_inout_detached(vector, buf.into())
                    .map(Into::into)
                    .map_err(|_| Error::OutputLength)
            }

            /// Decrypts `buf` in place if `tag` verifies, and otherwise
            /// zeroes it and gives [`Error::Verification`]. An empty nonce
            /// gives [`Error::Length`], with `buf` untouched.
            pub fn open_in_place(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buf: &mut [u8],
                tag: &[u8; TAG_LEN],
            ) -> Result<(), Error> {
                if nonce.is_empty() {
                    return Err(Error::Length);
                }
                <$inner>::new(self.0.as_bytes().into())
                    .decrypt_inout_detached([aad, nonce], InOutBuf::from(&mut *buf), tag.into())
                    .map_err(|_| {
                        buf.zeroize();
                        Error::Verification
                    })
            }

            /// Writes the tag and then `plaintext`'s ciphertext into
            /// `out`, and returns the length written: the plaintext's plus
            /// [`TAG_LEN`]. A shorter `out` gives [`Error::OutputLength`],
            /// and an empty nonce [`Error::Length`].
            pub fn seal(
                &self,
                nonce: &[u8],
                aad: &[u8],
                plaintext: &[u8],
                out: &mut [u8],
            ) -> Result<usize, Error> {
                let total = plaintext
                    .len()
                    .checked_add(TAG_LEN)
                    .ok_or(Error::OutputLength)?;
                let out = out.get_mut(..total).ok_or(Error::OutputLength)?;
                let (tag, text) = out.split_at_mut(TAG_LEN);
                text.copy_from_slice(plaintext);
                match self.seal_in_place(nonce, aad, text) {
                    Ok(t) => tag.copy_from_slice(&t),
                    Err(e) => {
                        text.zeroize();
                        return Err(e);
                    }
                }
                Ok(total)
            }

            /// Opens tag ‖ ciphertext into `out`, and returns the
            /// plaintext's length. Input shorter than [`TAG_LEN`], or an
            /// empty nonce, gives [`Error::Length`], a short `out` gives
            /// [`Error::OutputLength`], and a tag that doesn't verify gives
            /// [`Error::Verification`] with the plaintext's part of `out`
            /// zeroed.
            pub fn open(
                &self,
                nonce: &[u8],
                aad: &[u8],
                tag_and_ciphertext: &[u8],
                out: &mut [u8],
            ) -> Result<usize, Error> {
                let (tag, text) = tag_and_ciphertext
                    .split_first_chunk::<TAG_LEN>()
                    .ok_or(Error::Length)?;
                let out = out.get_mut(..text.len()).ok_or(Error::OutputLength)?;
                out.copy_from_slice(text);
                self.open_in_place(nonce, aad, out, tag)?;
                Ok(text.len())
            }
        }

        // The library's cipher clears itself on drop; this checks that it
        // says so.
        const _: () = {
            fn clears<T: zeroize::ZeroizeOnDrop>() {}
            let _ = clears::<$inner>;
        };

        impl zeroize::ZeroizeOnDrop for $name {}

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

siv_key!(
    /// An AES-SIV-CMAC-256 key: AEAD number 15 (RFC 5297, section 6.1),
    /// which every NTS server has (RFC 8915, section 5.1).
    ///
    /// Each half is an AES-128 key, which ADR 0003, rule 4 doesn't admit
    /// for the realm's own secrets.
    AesSivCmac256Key,
    Aes128Siv,
    KEY_256_LEN
);

siv_key!(
    /// An AES-SIV-CMAC-512 key: AEAD number 17 (RFC 5297, section 6.3).
    /// Each half is an AES-256 key.
    AesSivCmac512Key,
    Aes256Siv,
    KEY_512_LEN
);

// The library's cipher says that it clears itself whatever cmac and aes
// do, and it can't turn their `zeroize` features on. This crate does, and
// this fails to compile without them. `Cmac` is the core below and a
// buffer, and only the core says what it does.
const _: () = {
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    let _ = clears::<cmac::block_api::CmacCore<aes::Aes128>>;
    let _ = clears::<cmac::block_api::CmacCore<aes::Aes256>>;
};
