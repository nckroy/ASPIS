// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check of a root's signature, apart from the service's logic, so that
//! the models of this crate's tests can have a cheap one.
//!
//! **[`Composite`] is the only implementation that a program can reach.** The
//! tests' stand-in is in `tests/`, and no feature brings it here.

use aspis_crypto::composite::{CompositeSignature, SIGNATURE_LEN};
use aspis_tree::root::{Contents, RootBody, RootError, SignedRoot, TreeKey, VerifiedRoot};

/// How a root's signature is checked.
pub trait Scheme {
    /// A root whose signature was found right.
    type Verified: Copy;

    /// The root, if `signature` is `key`'s of this body.
    fn verify(
        body: &RootBody,
        signature: &[u8; SIGNATURE_LEN],
        key: &TreeKey,
    ) -> Option<Self::Verified>;

    /// The body of the epoch after `last`, by the same key.
    fn next(
        last: &Self::Verified,
        key: &TreeKey,
        contents: Contents,
    ) -> Result<RootBody, RootError>;
}

/// `id-MLDSA65-RSA3072-PSS-SHA512`, the scheme of every root (ADR 0084, rule
/// 11).
#[derive(Clone, Copy, Debug)]
pub struct Composite;

impl Scheme for Composite {
    type Verified = VerifiedRoot;

    fn verify(
        body: &RootBody,
        signature: &[u8; SIGNATURE_LEN],
        key: &TreeKey,
    ) -> Option<VerifiedRoot> {
        let signature = CompositeSignature::from_bytes(signature).ok()?;
        SignedRoot::join(*body, signature)
            .verify(body.realm(), key)
            .ok()
    }

    fn next(last: &VerifiedRoot, key: &TreeKey, contents: Contents) -> Result<RootBody, RootError> {
        RootBody::next(last, key, contents)
    }
}
