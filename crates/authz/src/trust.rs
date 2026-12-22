// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root says of the key that signs the tree: the check of its
//! certificate and of the root's CRL, and their dates. It touches no file.
//!
//! **A certificate that is new to the service is checked at the real time,
//! and one that it accepted before isn't.** For that one the time is the
//! later of the two certificates' first days, which lies within the dates of
//! both if any moment does. So a restart after the last day stops nothing.
//! A node without a clock takes the same day for a new one too, and `status`
//! says that nobody compared the dates.

use alloc::string::String;
use core::num::NonZeroU32;

use aspis_crypto::hash::{Sha3_256, sha3_256};
use aspis_tree::root::{Date, TreeKey};
use aspis_x509::{
    CaName, Certificate, Crl, EnterpriseNumber, PathError, RealmDomain, TrustAnchor, UnixTime,
    Validity, VerifiedCrl,
    path::{NeedsCrl, TreeSigner, validate_tree_signer},
};

use crate::error::Why;

/// The octets of the certificates and of the CRL.
#[derive(Clone, Copy)]
pub(crate) struct Papers<'a> {
    pub root: &'a [u8],
    pub tree: &'a [u8],
    pub crl: &'a [u8],
}

/// One of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Paper {
    Root,
    Tree,
    Crl,
}

/// What is wrong, and with which.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Flaw(pub Why, pub Paper);

/// What was accepted before, and what is new, with the date that a new one
/// is checked at. A date is there if the node has a clock.
#[derive(Clone, Copy, Debug)]
pub(crate) struct When {
    pub new_certificate: bool,
    pub new_crl: bool,
    pub date: Option<Date>,
}

/// From when to when each of them holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Dates {
    root: Validity,
    tree: Validity,
    crl: Validity,
}

/// How long before an end `status` warns, in seconds.
const SOON: i64 = 60 * 86_400;

/// What the dates are on some day.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Ends {
    pub soon: bool,
    pub expired: bool,
}

impl Dates {
    /// The dates in papers that were accepted before, and the CRL's number.
    /// The tree's certificate is the accepted one, by its hash. The root's
    /// certificate and the CRL are checked by their signatures, which finds a
    /// damaged file. `None` if they aren't what they must be.
    pub fn read(papers: &Papers<'_>, domain: &str) -> Option<(Self, u64)> {
        let domain = RealmDomain::parse(domain).ok()?;
        let root = Certificate::decode(papers.root).ok()?;
        let anchor = TrustAnchor::from_root(&root, &domain).ok()?;
        let tree = Certificate::decode(papers.tree).ok()?;
        let list = Crl::decode(papers.crl).ok()?.verify(&anchor).ok()?;
        let dates = Self {
            root: *root.validity(),
            tree: *tree.validity(),
            crl: updates(&list)?,
        };
        Some((dates, list.number()))
    }

    /// Whether one of them has ended by `now`, or does within 60 days.
    pub fn ends(&self, now: i64) -> Ends {
        let all = [self.root, self.tree, self.crl];
        let first = all.map(|v| v.not_after().seconds()).into_iter().min();
        let left = first.unwrap_or(i64::MAX).saturating_sub(now);
        Ends {
            soon: (0..SOON).contains(&left),
            expired: left < 0,
        }
    }
}

/// From a CRL's own date to that of the next one.
fn updates(list: &VerifiedCrl) -> Option<Validity> {
    Validity::new(list.this_update(), list.next_update())
}

/// What was found right.
#[derive(Clone, Debug)]
pub(crate) struct Proven {
    /// The certified key, with its generation.
    pub key: TreeKey,
    /// SHA3-256 of its certificate.
    pub certificate: [u8; 32],
    /// The CRL's number.
    pub crl_number: u64,
    /// SHA3-256 of the CRL.
    pub crl: [u8; 32],
    pub dates: Dates,
}

/// How far the check of some papers came. Each step has one signature to
/// check, which can take long on a slow machine, so a call that ran out of
/// time goes on from here when it is sent again.
#[derive(Default)]
pub(crate) struct Tried {
    /// A hash of the papers and the realm's name.
    of: [u8; 32],
    anchor: Option<TrustAnchor>,
    certified: Option<NeedsCrl>,
    list: Option<VerifiedCrl>,
    /// All of them were found right.
    signer: Option<Signer>,
}

struct Signer {
    key: TreeSigner,
    crl_number: u64,
    crl: Validity,
}

/// Why papers weren't found right.
pub(crate) enum Refusal<E> {
    Flaw(Flaw),
    /// The caller's own reason to stop between two steps.
    Stopped(E),
}

impl<E> From<Flaw> for Refusal<E> {
    fn from(e: Flaw) -> Self {
        Self::Flaw(e)
    }
}

/// The hash of these papers for this realm.
fn name(papers: &Papers<'_>, domain: &str) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"aspis.authz.tried/1");
    for part in [papers.root, papers.tree, papers.crl, domain.as_bytes()] {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize()
}

const BAD_ROOT: Flaw = Flaw(Why::CERTIFICATE, Paper::Root);
const BAD_TREE: Flaw = Flaw(Why::CERTIFICATE, Paper::Tree);
const BAD_CRL: Flaw = Flaw(Why::CRL, Paper::Crl);

impl Tried {
    /// Checks the root's certificate for this domain, then the tree's under
    /// it, then the CRL, and that it doesn't revoke the tree's. `go_on` is
    /// asked before each check of a signature.
    pub fn prove<E>(
        &mut self,
        papers: &Papers<'_>,
        domain: &str,
        number: EnterpriseNumber,
        when: When,
        mut go_on: impl FnMut() -> Result<(), E>,
    ) -> Result<Proven, Refusal<E>> {
        let of = name(papers, domain);
        if self.of != of {
            *self = Self {
                of,
                ..Self::default()
            };
        }
        let other = Flaw(Why::OTHER_REALM, Paper::Root);
        let domain = RealmDomain::parse(domain).map_err(|_| other)?;
        let root = Certificate::decode(papers.root).map_err(|_| BAD_ROOT)?;
        let tree = Certificate::decode(papers.tree).map_err(|_| BAD_TREE)?;
        let list = Crl::decode(papers.crl).map_err(|_| BAD_CRL)?;
        // The dates are looked at each time, since time goes on.
        let (of_root, of_tree) = (*root.validity(), *tree.validity());
        let both = of_root.not_before().max(of_tree.not_before());
        let real = match when.date {
            Some(date) => Some(UnixTime::new(date.seconds()).map_err(|_| BAD_TREE)?),
            None => None,
        };
        let now = real.filter(|_| when.new_certificate).unwrap_or(both);
        if !of_root.contains(now) {
            return Err(BAD_ROOT.into());
        }
        if !of_tree.contains(now) {
            return Err(BAD_TREE.into());
        }
        if self.signer.is_none() {
            let anchor = match &self.anchor {
                Some(anchor) => anchor,
                None => {
                    let name = CaName::parse(root.subject()).map_err(|_| BAD_ROOT)?;
                    if *name.realm() != domain {
                        return Err(other.into());
                    }
                    go_on().map_err(Refusal::Stopped)?;
                    let anchor = TrustAnchor::from_root(&root, &domain).map_err(|_| BAD_ROOT)?;
                    self.anchor.insert(anchor)
                }
            };
            if self.certified.is_none() {
                go_on().map_err(Refusal::Stopped)?;
                let found = validate_tree_signer(&tree, anchor, number, now);
                self.certified = Some(found.map_err(|e| match e {
                    PathError::Realm => Flaw(Why::OTHER_REALM, Paper::Tree),
                    PathError::RootDates => BAD_ROOT,
                    _ => BAD_TREE,
                })?);
            }
            let list = match &self.list {
                Some(list) => list,
                None => {
                    go_on().map_err(Refusal::Stopped)?;
                    let list = list.verify(anchor).map_err(|_| BAD_CRL)?;
                    self.list.insert(list)
                }
            };
            let certified = self.certified.take().ok_or(BAD_TREE)?;
            self.signer = Some(Signer {
                key: certified.resolve(list).map_err(|_| BAD_CRL)?,
                crl_number: list.number(),
                crl: updates(list).ok_or(BAD_CRL)?,
            });
            // Only the key is needed from here on.
            (self.anchor, self.list) = (None, None);
        }
        let signer = self.signer.as_ref().ok_or(BAD_TREE)?;
        if when.new_crl && real.is_some_and(|now| !signer.crl.contains(now)) {
            return Err(BAD_CRL.into());
        }
        let generation = NonZeroU32::new(signer.key.generation()).ok_or(BAD_TREE)?;
        Ok(Proven {
            key: TreeKey::new(generation, signer.key.key().clone()),
            certificate: sha3_256(papers.tree),
            crl_number: signer.crl_number,
            crl: sha3_256(papers.crl),
            dates: Dates {
                root: of_root,
                tree: of_tree,
                crl: signer.crl,
            },
        })
    }
}

/// The realm's record, as far as the service goes by it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Settings {
    pub domain: String,
    pub keep_log_days: u32,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    const ROOT: &[u8] = include_bytes!("../../x509/tests/data/root.cer");
    const TREE: &[u8] = include_bytes!("../../x509/tests/data/tree.cer");
    const EMPTY: &[u8] = include_bytes!("../../x509/tests/data/root-empty.crl");
    const FULL: &[u8] = include_bytes!("../../x509/tests/data/root.crl");

    /// Tries once, with time for so many checks of a signature. Gives how
    /// many there were, and the CRL's number if it came to an end.
    fn attempt(tried: &mut Tried, papers: &Papers<'_>, time: u32) -> (u32, Option<u64>) {
        let mut checks = 0;
        let go_on = || {
            if checks == time {
                return Err(());
            }
            checks += 1;
            Ok(())
        };
        let when = When {
            new_certificate: true,
            new_crl: true,
            date: None,
        };
        let number = EnterpriseNumber::example();
        let done = match tried.prove(papers, "realm.test", number, when, go_on) {
            Ok(proven) => Some(proven.crl_number),
            Err(Refusal::Stopped(())) => None,
            Err(Refusal::Flaw(flaw)) => panic!("{flaw:?}"),
        };
        (checks, done)
    }

    /// Each signature is checked once, however often the time runs out.
    #[test]
    fn a_try_goes_on_where_the_last_one_stopped() {
        let papers = Papers {
            root: ROOT,
            tree: TREE,
            crl: EMPTY,
        };
        assert_eq!(attempt(&mut Tried::default(), &papers, 9), (3, Some(1)));
        let mut tried = Tried::default();
        assert_eq!(attempt(&mut tried, &papers, 0), (0, None));
        assert_eq!(attempt(&mut tried, &papers, 1), (1, None));
        assert_eq!(attempt(&mut tried, &papers, 1), (1, None));
        assert_eq!(attempt(&mut tried, &papers, 1), (1, Some(1)));
        assert_eq!(attempt(&mut tried, &papers, 0), (0, Some(1)));
        // Nothing of it is taken for other papers.
        let other = Papers {
            crl: FULL,
            ..papers
        };
        assert_eq!(attempt(&mut tried, &other, 2), (2, None));
        assert_eq!(attempt(&mut tried, &papers, 9), (3, Some(1)));
    }
}
