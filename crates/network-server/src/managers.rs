// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Managers`], which of the managers that other nodes may call have ended.
//! The kernel tells nobody of that, so the main thread looks from time to
//! time.

use aspis_rt::slots::CSlot;

/// How often the main thread looks, in milliseconds. What other nodes had of
/// a manager is held for so much longer at most.
pub const LOOK_MS: u64 = 5_000;

/// The managers, in the order in which the engine has them, by one grant of
/// each. A grant is gone when its manager's endpoint is, and a manager that
/// is started again has another one.
#[derive(Clone, Debug)]
pub struct Managers<const N: usize>([Option<CSlot>; N]);

impl<const N: usize> Managers<N> {
    pub fn new(grants: impl IntoIterator<Item = CSlot>) -> Self {
        let mut grants = grants.into_iter();
        let all = core::array::from_fn(|_| grants.next());
        assert!(grants.next().is_none(), "more than {N} managers");
        Managers(all)
    }

    /// Whether there is one to look at.
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    /// Has `tell` hear of each that has ended, by its place, until it says
    /// true, once.
    pub fn look(&mut self, is_there: impl Fn(CSlot) -> bool, mut tell: impl FnMut(usize) -> bool) {
        for (i, grant) in self.0.iter_mut().enumerate() {
            if grant.is_some_and(|g| !is_there(g)) && tell(i) {
                *grant = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_session::testing::Node;

    #[test]
    fn each_end_is_told_until_it_was_heard() {
        let k = Node::new().process();
        let grants = [1, 2].map(|n| k.slot(n));
        let mut m = Managers::<3>::new(grants);
        assert!(!m.is_empty());
        m.look(|_| true, |i| panic!("{i} is there"));
        let gone = |g: CSlot| g.address != grants[1].address;
        for heard in [false, true] {
            let mut told = [0; 3];
            m.look(gone, |i| {
                told[i] += 1;
                heard
            });
            assert_eq!(told, [0, 1, 0]);
        }
        m.look(gone, |i| panic!("{i} was told already"));
        m.look(|_| false, |_| true);
        assert!(m.is_empty());
    }
}
