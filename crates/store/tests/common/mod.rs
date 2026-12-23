// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: the sample blocks, and a volume's history.

#![allow(dead_code)]

pub mod history;

use aspis_object_id::ObjectId;
use aspis_store::{BlockDevice, Source, Store, testing::Committed};

#[allow(unused_imports)]
pub use aspis_store::testing::samples::*;

/// Which of these a volume's objects are, by their commits and sizes. The
/// caller compares the rest.
pub fn holds<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    states: &[Committed],
) -> Committed {
    let found = summary(store);
    let of = |state: &Committed| -> Vec<(ObjectId, u64, u64)> {
        let objects = state.iter();
        objects
            .map(|(id, (_, v))| (*id, v.commits, v.size))
            .collect()
    };
    let state = states.iter().find(|s| of(s) == found);
    state.expect("not what was committed").clone()
}

/// Every object's ID, commits and size.
fn summary<D: BlockDevice, S: Source>(store: &mut Store<'_, D, S>) -> Vec<(ObjectId, u64, u64)> {
    let mut found = Vec::new();
    while let Some((id, stat)) = store
        .next_object(found.last().map(|f: &(_, _, _)| f.0))
        .unwrap()
    {
        found.push((id, stat.commits, stat.size));
    }
    found
}
