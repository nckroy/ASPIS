// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The objects above an object: the levels, a circle, and a directory that
//! nobody told of.

mod common;

use aspis_object_id::{Class, ObjectId};
use aspis_policy::{
    Denial, No, limits,
    parents::{Directory, Parents, Table, ancestors},
};
use common::{id, object};

const KIND: &str = "aspis.directory";

fn directory(n: u64) -> ObjectId {
    id(0x50_0000 + n, Class::DIRECTORY)
}

const fn in_(parent: Option<ObjectId>) -> Directory<'static> {
    Directory { kind: KIND, parent }
}

/// Directories 1 to `n`, each in the next.
fn chain(n: u64) -> Table {
    let mut table = Table::new();
    for i in 1..=n {
        table.put(directory(i), &in_((i < n).then(|| directory(i + 1))));
    }
    table
}

fn above(direct: &[ObjectId], table: &Table) -> Result<Vec<ObjectId>, No> {
    let direct = direct.iter().map(|id| (KIND, *id));
    let found = ancestors(&object(1), direct, table)?;
    Ok(found.iter().map(|a| a.id).collect())
}

#[test]
fn an_object_has_64_levels_above_it() {
    assert_eq!(limits::PARENT_LEVELS, 64);
    // Without a parent the table isn't asked.
    assert_eq!(above(&[], &Table::new()), Ok(vec![]));
    let all: Vec<_> = (1..=64).map(directory).collect();
    assert_eq!(above(&all[..1], &chain(64)), Ok(all.clone()));
    assert_eq!(above(&all[..1], &chain(65)), Err(No::Limit));
    // By any of its parents.
    assert_eq!(
        above(&[directory(60), directory(1)], &chain(65)),
        Err(No::Limit)
    );
    // The levels are counted from each parent, and each object comes once.
    let two = above(&[directory(60), directory(1)], &chain(64)).unwrap();
    assert_eq!(two.len(), 64);
    assert_eq!(two[..2], [directory(60), directory(61)]);
}

#[test]
fn a_directory_that_isnt_there_denies() {
    let no = Err(No::Denied(Denial::Parent));
    assert_eq!(above(&[directory(1)], &Table::new()), no);
    let mut table = chain(5);
    assert_eq!(above(&[directory(1), directory(9)], &table), no);
    // In the middle, and at the top.
    for gone in [3, 5] {
        let mut table = table.clone();
        table.remove(&directory(gone));
        assert_eq!(above(&[directory(1)], &table), no);
    }
    // One that is said to be of another type than it is.
    let wrong = ancestors(&object(1), [("aspis.file", directory(1))], &table);
    assert_eq!(wrong.map(|a| a.len()), Err(No::Denied(Denial::Parent)));
    // A directory that moved.
    assert_eq!(
        table.directory(&directory(2)),
        Some(in_(Some(directory(3))))
    );
    table.put(directory(2), &in_(None));
    assert_eq!(above(&[directory(1)], &table).unwrap().len(), 2);
    assert_eq!((table.len(), table.is_empty()), (5, false));
}

#[test]
fn a_circle_is_a_limit() {
    for n in [1, 2, 5, 64] {
        let mut table = chain(n);
        table.put(directory(n), &in_(Some(directory(1))));
        assert_eq!(above(&[directory(1)], &table), Err(No::Limit));
    }
    // An object isn't above itself, though its own place isn't in the
    // table's circle.
    let mut table = chain(3);
    table.put(directory(3), &in_(Some(object(1))));
    table.put(object(1), &in_(None));
    assert_eq!(above(&[directory(1)], &table), Err(No::Limit));
    assert_eq!(above(&[object(1)], &table), Err(No::Limit));
}
