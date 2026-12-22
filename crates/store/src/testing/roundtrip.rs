// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Decoding and encoding again (ADR 0068, rule 5).
//!
//! Each function decodes its input, and if it is accepted, builds the
//! block again from the decoded values alone and compares every octet. A
//! difference is a panic. Each gives the refusal the input met.

use std::boxed::Box;

use crate::{
    BLOCK_SIZE,
    format::{
        Refusal, Volume,
        log::{Item, LogRef, LogWriter, Position},
        node::{Content, NodeMut, NodeRef},
        root::Root,
    },
};

/// Compares without printing two blocks.
fn same(a: &[u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    if let Some(at) = a.iter().zip(b).position(|(a, b)| a != b) {
        panic!(
            "the round trip changed octet {at} from {} to {}",
            a[at], b[at]
        );
    }
}

/// A tree node.
pub fn node(octets: &[u8]) -> Result<(), Refusal> {
    let node = NodeRef::check(octets)?;
    let mut block = Box::new([0; BLOCK_SIZE]);
    let mut again = NodeMut::init(
        &mut block,
        &node.uuid(),
        node.level(),
        node.address(),
        node.generation(),
    );
    let mut count = 0;
    for (index, (key, content)) in node.entries().enumerate() {
        let put = match &content {
            Content::Child(p) => again.put_child(&key, p),
            Content::Record(v) => again.put_record(&key, v),
        };
        assert_eq!(put, Ok(index));
        assert_eq!(node.search(&key), Ok(index));
        assert_eq!(node.entry(index), Some((key, content)));
        count += 1;
    }
    assert_eq!(count, node.count());
    same(octets, &*block);
    Ok(())
}

/// A root record read from `slot`.
pub fn root(octets: &[u8], slot: usize) -> Result<(), Refusal> {
    let mut root = Box::new(Root::ZERO);
    *root.octets_mut() = octets.try_into().map_err(|_| Refusal::Length)?;
    root.check(slot)?;
    let mut again = Box::new(Root::ZERO);
    again.init();
    again.set_fields(&root.fields()).expect("the fields");
    for (authority, mark) in root.counters() {
        again.set_mark(&authority, mark).expect("the counter");
    }
    again.set_seed(root.seed());
    again.set_genesis(root.genesis()).expect("the genesis");
    again.seal();
    assert_eq!(root.log(), again.log());
    same(octets, again.octets());
    Ok(())
}

/// The log block that belongs at `position`.
pub fn log(octets: &[u8], volume: &Volume, position: &Position) -> Result<(), Refusal> {
    let log = LogRef::check(octets, volume, position)?;
    let mut block = Box::new([0; BLOCK_SIZE]);
    let mut again = LogWriter::new(&mut block, &volume.uuid, position, log.is_first());
    for item in log.items() {
        match item {
            Item::Record(key, value) => again.record(&key, &value),
            Item::Counter(authority, mark) => again.counter(&authority, mark),
        }
        .expect("the item");
    }
    let next = again.finish(log.next_address(), log.is_last());
    assert_eq!(next, Ok(log.next()));
    same(octets, &*block);
    Ok(())
}
