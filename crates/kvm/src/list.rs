// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The unordered lists C15 keeps (kernel specification K25): an object's
//! mapping records and its IPC-buffer registrations, doubly linked so a
//! member leaves in constant work (ADR 0052, rule 2).
//!
//! A list's head is two words in its owner's record, the first member and
//! the count ([`crate::object::List`]); each member keeps two link words,
//! the previous and the next member, 0 at the ends.

use crate::PhysWords;

/// Pushes `node`, whose links are at `node + links`, at the head of the list
/// whose head is at `head`.
pub fn push<M: PhysWords>(mem: &mut M, head: u64, node: u64, links: u64) {
    let first = mem.read(head);
    mem.write(node + links, 0);
    mem.write(node + links + 8, first);
    if first != 0 {
        mem.write(first + links, node);
    }
    mem.write(head, node);
    let n = mem.read(head + 8);
    mem.write(head + 8, n + 1);
}

/// Takes `node` out of the list whose head is at `head`, and clears its
/// links.
pub fn remove<M: PhysWords>(mem: &mut M, head: u64, node: u64, links: u64) {
    let prev = mem.read(node + links);
    let next = mem.read(node + links + 8);
    if prev == 0 {
        mem.write(head, next);
    } else {
        mem.write(prev + links + 8, next);
    }
    if next != 0 {
        mem.write(next + links, prev);
    }
    mem.write(node + links, 0);
    mem.write(node + links + 8, 0);
    let n = mem.read(head + 8);
    mem.write(head + 8, n.saturating_sub(1));
}

/// The member after `node`, 0 at the end.
pub fn next<M: PhysWords>(mem: &M, node: u64, links: u64) -> u64 {
    mem.read(node + links + 8)
}
