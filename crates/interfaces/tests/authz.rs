// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service's three interfaces fit the buffers it has
//! (C30a). A server whose method may have a longer request than its room, a
//! longer answer than its reply buffers, or a longer kept answer than the
//! reply cache doesn't start, so this is found here and not on a node.

use aspis_interfaces::aspis::{audit::v1 as audit, authz::v1 as authz, tree::v1 as tree};
use idl_rt::meta::{InterfaceMeta, MethodMeta};

/// The room for a request.
const ROOM: u64 = 176 * 1024;
/// A reply buffer, which the answer's header shares.
const REPLY_BUFFER: u64 = 12 * 1024;
/// Room for a header: more than any that these methods' messages have. An
/// answer's is one word.
const HEADER: u64 = 128;
/// The longest answer that the server keeps for a repeat.
const KEPT: u64 = 960;

const ALL: [&InterfaceMeta; 3] = [&authz::META, &tree::META, &audit::META];

fn methods() -> impl Iterator<Item = (String, &'static MethodMeta)> {
    ALL.into_iter().flat_map(|i| {
        let named = |m: &'static MethodMeta| (format!("{}/{}", i.name, m.name), m);
        i.methods.iter().map(named)
    })
}

#[test]
fn every_body_fits_its_buffer() {
    let (mut kept, mut lent) = (Vec::new(), 0);
    for (name, m) in methods() {
        let answer = m.reply.expect("no method here is one-way").max;
        assert!(m.stream.is_none(), "{name}");
        println!("{name}: request {}, answer {answer}", m.request.max);
        assert!(m.request.max + HEADER <= ROOM, "{name}");
        assert!(answer + HEADER <= REPLY_BUFFER, "{name}");
        // The server keeps the answer of a method that may not run twice.
        if !m.readonly && !m.idempotent {
            assert!(answer + HEADER <= KEPT, "{name}");
            kept.push(name);
        } else {
            lent += 1;
        }
    }
    let writes = ["submit", "found", "replace_key", "set_crl", "settle"];
    assert_eq!(kept, writes.map(|m| format!("aspis.authz/{m}")));
    assert_eq!(lent, 2 + 8 + 3);
}

/// The two bounds that a careless change would break first.
#[test]
fn the_longest_two() {
    let of = |name: &str| methods().find(|(n, _)| n == name).unwrap().1;
    let found = of("aspis.authz/found").request.max;
    let submit = of("aspis.authz/submit").request.max;
    let replace = of("aspis.authz/replace_key").request.max;
    assert!(found > submit.max(replace), "{found}, {submit}, {replace}");
    // `prove` has the longest answer: a proof and a node's record.
    let prove = of("aspis.tree/prove").reply.unwrap().max;
    let longest = methods().map(|(_, m)| m.reply.unwrap().max).max();
    assert_eq!(longest, Some(prove));
}
