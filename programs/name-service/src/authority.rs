// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's authority in a test build: the one that the kernel argument
//! `root.names.test-node` gives. **No production image has this module.** On a
//! node the key service knows the authority, and its client takes this place
//! (ADR 0078, rule 11).
//!
//! The storage server of a test build has sequence numbers for one authority
//! alone, `aspis_storage::test_start::AUTHORITY`, so a run gives that one.
//!
//! **A key service may take minutes to find its keys.** So with
//! `root.names.test-node-after` the authority comes that many milliseconds
//! after the service has answered a client for the first time. It isn't
//! counted from the service's start, since a client on a slow machine could
//! come too late to see a node without an authority.

use core::cell::Cell;

use aspis_driver::Process;
use aspis_names::start::Authority;
use aspis_object_id::Uuid;
use aspis_session::{Kernel as _, Rt};

/// What an image has that this module is in. `check-production` looks for it.
#[used]
static MARKER: [u8; 15] = *b"ASPIS-TEST-NODE";

/// The arguments' names after `root.names.`, which are also the variables'.
const ARGUMENT: &str = "test-node";
const AFTER: &str = "test-node-after";

/// What the arguments say.
pub struct TestNode<'c> {
    node: Option<Uuid>,
    /// How long after `from` it comes, in counts of the clock.
    after: Option<u64>,
    from: &'c Cell<Option<u64>>,
    kernel: Rt,
}

impl<'c> TestNode<'c> {
    /// The node has no authority, and never gets one, unless [`ARGUMENT`] says
    /// one: 32 hexadecimal digits, of a UUID of version 8 (ADR 0070). `from`
    /// is the count at which a client had the first answer, for [`AFTER`].
    pub fn read(p: &Process<'_, '_>, from: &'c Cell<Option<u64>>) -> TestNode<'c> {
        let node = digits(p.text(ARGUMENT)).map(Uuid::from_octets);
        let ms: Option<u64> = p.text(AFTER).parse().ok();
        TestNode {
            node: node.filter(Uuid::is_v8),
            after: ms.map(|ms| p.caller.timing.counts(ms.saturating_mul(1_000_000))),
            from,
            kernel: p.caller.kernel,
        }
    }
}

fn digits(text: &str) -> Option<[u8; 16]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let pairs: &[[u8; 2]; 16] = pairs.try_into().ok()?;
    let digit = |octet: u8| char::from(octet).to_digit(16);
    let mut out = [0; 16];
    for (to, [high, low]) in out.iter_mut().zip(pairs) {
        // Two digits are less than 256.
        *to = (digit(*high)? << 4 | digit(*low)?) as u8;
    }
    Some(out)
}

impl Authority for TestNode<'_> {
    fn node(&mut self) -> Option<Uuid> {
        let is_here = match self.after {
            None => true,
            Some(after) => {
                let from = self.from.get();
                from.is_some_and(|from| self.kernel.now() >= from.saturating_add(after))
            }
        };
        self.node.filter(|_| is_here)
    }
}
