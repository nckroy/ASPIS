// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's authority in a test build: the one that the kernel argument
//! `root.names.test-node` gives. **No production image has this module.** On a
//! node the key service knows the authority, and its client takes this place
//! (ADR 0078, rule 11).
//!
//! The storage server of a test build has sequence numbers for one authority
//! alone, `aspis_storage::test_start::AUTHORITY`, so a run gives that one.

use aspis_names::start::Authority;
use aspis_object_id::Uuid;

/// What an image has that this module is in. `check-production` looks for it.
#[used]
static MARKER: [u8; 15] = *b"ASPIS-TEST-NODE";

/// The argument's name after `root.names.`, which is also the variable's.
pub const ARGUMENT: &str = "test-node";

/// What the argument says.
pub struct TestNode(Option<Uuid>);

impl TestNode {
    /// `text` is the value of [`ARGUMENT`]. The node has no authority, and
    /// never gets one, unless that is one: 32 hexadecimal digits, of a UUID
    /// of version 8 (ADR 0070).
    pub fn read(text: &str) -> TestNode {
        TestNode(digits(text).map(Uuid::from_octets).filter(Uuid::is_v8))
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

impl Authority for TestNode {
    fn node(&mut self) -> Option<Uuid> {
        self.0
    }
}
