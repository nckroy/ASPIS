// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test picture's checksums. This file needs nothing else, so the boot test
//! in `xtask` has it too, by its path.

/// A screen's width and height, and the [`checksum`] of it after each of
/// `SCENES`, with the console's real letters and blue in each pixel's first
/// octet.
///
/// They are the same however this crate is built, on every machine: in the
/// host's tests, and in the boot test's program and on its screen. **If one
/// changes, look at the picture before the number** (`crates/svg/tests/picture.rs`
/// writes it into a file).
pub const CHECKSUMS: [((u32, u32), [u64; 6]); 2] = [
    (
        (800, 600),
        [
            0x6a25e367ea7d2394,
            0x6faeb5a9feb57229,
            0x37b18d8f087af47a,
            0x346fa4987c4bc72c,
            0x280052806f65ed2e,
            0xbc76f2740ce92b4f,
        ],
    ),
    (
        (1024, 768),
        [
            0xe613fddb584cf3dc,
            0x89d4d723c29b2521,
            0xdbb894eb109ea0c2,
            0x364675c369cad460,
            0x289dc18cc8be12a2,
            0xdd4ea3051f980315,
        ],
    ),
];

/// FNV-1a with 64 bits, of a picture's octets, row by row.
pub fn checksum(octets: impl IntoIterator<Item = u8>) -> u64 {
    (octets.into_iter()).fold(0xcbf2_9ce4_8422_2325, |hash, octet| {
        (hash ^ u64::from(octet)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}
