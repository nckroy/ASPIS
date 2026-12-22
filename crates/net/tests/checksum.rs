// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The checksum, against RFC 1071 and a second implementation.

use core::net::Ipv6Addr;

use aspis_net::{
    checksum::upper_layer,
    testing::{FAR, GLOBAL, checksum},
};

/// RFC 1071, section 3: these octets sum to 0xddf2. The pseudo-header of
/// two addresses `::` and next header 0 adds the length, 8.
#[test]
fn the_rfcs_example() {
    let octets = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    let zero = Ipv6Addr::UNSPECIFIED;
    assert_eq!(upper_layer(&zero, &zero, 0, &octets, &[]), !(0xddf2 + 8));
    // The same octets, as a header and data.
    assert_eq!(
        upper_layer(&zero, &zero, 0, &octets[..4], &octets[4..]),
        !(0xddf2 + 8)
    );
}

#[test]
fn it_agrees_with_the_second_one_at_every_length() {
    let octets: Vec<u8> = (0..1500u32).map(|i| (i * 167 + 13) as u8).collect();
    for length in 0..=octets.len() {
        let part = &octets[..length];
        assert_eq!(
            upper_layer(&FAR, &GLOBAL, 17, part, &[]),
            checksum(FAR, GLOBAL, 17, part),
            "{length}"
        );
    }
    let ones = vec![0xff; 65_535];
    assert_eq!(
        upper_layer(&FAR, &GLOBAL, 58, &ones, &[]),
        checksum(FAR, GLOBAL, 58, &ones)
    );
}
