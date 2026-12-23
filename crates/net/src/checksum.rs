// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The Internet checksum (RFC 1071), over the pseudo-header of RFC 8200,
//! section 8.1.

use core::net::Ipv6Addr;

/// The next-header number of ICMPv6.
pub(crate) const ICMPV6: u8 = 58;
/// The next-header number of UDP.
pub(crate) const UDP: u8 = 17;
/// The next-header number of TCP.
pub(crate) const TCP: u8 = 6;

/// The ones' complement of the ones' complement sum of `parts`, in order.
/// Each part starts at an even place, and one of odd length counts as if a
/// zero octet followed it.
fn complement(parts: &[&[u8]]) -> u16 {
    // Even 2^48 words don't overflow this.
    let mut sum: u64 = 0;
    for part in parts {
        let (words, rest) = part.as_chunks::<2>();
        for word in words {
            sum += u64::from(u16::from_be_bytes(*word));
        }
        if let [last] = rest {
            sum += u64::from(*last) << 8;
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // At most 0xffff now, so nothing is cut off.
    !(sum as u16)
}

/// The checksum of an upper layer's packet: its header, whose checksum
/// field counts as it stands, and its data, whose lengths together are the
/// packet's. The field is zero while a checksum is made. Over a packet that
/// has its checksum the answer is zero exactly when the checksum is right.
pub fn upper_layer(
    source: &Ipv6Addr,
    destination: &Ipv6Addr,
    next_header: u8,
    header: &[u8],
    data: &[u8],
) -> u16 {
    // A packet's length has 32 bits here. A slice that is longer isn't one,
    // and its checksum means nothing.
    let length = (header.len() as u32).wrapping_add(data.len() as u32);
    complement(&[
        &source.octets(),
        &destination.octets(),
        &length.to_be_bytes(),
        &[0, 0, 0, next_header],
        header,
        data,
    ])
}
