// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Protecting packets (RFC 9001, section 5), without quinn's types.

use alloc::vec::Vec;

use aspis_crypto::aead;
use rustls::quic::{HeaderProtectionKey, Keys, PacketKey, Side, Suite, Version};

use crate::provider::INITIAL_ONLY_AES_128_GCM;

/// The keys of Initial packets, from the connection ID that the client chose
/// (RFC 9001, section 5.2). They are AES-128-GCM's, and public.
pub fn initial_keys(cid: &[u8], of_client: bool) -> Keys {
    let side = if of_client {
        Side::Client
    } else {
        Side::Server
    };
    #[expect(
        clippy::expect_used,
        reason = "the suite is a constant that has keys for QUIC"
    )]
    let suite = Suite::try_from(&INITIAL_ONLY_AES_128_GCM).expect("QUIC's keys");
    Keys::initial(Version::V1, suite, cid, side)
}

/// The integrity tag of a Retry packet (RFC 9001, section 5.8), from the
/// connection ID that the client chose and the packet without its tag.
pub fn retry_tag(cid: &[u8], packet: &[u8]) -> [u8; aead::TAG_LEN] {
    const KEY: [u8; 16] = 0xbe0c_690b_9f66_575a_1d76_6b54_e368_c84e_u128.to_be_bytes();
    const NONCE: [u8; 12] = [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    ];
    let length = [u8::try_from(cid.len()).unwrap_or(u8::MAX)];
    let pseudo_packet: Vec<u8> = [&length, cid, packet].concat();
    // Nothing is encrypted, so no length is over the cipher's limit.
    aead::Aes128GcmKey::from_bytes(&KEY)
        .seal_in_place(&NONCE, &pseudo_packet, &mut [])
        .unwrap_or_default()
}

/// Encrypts a packet in place: a header, a payload, and room for the tag.
/// `None` if there is no room, and then the packet must not be sent.
pub fn seal(
    key: &dyn PacketKey,
    packet_number: u64,
    packet: &mut [u8],
    header_len: usize,
) -> Option<()> {
    let (header, rest) = packet.split_at_mut_checked(header_len)?;
    let (payload, tag) = rest.split_last_chunk_mut::<{ aead::TAG_LEN }>()?;
    let sealed = key.encrypt_in_place(packet_number, header, payload, None);
    tag.copy_from_slice(sealed.ok()?.as_ref());
    Some(())
}

/// The first octet, the packet number's four and the sample after them (RFC
/// 9001, section 5.4.2).
fn header_parts(
    offset: usize,
    packet: &mut [u8],
    sample: usize,
) -> Option<(&mut u8, &mut [u8], &[u8])> {
    let (header, rest) = packet.split_at_mut_checked(offset.checked_add(4)?)?;
    let (first, header) = header.split_first_mut()?;
    let number = header.get_mut(offset.checked_sub(1)?..)?;
    Some((first, number, rest.get(..sample)?))
}

/// Puts the header's mask on (RFC 9001, section 5.4.1). `offset` is where
/// the packet number begins. A packet that is too short for a sample stays
/// as it is; QUIC sends none so short.
pub fn mask(key: &dyn HeaderProtectionKey, offset: usize, packet: &mut [u8]) {
    if let Some((first, number, sample)) = header_parts(offset, packet, key.sample_len()) {
        let _ = key.encrypt_in_place(sample, first, number);
    }
}

/// Takes the header's mask off. A packet that is too short for a sample
/// stays as it is, and then doesn't decrypt.
pub fn unmask(key: &dyn HeaderProtectionKey, offset: usize, packet: &mut [u8]) {
    if let Some((first, number, sample)) = header_parts(offset, packet, key.sample_len()) {
        let _ = key.decrypt_in_place(sample, first, number);
    }
}
