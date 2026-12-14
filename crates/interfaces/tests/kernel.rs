// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `[kernel]` interfaces' buffer-borne layouts against what the kernel
//! writes (kernel specification, "The private ABI"): where the kernel already writes a listing
//! in its own word layout, the generated codec reads it field for field.
//! And every buffer-borne value fits the message area from
//! `kipc::msg::buffer::BUFFER_WORDS` to the user-data word (K28).

use aspis_interfaces::aspis::kernel::{address_space, cnode, job, log_ring, thread};
use idl_rt::kernel::{Text, WORD, encode};
use kipc::msg::buffer;

/// The octets of the words `ws`, as the kernel writes them.
fn octets(ws: &[u64]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// The room a buffer-borne value has: the message area from the first
/// buffer word up to the user-data word.
const ROOM: usize = (buffer::USER_DATA - buffer::BUFFER_WORDS) as usize;

#[test]
fn the_room_is_116_words() {
    assert_eq!(ROOM, 928);
    assert_eq!(ROOM / WORD, 116);
}

/// address_space/list: kvm's six-word descriptions (K41).
#[test]
fn mapping_descriptions_are_kvms() {
    use kvm::mapping::{Description, MAX_LISTED, listed};
    let m = address_space::v1::buffer::decode_list(&octets(&[]), 0).unwrap();
    assert_eq!(m.capacity(), MAX_LISTED);
    // Two descriptions, as kvm's describe writes them.
    let flags = 0b011 | listed::PAGER_BACKED << listed::KIND_SHIFT | listed::IMMUTABLE;
    let d: [Description; 2] = [
        [0x4000_0000, 3, 7, flags, 1_000, 0xbad0],
        [0x5000_0000, 1, 0, 1, u64::MAX, 0],
    ];
    let words: Vec<u64> = d.iter().flatten().copied().collect();
    let got = address_space::v1::buffer::decode_list(&octets(&words), 2).unwrap();
    let e = got.as_slice()[0];
    assert_eq!(
        (
            e.address,
            e.pages,
            e.offset,
            e.flags,
            e.fetch_timeout,
            e.pager_badge
        ),
        (0x4000_0000, 3, 7, flags, 1_000, 0xbad0)
    );
    assert_eq!(got.as_slice()[1].fetch_timeout, u64::MAX);
    const { assert!(MAX_LISTED * size_of::<Description>() <= ROOM) };
}

/// job/info: the 14 account words, then each core's budget and period
/// (`kernel/src/job/syscall.rs`'s `info`).
#[test]
fn job_details_are_the_kernels() {
    let mut words: Vec<u64> = (1..=14).collect();
    for c in 0..kjob::CORES as u64 {
        words.extend([100 + c, 200 + c]);
    }
    let d = job::v1::buffer::decode_info(&octets(&words)).unwrap();
    assert_eq!((d.free, d.frames, d.limit, d.flags), (1, 2, 9, 12));
    assert_eq!((d.bound_reserved, d.bound_borrowed), (13, 14));
    assert_eq!(d.shares.len(), kjob::CORES);
    assert_eq!((d.shares[7].budget, d.shares[7].period), (107, 207));
    assert!(octets(&words).len() <= ROOM);
}

/// job's listings: two-word pieces and threads, seven-word children, and
/// the kernel's bounds, which `kernel/src/job/syscall.rs` declares.
#[test]
fn job_listings_are_the_kernels() {
    let src = include_str!("../../../kernel/src/job/syscall.rs");
    assert!(src.contains("pub const MAX_LISTED: usize = 16;"));
    assert!(src.contains("pub const MAX_CHILDREN: usize = 8;"));
    let p =
        job::v1::buffer::decode_list_pieces(&octets(&[0x8000, 12 | 2 << 8 | 1 << 16]), 1).unwrap();
    assert_eq!(p.capacity(), 16);
    assert_eq!(p.as_slice()[0].shape >> 8 & 0xff, 2);
    let t = job::v1::buffer::decode_list_threads(&octets(&[5, 1 | 3 << 8 | 2 << 16]), 1).unwrap();
    assert_eq!(t.capacity(), 16);
    assert_eq!((t.as_slice()[0].join, t.as_slice()[0].state >> 16), (5, 2));
    let c = job::v1::buffer::decode_list_children(&octets(&[9, 1, 0, 4, 5, 6, 7]), 1).unwrap();
    assert_eq!(c.capacity(), 8);
    let e = c.as_slice()[0];
    assert_eq!((e.join, e.depth, e.limit, e.subtree), (9, 1, 6, 7));
    // The path: a count of at most 32, then a join number per level.
    let mut out = [0u8; ROOM];
    let n = job::v1::buffer::encode_list_threads(&[3, 4], &mut out).unwrap();
    assert_eq!(out[..n], octets(&[2, 3, 4])[..]);
    assert!(job::v1::buffer::encode_list_threads(&[0; 33], &mut out).is_err());
    // list_children takes the same path, by its own encoder.
    let n = job::v1::buffer::encode_list_children(&[3, 4], &mut out).unwrap();
    assert_eq!(out[..n], octets(&[2, 3, 4])[..]);
    assert!(job::v1::buffer::encode_list_children(&[0; 33], &mut out).is_err());
    // A path of exactly 32 joins, `path`'s bound and the kernel's deepest
    // job (`kjob::MAX_DEPTH`), is a count word and the joins, in order; a
    // 33rd is refused before any octet is written; and a buffer one octet
    // short overflows rather than panics.
    assert_eq!(kjob::MAX_DEPTH, 32);
    let full: Vec<u64> = (1..=32).collect();
    let mut want = vec![32];
    want.extend(&full);
    for encode_path in [
        job::v1::buffer::encode_list_threads,
        job::v1::buffer::encode_list_children,
    ] {
        let mut out = [0xa5u8; ROOM];
        let n = encode_path(&full, &mut out).unwrap();
        assert_eq!(out[..n], octets(&want)[..]);
        assert!(out[n..].iter().all(|&o| o == 0xa5));
        let mut long = full.clone();
        long.push(33);
        let mut out = [0xa5u8; ROOM];
        assert!(encode_path(&long, &mut out).is_err());
        assert!(out.iter().all(|&o| o == 0xa5));
        let mut short = [0u8; 33 * WORD - 1];
        assert!(encode_path(&full, &mut short).is_err());
    }
    // A full page of each listing decodes.
    assert!(job::v1::buffer::decode_list_threads(&[0; 16 * 2 * WORD], 16).is_ok());
    assert!(job::v1::buffer::decode_list_children(&[0; 8 * 7 * WORD], 8).is_ok());
    const { assert!(8 * 7 * WORD <= ROOM) };
}

/// thread's registers, and cnode/copy_table's layout, fit the room.
#[test]
fn registers_and_layouts_fit() {
    let mut out = [0u8; ROOM];
    let r = thread::v1::plain::Registers::default();
    assert_eq!(
        thread::v1::buffer::encode_write_registers(&r, &mut out),
        Ok(35 * WORD)
    );
    let l = [cnode::v1::plain::CnodeLayout::default(); 16];
    assert_eq!(
        cnode::v1::buffer::encode_copy_table(&l, &mut out),
        Ok((1 + 16 * 5) * WORD)
    );
    assert!(cnode::v1::buffer::encode_copy_table(&[l[0]; 17], &mut out).is_err());
}

/// A log record round-trips through the stream item's codec.
#[test]
fn a_log_record_round_trips() {
    let r = log_ring::v1::plain::LogRecord {
        sequence: 41,
        ticks: 1_000,
        level: log_ring::v1::types::Level::WARNING,
        cpu: 3,
        tag: Text::new("vm").unwrap(),
        text: Text::new("page fault at 0x1000").unwrap(),
    };
    let mut out = [0u8; 1088];
    let n = encode(&r, &mut out).unwrap();
    assert_eq!(n, (4 + 1 + 1 + 1 + 3) * WORD);
    assert_eq!(log_ring::v1::buffer::decode_read_item(&out[..n]), Ok(r));
}

/// The info word a receive returns in x1 (K28), exhaustively: for labels
/// 0, 1 and the largest, every one of the 65,536 values of the low 16 bits,
/// against the set of words the kernel's writers can put there. The
/// runtime's strict reader, `MessageInfo::received`, must take exactly
/// those, with their fields, and refuse every other as malformed.
///
/// The set is built from the writers, not from the reader:
///
/// - A message or a reply (`kernel/src/ipc/message.rs`'s `message`) is
///   `Info::decode(sent).as_sent(both).received(count, unwrapped)`, encoded
///   by `kipc::msg::Info::encode`. The sent word passed `Info::for_send`,
///   which refuses a length over 960 (and a receive-only bit), so the
///   length is 0 to 960, and `as_sent` only shortens it (K28, "Copying").
///   The label is copied unchanged (K28, "The info word").
/// - `count` is `kcap::transfer::transfer_checked`'s count, at most the
///   three `cap_count` allows. Its unwrapped mask sets bit i only for a
///   capability at position i that it processed and counted, in order,
///   stopping at the first failure, so every bit is below the count; and
///   each position below it may be either unwrapped or transferred (ADR
///   0054, rule 7; K28: "with bits only below the count transferred").
/// - A message the kernel sends itself (a fault or a pager message) has
///   label 0 and no capabilities: a subset of the above.
/// - A bound eventcount's advance is `Info::advance()`, the advance bit
///   alone (ADR 0053, rule 5; K28).
#[test]
fn the_runtime_reads_exactly_the_info_words_the_kernel_writes() {
    use idl_rt::kernel::MessageInfo;
    use kipc::msg::Info;
    for label in [0, 1, Info::MAX_LABEL] {
        let mut written: Vec<Option<Info>> = vec![None; 1 << 16];
        let mut put = |k: Info| {
            let w = k.encode();
            assert_eq!(w >> 16, label, "{k:?}");
            written[(w & 0xffff) as usize] = Some(k);
        };
        for len in 0..1u64 << 10 {
            // The sender names three capabilities; the transfer decides how
            // many arrive.
            let Ok(sent) = Info::for_send(label << 16 | 3 << 10 | len) else {
                assert!(len > kipc::MAX_LEN, "the kernel refused {len} octets");
                continue;
            };
            for both in [true, false] {
                let s = sent.as_sent(both);
                let most = kipc::msg::cap_count(&s, both) as u8;
                for count in 0..=most {
                    for unwrapped in 0..1u8 << count {
                        put(s.received(count, unwrapped));
                    }
                }
            }
        }
        if label == 0 {
            put(Info::advance());
        }
        let mut taken = 0;
        for low in 0..1u64 << 16 {
            let w = label << 16 | low;
            match (MessageInfo::received(w), written[low as usize]) {
                (Ok(m), Some(k)) => {
                    taken += 1;
                    assert_eq!(
                        (m.label, m.length, m.caps, m.unwrapped, m.advance),
                        (k.label, k.len, k.caps, k.unwrapped, k.advance),
                        "{w:#x}"
                    );
                }
                (Err(_), None) => {}
                (got, want) => panic!("{w:#x}: read {got:?}, the kernel writes {want:?}"),
            }
        }
        // 961 lengths, times the 1 + 2 + 4 + 8 masks below counts 0 to 3,
        // and the advance with label 0.
        assert_eq!(taken, 961 * 15 + usize::from(label == 0), "label {label}");
    }
}
