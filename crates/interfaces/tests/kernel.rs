// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `[kernel]` interfaces' buffer-borne layouts against what the kernel
//! writes (kernel specification, "The private ABI"): where the kernel already writes a listing
//! in its own word layout, the generated codec reads it field for field.
//! And every buffer-borne value fits the message area from
//! `kipc::msg::buffer::BUFFER_WORDS` to the user-data word (K28).

use aspis_interfaces::aspis::kernel::{address_space, cnode, device, job, log_ring, thread};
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

/// device/faults' reason and device/map's access: the SMMU's event numbers,
/// each one the kernel names and no other, and kvm's access word (K88).
#[test]
fn a_faults_reason_is_the_smmus_event() {
    use aspis_ksmmu::event::Kind as E;
    use device::v1::types::{Access, FaultReason as R};
    let named = [
        (R::UNSUPPORTED, E::UnsupportedTransaction),
        (R::BAD_STREAM, E::BadStreamId),
        (R::STREAM_FETCH, E::StreamEntryFetch),
        (R::BAD_STREAM_ENTRY, E::BadStreamEntry),
        (R::TRANSLATION_REQUEST, E::TranslationRequest),
        (R::STREAM_DISABLED, E::StreamDisabled),
        (R::ALREADY_TRANSLATED, E::AlreadyTranslated),
        (R::BAD_SUBSTREAM, E::BadSubstreamId),
        (R::CONTEXT_FETCH, E::ContextFetch),
        (R::BAD_CONTEXT, E::BadContext),
        (R::TABLE_WALK, E::WalkAbort),
        (R::TRANSLATION, E::Translation),
        (R::ADDRESS_SIZE, E::AddressSize),
        (R::ACCESS_FLAG, E::AccessFlag),
        (R::PERMISSION, E::Permission),
        (R::TLB_CONFLICT, E::TlbConflict),
        (R::CONFIGURATION_CONFLICT, E::ConfigurationConflict),
        (R::PAGE_REQUEST, E::PageRequest),
    ];
    for (r, e) in named {
        assert_eq!(E::from_number(r.0), e);
    }
    for n in 0..=u8::MAX {
        let known = named.iter().any(|(r, _)| r.0 == n);
        assert_eq!(matches!(E::from_number(n), E::Other(_)), !known, "{n:#x}");
    }
    assert_eq!(R::NONE, R(0));
    for word in 0..=8u8 {
        let good = word == Access::READ.0 || word == Access::READ.0 | Access::WRITE.0;
        assert_eq!(kvm::args::dma_access(word.into()).is_ok(), good, "{word}");
    }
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

/// thread/read_debug: the words the kernel writes, `aspis_kdebug`'s
/// layout, decode as `debug_state`, every field in its place: a
/// breakpoint, a watchpoint of 4 octets for both accesses, the slots not
/// set, and the counts and step state.
#[test]
fn read_debug_is_kdebugs_layout() {
    use aspis_kdebug::counts::Counts;
    use aspis_kdebug::layout::{DEBUG_STATE_WORDS, SLOT_WORDS, SLOTS, debug_state_words};
    use aspis_kdebug::state::ThreadDebug;
    use thread::v1::types::{DebugKind, WatchAccess};
    assert_eq!(DEBUG_STATE_WORDS, 4 + SLOTS.len() * SLOT_WORDS);
    let counts = Counts {
        breakpoints: 6,
        watchpoints: 4,
    };
    let mut d = ThreadDebug::NONE;
    d.set_breakpoint(counts, 1, 0x40_1000).unwrap();
    d.set_watchpoint(counts, 2, 0x50_0004, 4, 3).unwrap();
    d.configure_stepping(5);
    d.steps_left = 3;
    let words = debug_state_words(&d, counts);
    let s = thread::v1::buffer::decode_read_debug(&octets(&words)).unwrap();
    assert_eq!((s.breakpoints, s.watchpoints), (6, 4));
    assert_eq!((s.step_interval, s.steps_left), (5, 3));
    for (k, (slot, &(kind, n))) in s.slots.iter().zip(&SLOTS).enumerate() {
        let want_kind = if k < 6 {
            DebugKind::BREAKPOINT
        } else {
            DebugKind::WATCHPOINT
        };
        assert_eq!((slot.kind, slot.number), (want_kind, n), "slot {k}");
        assert_eq!(kind as u8, want_kind.0);
        let want = match k {
            1 => (true, 0x40_1000, 0, WatchAccess(0)),
            8 => (true, 0x50_0004, 4, WatchAccess::BOTH),
            _ => (false, 0, 0, WatchAccess(0)),
        };
        assert_eq!(
            (slot.enabled, slot.address, slot.size, slot.access),
            want,
            "slot {k}"
        );
    }
    // The whole value, no more.
    assert!(thread::v1::buffer::decode_read_debug(&octets(&words[..63])).is_err());
}

/// thread/read_fp_registers and write_fp_registers: `aspis_kdebug`'s
/// words are `fp_registers`, each `v` register its low word first, and a
/// value the runtime encodes for a write is the registers the kernel
/// reads back.
#[test]
fn fp_registers_are_kdebugs_layout() {
    use aspis_kdebug::layout::{FP_WORDS, fp_from_words, fp_words};
    let q: [u128; 32] = core::array::from_fn(|i| {
        let i = i as u128;
        (0x1111_0000 + i) << 64 | (0x2222_0000 + i)
    });
    let words = fp_words(&q, 0x0800_0010, 0x0300_0000);
    let r = thread::v1::buffer::decode_read_fp_registers(&octets(&words)).unwrap();
    assert_eq!((r.v[0], r.v[1]), (0x2222_0000, 0x1111_0000));
    assert_eq!((r.v[62], r.v[63]), (0x2222_001f, 0x1111_001f));
    assert_eq!((r.fpsr, r.fpcr), (0x0800_0010, 0x0300_0000));

    let mut out = [0u8; ROOM];
    let n = thread::v1::buffer::encode_write_fp_registers(&r, &mut out).unwrap();
    assert_eq!(n, FP_WORDS * WORD);
    let back: [u64; FP_WORDS] = core::array::from_fn(|i| {
        u64::from_le_bytes(out[i * WORD..(i + 1) * WORD].try_into().unwrap())
    });
    assert_eq!(back, words);
    assert_eq!(fp_from_words(&back), (q, 0x0800_0010, 0x0300_0000));
}

/// The words `kernel/src/vm/debug.rs` writes for `data`: the octets,
/// little-endian in words, the last padded with zeros.
fn memory_words(data: &[u8]) -> Vec<u8> {
    let words: Vec<u64> = data
        .chunks(WORD)
        .map(|c| {
            let mut w = [0u8; WORD];
            w[..c.len()].copy_from_slice(c);
            u64::from_le_bytes(w)
        })
        .collect();
    octets(&words)
}

/// `n` nonzero octets, none alike within a word.
fn memory_data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8 + 1).collect()
}

/// address_space/read_memory: the kernel writes `data` from the first
/// buffer word, padded with zeros to a word, and returns its length in a
/// result word (`kernel/src/vm/debug.rs`'s `read_memory`). The decoder
/// takes 0 to 512 octets, kvm's `MAX_LENGTH`; refuses 513, a value cut
/// short, and a nonzero padding octet, which the kernel never writes (the
/// strict buffer decoders, call-language.md, "`[kernel]` interfaces"); and
/// ignores the octets past the value.
#[test]
fn read_memory_is_the_kernels_layout() {
    use address_space::v1::buffer::decode_read_memory;
    use idl_rt::kernel::Malformed;
    use kvm::debug::{MAX_LENGTH, range_ok};
    assert_eq!(MAX_LENGTH, 512);
    const { assert!(MAX_LENGTH <= ROOM) };
    let data = memory_data(MAX_LENGTH + 1);
    for n in [0, 1, 7, 8, 9, 511, 512] {
        let mut input = memory_words(&data[..n]);
        assert_eq!(input.len(), n.div_ceil(WORD) * WORD, "{n} octets");
        let got = decode_read_memory(&input, n as u64).unwrap();
        assert_eq!(got.as_slice(), &data[..n], "{n} octets");
        // The buffer is larger than the value: what follows is ignored.
        input.extend_from_slice(&[0xff; WORD]);
        let got = decode_read_memory(&input, n as u64).unwrap();
        assert_eq!(got.as_slice(), &data[..n], "{n} octets, more after");
    }
    // 0 decodes, as bytes<512> allows, though the kernel never returns
    // it: its range check refuses an empty access.
    assert!(range_ok(0x1000, 0).is_err());
    assert!(range_ok(0x1000, 512).is_ok());

    // 511 octets: one padding octet, which must be zero.
    let mut input = memory_words(&data[..511]);
    assert_eq!((input.len(), input[511]), (512, 0));
    input[511] = 1;
    assert_eq!(decode_read_memory(&input, 511), Err(Malformed));
    input[511] = 0x80;
    assert_eq!(decode_read_memory(&input, 511), Err(Malformed));
    // 1 octet: seven padding octets, the last one set.
    let mut input = memory_words(&data[..1]);
    input[WORD - 1] = 1;
    assert_eq!(decode_read_memory(&input, 1), Err(Malformed));

    // 513 is past the bound, however many octets follow; the kernel's
    // range check refuses it too.
    assert!(range_ok(0x1000, 513).is_err());
    let input = memory_words(&data[..513]);
    assert_eq!(input.len(), 520);
    assert_eq!(decode_read_memory(&input, 513), Err(Malformed));
    assert_eq!(decode_read_memory(&input, u64::MAX), Err(Malformed));

    // A length the octets don't reach: 512 with 511, and 511 with 504.
    assert_eq!(
        decode_read_memory(&memory_words(&data[..512])[..511], 512),
        Err(Malformed)
    );
    assert_eq!(
        decode_read_memory(&memory_words(&data[..511])[..504], 511),
        Err(Malformed)
    );
    assert_eq!(decode_read_memory(&[], 1), Err(Malformed));
}

/// address_space/write_memory: the runtime writes a length word, then
/// `data` padded with zeros to a word, which the kernel reads back
/// (`kernel/src/vm/debug.rs`'s `write_memory`). Over 512 octets, kvm's
/// `MAX_LENGTH`, is [`Overflow`](idl_rt::kernel::Overflow), as is a room
/// too small for the value.
#[test]
fn write_memory_is_the_kernels_layout() {
    use address_space::v1::buffer::encode_write_memory;
    use idl_rt::kernel::Overflow;
    use kvm::debug::{MAX_LENGTH, range_ok};
    const { assert!(WORD + MAX_LENGTH <= ROOM) };
    let data = memory_data(MAX_LENGTH + 1);
    for n in [1, 7, 8, 511, 512] {
        // A room full of ones, so the padding shows it was written.
        let mut out = [0xffu8; ROOM];
        let len = encode_write_memory(&data[..n], &mut out).unwrap();
        assert_eq!(len, WORD + n.div_ceil(WORD) * WORD, "{n} octets");
        // The kernel's reader: the length word, checked, then each word's
        // octets up to the length.
        let length = u64::from_le_bytes(out[..WORD].try_into().unwrap());
        assert_eq!(length, n as u64);
        assert!(range_ok(0x1000, length).is_ok());
        let body = &out[WORD..len];
        assert_eq!(body, &memory_words(&data[..n])[..], "{n} octets");
        assert!(body[n..].iter().all(|&o| o == 0), "{n} octets' padding");
        // Past the value, the room is untouched.
        assert!(out[len..].iter().all(|&o| o == 0xff));
    }
    let mut out = [0u8; ROOM];
    assert_eq!(encode_write_memory(&data[..513], &mut out), Err(Overflow));
    assert!(range_ok(0x1000, 513).is_err());
    // 512 octets need 65 words.
    let mut short = [0u8; WORD + MAX_LENGTH - 1];
    assert_eq!(encode_write_memory(&data[..512], &mut short), Err(Overflow));
    let mut exact = [0u8; WORD + MAX_LENGTH];
    assert_eq!(
        encode_write_memory(&data[..512], &mut exact),
        Ok(WORD + MAX_LENGTH)
    );
}

/// log_ring/write: the runtime writes a length word, then `text` padded
/// with zeros to a word, which the kernel reads back
/// (`kernel/src/syscall/log.rs`'s `write`; C19a). Over 512 octets, klog's
/// `MAX_USER_TEXT`, is [`Overflow`](idl_rt::kernel::Overflow).
#[test]
fn a_user_records_text_is_the_kernels_layout() {
    use idl_rt::kernel::Overflow;
    use klog::{MAX_USER_TEXT, user_text};
    use log_ring::v1::buffer::encode_write;
    const { assert!(WORD + MAX_USER_TEXT <= ROOM) };
    let text = "é".repeat(MAX_USER_TEXT / 2) + "x";
    for n in [1, 2, 8, 9, 16, 256] {
        let text: String = text.chars().rev().take(n).collect();
        let mut out = [0xffu8; ROOM];
        let len = encode_write(&text, &mut out).unwrap();
        assert_eq!(len, WORD + text.len().next_multiple_of(WORD));
        let length = u64::from_le_bytes(out[..WORD].try_into().unwrap());
        assert_eq!(length, text.len() as u64);
        let body = &out[WORD..len];
        assert_eq!(user_text(&body[..text.len()]), Some(&text[..]));
        assert!(body[text.len()..].iter().all(|&o| o == 0));
        assert!(out[len..].iter().all(|&o| o == 0xff));
    }
    let mut out = [0u8; ROOM];
    assert_eq!(text.len(), MAX_USER_TEXT + 1);
    assert_eq!(encode_write(&text, &mut out), Err(Overflow));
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
