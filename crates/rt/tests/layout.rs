// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The runtime's view of the IPC buffer and the info word is the kernel's
//! (K28), and each method's `In` and `Out` is its words in order, one
//! `u64` each (ADR 0059, rule 5; aspis_kil_format, "A function").

use core::mem::{align_of, offset_of, size_of};

use aspis_rt::abi;
use idl_rt::kernel::{MessageInfo, buffer};
use kipc::msg;

#[test]
fn the_buffer_layout_is_the_kernels() {
    assert_eq!(buffer::SIZE as u64, msg::buffer::SIZE);
    assert_eq!(buffer::MSG as u64, msg::buffer::MSG);
    assert_eq!(buffer::MSG_LEN as u64, kipc::MAX_LEN);
    assert_eq!(buffer::BUFFER_WORDS as u64, msg::buffer::BUFFER_WORDS);
    assert_eq!(buffer::USER_DATA as u64, msg::buffer::USER_DATA);
    assert_eq!(buffer::CAPS as u64, msg::buffer::CAPS);
    assert_eq!(buffer::BADGES as u64, msg::buffer::BADGES);
    assert_eq!(buffer::RECV_SLOTS as u64, msg::buffer::RECV_SLOTS);
    assert_eq!(buffer::MAX_CAPS, kipc::MAX_CAPS);
    assert_eq!(3 * buffer::MAX_CAPS, msg::buffer::RECV_SLOT_WORDS);
    // The buffer-borne values' room ends where the runtime's word starts.
    assert_eq!(buffer::BUFFER_WORDS + buffer::ROOM, buffer::USER_DATA);
}

#[test]
fn the_info_word_is_the_kernels() {
    for (label, length, caps) in [
        (0, 0, 0),
        (3, 3, 1),
        (MessageInfo::MAX_LABEL, 960, 3),
        (1 << 20, 33, 2),
    ] {
        let m = MessageInfo {
            label,
            length,
            caps,
            unwrapped: 0,
            advance: false,
        };
        let w = m.for_send().expect("sendable");
        let k = msg::Info::for_send(w).expect("the kernel takes it");
        assert_eq!((k.label, k.len, k.caps), (label, length, caps));
        assert_eq!(k.encode(), w);
    }
    // Every info word the kernel delivers, the runtime reads: a message's,
    // with each count transferred and each unwrapped mask below it
    // (`kipc::msg::Info::received`), and an advance's
    // (`kipc::msg::Info::advance`). The strict reader takes no other.
    for caps in 0..=3u8 {
        for unwrapped in 0..1u8 << caps {
            for (label, len) in [(0, 0), (77, 100), (msg::Info::MAX_LABEL, 960)] {
                let sent = msg::Info {
                    label,
                    len,
                    caps: 3,
                    unwrapped: 0,
                    advance: false,
                };
                let w = sent.received(caps, unwrapped).encode();
                let m = MessageInfo::received(w).expect("reads");
                assert_eq!(
                    (m.label, m.length, m.caps, m.unwrapped, m.advance),
                    (label, len, caps, unwrapped, false)
                );
            }
        }
        for unwrapped in 1u8 << caps..8 {
            let k = msg::Info {
                label: 77,
                len: 100,
                caps,
                unwrapped,
                advance: false,
            };
            assert!(MessageInfo::received(k.encode()).is_err(), "{k:?}");
        }
    }
    let a = MessageInfo::received(msg::Info::advance().encode()).expect("reads");
    assert_eq!(
        (a.label, a.length, a.caps, a.unwrapped, a.advance),
        (0, 0, 0, 0, true)
    );
    assert_eq!(msg::Info::advance().encode(), MessageInfo::ADVANCE);
    // Refused both sides: too long, a label past 48 bits, receive-only bits.
    let long = MessageInfo {
        label: 0,
        length: 961,
        caps: 0,
        unwrapped: 0,
        advance: false,
    };
    assert_eq!(long.for_send(), None);
    let wide = MessageInfo {
        label: 1 << 48,
        ..long
    };
    assert_eq!(MessageInfo { length: 0, ..wide }.for_send(), None);
    let recv = MessageInfo {
        length: 0,
        unwrapped: 1,
        ..long
    };
    assert_eq!(recv.for_send(), None);
    assert!(MessageInfo::received(961).is_err());
}

/// Every struct of an ABI module is a run of `u64` words.
macro_rules! words {
    ($($s:ty => [$($f:ident),*]);* $(;)?) => {$({
        let names: &[usize] = &[$(offset_of!($s, $f)),*];
        assert_eq!(size_of::<$s>(), 8 * names.len(), stringify!($s));
        assert_eq!(align_of::<$s>(), if names.is_empty() { 1 } else { 8 }, stringify!($s));
        for (i, &o) in names.iter().enumerate() {
            assert_eq!(o, 8 * i, concat!(stringify!($s), " word order"));
        }
    })*};
}

#[test]
fn in_and_out_are_words_in_order() {
    words! {
        abi::endpoint_v1::send::In => [msg_info, deadline];
        abi::endpoint_v1::recv::In => [reply, deadline];
        abi::endpoint_v1::recv::Out => [result_info, result_badge];
        abi::endpoint_v1::reply_recv::In => [reply, msg_info, deadline];
        abi::endpoint_v1::cancel_badged_sends::In => [];
        abi::endpoint_v1::set_calls_only::In => [];
        abi::endpoint_v1::calls_only::Out => [marked];
        abi::cnode_v1::mint::In => [index, depth, source_cnode, source_index, source_depth, rights, data];
        abi::cnode_v1::copy_table::In => [dest, memory, scratch_cnode, scratch_index, scratch_depth, mode, limit];
        abi::untyped_v1::retype::In => [r#type, size_bits, root, node_index, node_depth, offset, count];
        abi::pager_object_v1::fail::In => [offset, pages, key_w0, key_w1, key_w2, key_w3, key_w4];
        abi::log_ring_v1::read::In => [after_present, after, offset];
        abi::log_ring_v1::read::Out => [position, written, length, present, lost];
        abi::log_ring_v1::write::In => [level];
        abi::address_space_v1::word_wait::In => [address, size, expected, deadline];
        abi::sched_control_v1::configure::In => [context, budget, period, extra_refills, badge, flags];
        abi::clock_v1::now::In => [];
        abi::device_v1::map::In => [memory, io_address, offset, pages, access];
        abi::device_v1::faults::Out => [count, address, reason, write];
    }
}

/// The ABI modules number methods as the IDL does, and say which use the
/// buffer.
#[test]
fn the_abi_modules_carry_the_idl() {
    assert_eq!(abi::endpoint_v1::INTERFACE, 0x0100);
    assert_eq!(abi::clock_v1::INTERFACE, 0x0114);
    assert_eq!(abi::endpoint_v1::MAJOR, 1);
    assert_eq!(abi::endpoint_v1::send::INDEX, 1);
    const { assert!(abi::endpoint_v1::send::BUFFER_IN) };
    const { assert!(abi::endpoint_v1::recv::BUFFER_OUT) };
    const { assert!(!abi::eventcount_v1::advance::BUFFER_IN) };
    const { assert!(!abi::eventcount_v1::advance::BUFFER_OUT) };
    const { assert!(abi::clock_v1::now::STATIC) };
    const { assert!(!abi::eventcount_v1::advance::STATIC) };
    const { assert!(abi::log_ring_v1::read::BUFFER_OUT) };
    const { assert!(abi::log_ring_v1::write::BUFFER_IN) };
    const { assert!(!abi::log_ring_v1::write::BUFFER_OUT) };
    assert_eq!(abi::its_device_v1::INTERFACE, 0x010f);
    assert_eq!(abi::device_v1::INTERFACE, 0x0115);
    assert_eq!(abi::power_v1::INTERFACE, 0x0116);
}

/// A table written by kil-format reads back through the runtime's reader.
#[test]
fn a_table_reads_back() {
    let mut b = vec![0u8; 0x2000];
    let specs = [aspis_kil_format::Spec {
        interface: 0x0103,
        major: 1,
        minor: 0,
        flags: 0,
        functions: &[0, 0x1000, 0x1010, 0x1020],
    }];
    aspis_kil_format::write(&mut b, &specs, 0x1000, 0x2000).expect("write");
    let t = aspis_kil_format::Table::read(&b).expect("read");
    let tt = aspis_kil_format::Table::trusted(&b).expect("trusted");
    let e = t.find(0x0103, 1).expect("entry");
    assert_eq!(tt.function(&e, 2), Some(0x1010));
}
