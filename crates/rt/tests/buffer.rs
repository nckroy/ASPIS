// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each thread has its own IPC buffer (TPIDR_EL0 + 8 on the target, a
//! thread-local on a host), and the runtime's message area writes are the
//! kernel's layout: data padded to a word, capability addresses after.

mod common;

use aspis_rt::buffer::{Page, Serving, install_buffer};
use aspis_rt::interfaces::endpoint::v1 as endpoint;
use aspis_rt::kernel::Endpoint;
use common::{TestPage, scripted};
use idl_rt::kernel::{Bounded, Bytes, Slot, buffer};

#[test]
fn each_thread_has_its_own_buffer() {
    assert!(Page::current().is_none());
    let p = TestPage::install();
    let mine = p.page().address();
    let other = std::thread::spawn(|| {
        assert!(Page::current().is_none(), "a new thread has none");
        let q = TestPage::install();
        q.page().write_word(buffer::USER_DATA, 7);
        q.page().address()
    })
    .join()
    .unwrap();
    assert_ne!(mine, other);
    assert_eq!(Page::current().unwrap().address(), mine);
    assert_eq!(p.page().read_word(buffer::USER_DATA), 0);
    assert_eq!(mine % 4096, 0);
    drop(p);
    assert!(Page::current().is_none());
    // SAFETY: none: null uninstalls.
    unsafe { install_buffer(std::ptr::null_mut()) };
}

#[test]
fn reads_and_writes_stay_in_the_page() {
    let p = TestPage::install();
    let page = p.page();
    page.write(4090, &[1; 16]);
    let mut out = [0u8; 16];
    page.read(4088, &mut out);
    assert_eq!(out, [0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    page.write_word(8, u64::MAX);
    assert_eq!(page.read_word(8), u64::MAX);
}

/// A message goes, and nothing beside it.
#[test]
fn a_message_can_be_cleared() {
    let p = TestPage::install();
    let page = p.page();
    page.write(0, &[0xff; buffer::SIZE]);
    page.clear_message();
    let mut all = [1u8; buffer::SIZE];
    page.read(0, &mut all);
    let (message, rest) = all.split_at(buffer::MSG + buffer::MSG_LEN);
    assert_eq!(buffer::MSG, 0);
    assert!(message.iter().all(|octet| *octet == 0));
    assert!(rest.iter().all(|octet| *octet == 0xff));
}

#[test]
fn a_message_goes_where_the_kernel_reads_it() {
    let p = TestPage::install();
    let page = p.page();
    page.write(0, &[0xff; 64]);
    let seen = scripted();
    let m = endpoint::plain::Message {
        label: 5,
        data: Bytes::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9]).unwrap(),
        caps: Bounded::from_slice(&[0x11, 0x22]).unwrap(),
    };
    endpoint::Calls::nb_send(&Endpoint::from(Slot(1)), &m).unwrap();
    assert_eq!(seen.borrow()[0].input, [5 << 16 | 9 | 2 << 10]);
    let mut d = [0u8; 24];
    page.read(buffer::MSG, &mut d);
    assert_eq!(&d[..9], &[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(&d[9..16], &[0; 7], "padded to the word");
    assert_eq!(&d[16..], &[0xff; 8], "nothing past it");
    assert_eq!(page.read_word(buffer::CAPS), 0x11);
    assert_eq!(page.read_word(buffer::CAPS + 8), 0x22);
    assert_eq!(page.read_word(buffer::CAPS + 16), 0);

    // Receive slots: a triple each, the rest zero.
    let rx = [endpoint::plain::SlotName {
        cnode: 1,
        index: 2,
        depth: 3,
    }];
    page.write_word(buffer::RECV_SLOTS + 24, 9);
    let _ = endpoint::Calls::call(&Endpoint::from(Slot(1)), &m, &rx, None);
    let words: Vec<u64> = (0..9)
        .map(|i| page.read_word(buffer::RECV_SLOTS + 8 * i))
        .collect();
    assert_eq!(words, [1, 2, 3, 0, 0, 0, 0, 0, 0]);

    // Too many capabilities: refused, and no call.
    let n = seen.borrow().len();
    let four = endpoint::plain::SlotName {
        cnode: 0,
        index: 0,
        depth: 0,
    };
    let e = endpoint::Calls::call(&Endpoint::from(Slot(1)), &m, &[four; 4], None);
    assert!(e.is_err());
    assert_eq!(seen.borrow().len(), n);
}

#[test]
fn a_delivery_reads_back() {
    let p = TestPage::install();
    let page = p.page();
    common::recorder(move |_| {
        page.write(buffer::MSG, b"hello, world");
        // Zero where a capability wasn't unwrapped, as the kernel writes.
        page.write_word(buffer::BADGES, 0);
        page.write_word(buffer::BADGES + 8, 0xb1);
        common::Answer {
            word: 0,
            // label 6, 12 octets, 2 caps, unwrapped 0b10; badge 0x77
            output: vec![6 << 16 | 12 | 2 << 10 | 2 << 12, 0x77],
        }
    });
    let d = endpoint::Calls::recv(&Endpoint::from(Slot(1)), Slot(2), &[], None).unwrap();
    assert_eq!(d.label, 6);
    assert_eq!(d.data.as_slice(), b"hello, world");
    assert_eq!(
        (d.transferred, d.unwrapped, d.advance, d.badge),
        (2, 2, false, 0x77)
    );
    assert_eq!(d.badges.as_slice(), [0, 0xb1]);
    // A badge where no capability was unwrapped is one the kernel never
    // writes: internal, indeterminate. Past the count, nothing is read.
    common::recorder(move |_| {
        page.write_word(buffer::BADGES, 0xb0);
        page.write_word(buffer::BADGES + 16, 0xb2);
        common::Answer {
            word: 0,
            output: vec![6 << 16 | 12 | 2 << 10 | 2 << 12, 0x77],
        }
    });
    let e = endpoint::Calls::recv(&Endpoint::from(Slot(1)), Slot(2), &[], None).unwrap_err();
    assert_eq!(e.outcome, idl_rt::error::Outcome::Indeterminate);
    common::recorder(move |_| {
        page.write_word(buffer::BADGES, 0);
        common::Answer {
            word: 0,
            output: vec![6 << 16 | 12 | 2 << 10 | 2 << 12, 0x77],
        }
    });
    let d = endpoint::Calls::recv(&Endpoint::from(Slot(1)), Slot(2), &[], None).unwrap();
    assert_eq!(d.badges.as_slice(), [0, 0xb1]);
    // Info words the kernel never writes: an unwrapped bit at or past the
    // count, and an advance beside a label, a length or capabilities.
    for bad in [
        1 << 10 | 2 << 12,
        1 << 15 | 1,
        1 << 15 | 1 << 10,
        1 << 15 | 1 << 16,
    ] {
        common::recorder(move |_| common::Answer {
            word: 0,
            output: vec![bad, 0],
        });
        let e = endpoint::Calls::recv(&Endpoint::from(Slot(1)), Slot(2), &[], None).unwrap_err();
        assert_eq!(e.outcome, idl_rt::error::Outcome::Indeterminate, "{bad:#x}");
    }
    // The advance the kernel writes: the bit alone, the count as badge.
    common::recorder(move |_| common::Answer {
        word: 0,
        output: vec![1 << 15, 41],
    });
    let d = endpoint::Calls::recv(&Endpoint::from(Slot(1)), Slot(2), &[], None).unwrap();
    assert_eq!(
        (d.advance, d.badge, d.transferred, d.data.len()),
        (true, 41, 0, 0)
    );
    // A length past 960 doesn't decode: internal, indeterminate.
    common::recorder(|_| common::Answer {
        word: 0,
        output: vec![1000, 0],
    });
    let e = endpoint::Calls::recv(&Endpoint::from(Slot(1)), Slot(2), &[], None).unwrap_err();
    assert_eq!(e.outcome, idl_rt::error::Outcome::Indeterminate);
}

#[test]
fn a_served_deadline_is_put_back() {
    let p = TestPage::install();
    let word = || p.page().read_word(buffer::USER_DATA);
    assert_eq!(Serving::deadline(), None);
    let outer = Serving::new(Some(500)).unwrap();
    assert_eq!((Serving::deadline(), word()), (Some(500), 500));
    {
        // A request without one, while another is served.
        let _inner = Serving::new(None).unwrap();
        assert_eq!((Serving::deadline(), word()), (None, 0));
        // 0 says "none", so a deadline of 0 is 1, which has passed too.
        let _innermost = Serving::new(Some(0)).unwrap();
        assert_eq!(Serving::deadline(), Some(1));
    }
    assert_eq!(Serving::deadline(), Some(500));
    drop(outer);
    assert_eq!((Serving::deadline(), word()), (None, 0));
}

#[test]
fn a_panic_puts_a_served_deadline_back() {
    let _p = TestPage::install();
    let _outer = Serving::new(Some(500)).unwrap();
    let r = std::panic::catch_unwind(|| {
        let _inner = Serving::new(Some(7)).unwrap();
        assert_eq!(Serving::deadline(), Some(7));
        std::panic::resume_unwind(Box::new(()));
    });
    assert!(r.is_err());
    assert_eq!(Serving::deadline(), Some(500));
}

#[test]
fn each_thread_serves_its_own_request() {
    assert!(Serving::new(Some(5)).is_none(), "no buffer to say so in");
    assert_eq!(Serving::deadline(), None);
    let _p = TestPage::install();
    let _s = Serving::new(Some(500)).unwrap();
    std::thread::spawn(|| {
        let _q = TestPage::install();
        assert_eq!(Serving::deadline(), None);
        let _s = Serving::new(Some(9)).unwrap();
        assert_eq!(Serving::deadline(), Some(9));
    })
    .join()
    .unwrap();
    assert_eq!(Serving::deadline(), Some(500));
}
