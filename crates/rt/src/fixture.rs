// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The IDL compiler's `[kernel]` test fixtures' ABI modules and glue
//! (build.rs; `idl::rust::abi`), compiled against this crate's own items as
//! the real interfaces' are (`crate::abi`). The fixtures hold the shapes
//! the checker takes and no real interface uses: names that are Rust
//! keywords or the glue's locals without their `_`, arrays longer than 32
//! elements in results and structs, a `[static]` method with results, and
//! a stream whose errors carry detail fields. So a shape the checker takes
//! must build, and its glue is called here through the host backend
//! (`crate::host`).

#[allow(
    dead_code,
    missing_docs,
    clippy::all,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    unsafe_code
)]
mod abi {
    include!(concat!(env!("OUT_DIR"), "/fixture_abi.rs"));
}

/// The ABI modules and glue of the IDL compiler's `[kernel]` conformance
/// corpus (`crates/idl/tests/data/kernel/ok/`; build.rs): every shape the
/// checker takes in a `[kernel]` interface, so each one's glue must build
/// against this crate's items. The `conformance` tests call some of it.
#[allow(
    dead_code,
    missing_docs,
    clippy::all,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    unsafe_code
)]
pub(crate) mod conformance_abi {
    include!(concat!(env!("OUT_DIR"), "/conformance_abi.rs"));
}

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use aspis_kil_format::word::Error;
use idl_fixtures::aspis::kernel::log_ring::v1 as fx;
use idl_rt::error::ErrorKind;
use idl_rt::kernel::Slot;

use crate::host::{Call, clear_backend, set_backend};
use crate::kernel::Object;
use fx::Calls as _;

/// The fixture's interface: the log ring's number, which it borrows.
type Fixture = Object<{ fx::KERNEL_NUMBER }>;

/// A page for the thread's IPC buffer, never freed, so every `Page` the
/// runtime hands out stays valid (`crate::buffer::install_buffer`).
#[repr(C, align(4096))]
struct PageMem([u8; 4096]);

fn install_page() {
    let p = Box::into_raw(Box::new(PageMem([0; 4096])));
    // SAFETY: the page is page-aligned, this thread's alone, and leaked,
    // so it stays valid for reads and writes for as long as any `Page`
    // copy of it is used.
    unsafe { crate::buffer::install_buffer(p.cast()) };
}

/// Each call a test's backend saw: its method, target and `In` words.
type Seen = alloc::rc::Rc<core::cell::RefCell<Vec<(u16, u64, Vec<u64>)>>>;

/// Answers every call with `word`, writing `output` to the call's `Out`
/// words, and records each call's method, target and `In` words.
fn answer(word: u64, output: Vec<u64>) -> Seen {
    let seen = alloc::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
    let s = seen.clone();
    set_backend(move |c: &mut Call<'_>| {
        for (o, v) in c.output.iter_mut().zip(&output) {
            *o = *v;
        }
        s.borrow_mut().push((c.method, c.target, c.input.to_vec()));
        word
    });
    seen
}

#[test]
fn a_streams_refusal_carries_its_detail_fields() {
    install_page();
    // `read`'s Out: position, written, length, present, lost, then the
    // detail words of `kw`, the error it lists with detail fields.
    let seen = answer(Error::own(9).word(), alloc::vec![0, 0, 0, 0, 0, 7, 1]);
    let mut s = Fixture::from(Slot(5)).read(None).expect("a handle");
    let e = s.try_next().expect_err("refused");
    match e.kind {
        ErrorKind::App(fx::errors::Error::Kw(d)) => {
            assert_eq!(d.r#type, Some(7));
            assert!(d.r#match);
        }
        k => panic!("{k:?}"),
    }
    assert_eq!(seen.borrow()[0].0, 1);
    assert_eq!(seen.borrow()[0].1, 5);
    clear_backend();
}

#[test]
fn a_static_call_names_no_object_and_returns_a_long_array() {
    install_page();
    // `now`'s Out: `type`, then `kw`'s detail words; `loop` comes back
    // in the buffer, all zero here.
    let seen = answer(0, alloc::vec![3]);
    let r = Fixture::now(11, None).expect("results");
    assert_eq!(r.r#type, 3);
    assert_eq!(r.r#loop, [0u8; 64]);
    assert_eq!(fx::methods::now::Results::default().r#loop, [0u8; 64]);
    let (method, target, input) = seen.borrow()[0].clone();
    assert_eq!((method, target), (2, 0));
    // `match`, then the deadline, 0 for none.
    assert_eq!(input, alloc::vec![11, 0]);
    // A refusal with `kw`'s detail fields.
    answer(Error::own(9).word(), alloc::vec![0, 0, 1]);
    match Fixture::now(1, None).expect_err("refused").kind {
        ErrorKind::App(fx::errors::Error::Kw(d)) => {
            assert_eq!(d.r#type, None);
            assert!(d.r#match);
        }
        k => panic!("{k:?}"),
    }
    clear_backend();
}

#[test]
fn parameters_named_like_the_glues_locals_reach_their_words() {
    install_page();
    let seen = answer(0, alloc::vec![42]);
    let area: &[u8] = b"abc";
    assert_eq!(Fixture::from(Slot(8)).swap(9, area).expect("ok"), 42);
    let (method, target, input) = seen.borrow()[0].clone();
    assert_eq!((method, target, input), (6, 8, alloc::vec![9]));
    clear_backend();
}

/// The `[kernel]` conformance corpus's glue (`conformance_abi`), called
/// through the host backend: each call fills its `In` words in order,
/// reads its results and its errors' detail words from its `Out` at the
/// places the ABI module gives them, and moves buffer-borne values and
/// K28's regions through the IPC buffer.
mod conformance {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use aspis_kil_format::word::Error;
    use idl_fixtures::conformance::org::example::kc;
    use idl_rt::error::ErrorKind;
    use idl_rt::kernel::{Slot, buffer};

    use super::{answer, install_page};
    use crate::buffer::Page;
    use crate::host::{Call, clear_backend, set_backend};
    use crate::kernel::Object;

    /// The corpus's interfaces bind no ADR 0070 number, so each is 0.
    type Kc = Object<0>;

    #[test]
    fn words_fill_in_in_order_and_read_out() {
        use kc::words::v1::{Calls as _, plain, types};
        install_page();
        let seen = answer(
            0,
            vec![
                255,
                0xffff,
                u64::from(u32::MAX),
                u64::MAX,
                u64::MAX,
                1,
                2,
                3,
            ],
        );
        let r = Object::<0>(4).ints(1, 2, 3, 4, -1, -2, -3, -4).expect("ok");
        assert_eq!((r.u, r.v, r.w, r.x), (255, 0xffff, u32::MAX, u64::MAX));
        assert_eq!((r.i, r.j, r.k, r.l), (-1, 1, 2, 3));
        let (method, target, input) = seen.borrow()[0].clone();
        assert_eq!((method, target), (1, 4));
        let neg = |v: i64| v as u64;
        assert_eq!(input, vec![1, 2, 3, 4, neg(-1), neg(-2), neg(-3), neg(-4)]);
        // A result word past its type's width is `internal`, not
        // truncated (`Local::Malformed`).
        answer(0, vec![256]);
        let e = Object::<0>(4)
            .ints(0, 0, 0, 0, 0, 0, 0, 0)
            .expect_err("malformed");
        assert!(matches!(e.kind, ErrorKind::Rpc(_)), "{e:?}");

        // Parameters named as the glue's helper and locals; slots, optional
        // slots and a deadline of 0, which travels as 1.
        let seen = answer(0, vec![0x30, 0, 0x31]);
        let r = Object::<0>(4)
            .own(Slot(0x10), None, Slot(0x11), Some(Slot(0x12)), Some(0))
            .expect("ok");
        assert_eq!((r.fail, r.api, r.rt), (Slot(0x30), None, Some(Slot(0x31))));
        assert_eq!(seen.borrow()[0].2, vec![0x10, 0, 0x11, 0x12, 1]);

        // A flattened struct of keyword fields is its words in order, and
        // a struct of no fields is none.
        let t = plain::Type {
            r#fn: 1,
            r#loop: -1,
            r#match: true,
            r#ref: types::E16(2),
            r#move: types::Fw(3),
            r#dyn: 4,
            r#use: Slot(5),
            r#where: None,
        };
        let seen = answer(0, vec![1, u64::MAX, 1, 2, 3, 4, 5, 0]);
        let back = Object::<0>(4)
            .r#type(t, plain::Result { ok: 9 }, plain::Nothing {})
            .expect("ok");
        assert_eq!(back, t);
        assert_eq!(seen.borrow()[0].2, vec![1, u64::MAX, 1, 2, 3, 4, 5, 0, 9]);

        // A [static] method names no object.
        let seen = answer(0, vec![7, (-7i64) as u64]);
        let r = Kc::r#static(None).expect("ok");
        assert_eq!((r.c, r.e), (7, -7));
        assert_eq!(seen.borrow()[0].1, 0);
        assert_eq!(seen.borrow()[0].2, vec![0]);
        clear_backend();
    }

    #[test]
    fn errors_read_their_detail_words_where_the_abi_puts_them() {
        use kc::errors::v1::{Calls as _, errors::Error as E};
        install_page();
        // `all`'s Out: y, z, then the detail words of the errors it lists,
        // in its list's order: words (11), optional (8), type (5), own (1).
        let mut out = vec![0u64; 2 + 11 + 8 + 5 + 1];
        out[2..13].copy_from_slice(&[
            0xff,
            0xffff,
            u64::from(u32::MAX),
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            1,
            1,
            1,
        ]);
        out[13] = 0;
        out[14] = 7;
        out[20] = u64::MAX;
        out[21..26].copy_from_slice(&[9, 0, 1, 3, 4]);
        out[26] = 42;
        let at = |code: u16| {
            answer(Error::own(code).word(), out.clone());
            Object::<0>(1).all(5).expect_err("refused").kind
        };
        match at(7) {
            ErrorKind::App(E::Words(d)) => {
                assert_eq!((d.a, d.b, d.c, d.d), (0xff, 0xffff, u32::MAX, u64::MAX));
                assert_eq!((d.e, d.f, d.g, d.h), (-1, -1, -1, -1));
                assert!(d.i);
                assert_eq!((d.j.0, d.k.0), (1, 1));
            }
            k => panic!("{k:?}"),
        }
        match at(8) {
            ErrorKind::App(E::Optional(d)) => {
                assert_eq!((d.a, d.b, d.h), (None, Some(7), Some(-1)));
            }
            k => panic!("{k:?}"),
        }
        match at(9) {
            ErrorKind::App(E::Type(d)) => {
                assert_eq!(d.r#match, 9);
                assert_eq!(d.own, None);
                assert!(d.c);
                assert_eq!(d.o, 3);
                assert_eq!(d.unknown, Some(4));
            }
            k => panic!("{k:?}"),
        }
        assert!(matches!(at(10), ErrorKind::App(E::Own(d)) if d.w == 42));
        assert!(matches!(at(1), ErrorKind::App(E::Zero(_))));
        assert!(matches!(at(63), ErrorKind::App(E::Top(_))));
        clear_backend();
    }

    #[test]
    fn a_streams_refusal_reads_its_detail_after_the_stream_words() {
        use kc::streams::v1::{Calls as _, errors::Error as E};
        install_page();
        // `type`'s Out: position, written, length, present, lost, then
        // the detail words of `type`, the one listed error with any.
        answer(
            Error::own(5).word(),
            vec![0, 0, 0, 0, 0, 6, 1, 1, (-3i64) as u64],
        );
        let mut s = Object::<0>(2).r#type(None).expect("a handle");
        match s.try_next().expect_err("refused").kind {
            ErrorKind::App(E::Type(d)) => {
                assert_eq!(d.r#match, Some(6));
                assert!(d.r#loop);
                assert_eq!(d.r#fn.0, 1);
                assert_eq!(d.r#mod, -3);
            }
            k => panic!("{k:?}"),
        }
        clear_backend();
    }

    /// The backend's view of the thread's buffer.
    fn page() -> Page {
        Page::current().expect("a buffer")
    }

    #[test]
    fn buffer_borne_values_cross_the_ipc_buffer() {
        use kc::buffers::v1::{Calls as _, plain};
        install_page();
        let seen: alloc::rc::Rc<core::cell::RefCell<Vec<u8>>> = Default::default();
        let s = seen.clone();
        set_backend(move |c: &mut Call<'_>| {
            let mut area = vec![0u8; 5 * 8];
            page().read(buffer::BUFFER_WORDS, &mut area);
            *s.borrow_mut() = area;
            assert_eq!(c.input, &[1, 0x20, 0][..]);
            page().write(buffer::BUFFER_WORDS, b"sixteen octets!!");
            c.output.copy_from_slice(&[3, 16, 1]);
            0
        });
        let pairs = [
            plain::Pair {
                r#type: 7,
                r#loop: -1,
            },
            plain::Pair::default(),
        ];
        let r = Object::<0>(9)
            .both(1, &pairs, Slot(0x20), None)
            .expect("ok");
        assert_eq!((r.c, r.y.as_str(), r.d), (3, "sixteen octets!!", true));
        let words: Vec<u64> = seen
            .borrow()
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| u64::from_le_bytes(*w))
            .collect();
        assert_eq!(words, vec![2, 7, u64::MAX, 0, 0]);
        // A string past its bound is refused before any call
        // (`Local::Overflow`).
        set_backend(|_: &mut Call<'_>| panic!("no call"));
        let e = Kc::r#static("nine octs").expect_err("too long");
        assert!(matches!(e.kind, ErrorKind::Rpc(_)), "{e:?}");
        clear_backend();
    }

    #[test]
    fn k28s_regions_cross_their_places() {
        use kc::regions::v1::{Calls as _, plain};
        install_page();
        set_backend(|c: &mut Call<'_>| {
            // The message's info word: 5 octets, one capability, label 9.
            assert_eq!(c.input, &[9 << 16 | 1 << 10 | 5, 0][..]);
            let mut data = [0u8; 5];
            page().read(buffer::MSG, &mut data);
            assert_eq!(&data, b"hello");
            assert_eq!(page().read_word(buffer::CAPS), 0x77);
            assert_eq!(page().read_word(buffer::RECV_SLOTS), 0x100);
            assert_eq!(page().read_word(buffer::RECV_SLOTS + 16), 6);
            // The reply: 3 octets, one capability transferred and
            // unwrapped, its badge 0xbad, label 2.
            page().write(buffer::MSG, b"bye");
            page().write_word(buffer::BADGES, 0xbad);
            c.output[0] = 2 << 16 | 1 << 12 | 1 << 10 | 3;
            c.output[1] = 0xbad9e;
            0
        });
        let msg = plain::Message {
            label: 9,
            data: idl_rt::kernel::Bytes::from_slice(b"hello").unwrap(),
            caps: idl_rt::kernel::Bounded::from_slice(&[0x77]).unwrap(),
        };
        let slots = [plain::SlotName {
            cnode: 0x100,
            index: 5,
            depth: 6,
        }];
        let d = Object::<0>(3).call(&msg, &slots, None).expect("ok");
        assert_eq!(d.label, 2);
        assert_eq!(d.data.as_slice(), b"bye");
        assert_eq!((d.transferred, d.badges.as_slice()), (1, &[0xbad][..]));
        assert_eq!(d.badge, 0xbad9e);
        clear_backend();
    }
}
