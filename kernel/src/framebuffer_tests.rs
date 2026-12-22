// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of the boot framebuffer's object (C24; ADR 0042, rule 6;
//! ADR 0080, rule 7; [`crate::framebuffer`]): its four calls, what each
//! refuses, that the kernel draws nothing after a claim, and that the
//! claimed state lays the console's text out again. What a panic does in
//! each state is `cargo xtask test`'s, which boots `test.panic=claimed` and
//! `test.panic=retired` and looks at the picture (`xtask/src/main.rs`).
//!
//! Each test puts the state back ([`put_back`]), which no kernel can. On a
//! machine with no framebuffer there is nothing to call, and with no
//! console nothing to draw: a test then says so and passes.

use crate::cap::testkit::Scratch;
use crate::cap::{self, boot as cboot};
use crate::console::{BACKGROUND, LINE_ENDS, TEXT};
use crate::framebuffer::{State, advance, info_of, present, put_back, state};
use crate::ipc::testkit::{
    buf, copy_with, give_buffer, idle_thread, idle_thread_in, scratch, set_buf, status, x,
};
use crate::log::Level;
use crate::sched::object::Tcb;
use crate::sched::testkit::{self, space};
use crate::syscall::testkit::{Proc, abi, own, words};
use abi::boot_framebuffer_v1 as fb;
use aspis_interfaces::aspis::kernel::boot_framebuffer::v1 as api;
use bootinfo::{Framebuffer, PAGE_SIZE, pixel_format};
use core::cell::Cell;
use core::sync::atomic::Ordering;
use kabi::iface;
use kcap::rights::Rights;
use kipc::msg::{Status, buffer::BUFFER_WORDS};
use kmem::untyped::ObjectType;

/// Whether there is an object to test; says so if not.
fn here() -> bool {
    if !present() {
        crate::uart::write("  no framebuffer on this machine: nothing to test\n");
    }
    present()
}

/// Whether the kernel draws a console; says so if not.
fn drawn() -> bool {
    let mut any = false;
    crate::with_console(|_| any = true);
    let any = any && crate::log::shows_on_screen();
    if !any {
        crate::uart::write("  the kernel draws no console here: nothing to compare\n");
    }
    any
}

/// The root server's own capability's address.
fn target() -> u64 {
    cboot::address(cboot::BOOT_FRAMEBUFFER, 0)
}

/// The console, in the interface's words, as it is now.
fn console() -> api::plain::Console {
    let (_, head) = crate::log::bounds();
    let mut on = klog::screen::OnScreen {
        position: head,
        ..Default::default()
    };
    let (mut cell, mut on_screen) = ((0, 0), false);
    crate::with_console(|c| {
        (on, cell) = (c.on_screen(head), c.cell());
        on_screen = crate::log::shows_on_screen();
    });
    api::plain::Console {
        position: on.position,
        line: on.line,
        columns: on.columns,
        rows: on.rows,
        first_row: on.first_row,
        cursor_column: on.cursor_column,
        cursor_row: on.cursor_row,
        cell_width: cell.0,
        cell_height: cell.1,
        level: crate::log::threshold(),
        on_screen,
    }
}

/// The state that a claim left in `p`'s IPC buffer.
fn claimed(p: &Proc) -> api::plain::Console {
    let mut area = [0u8; 88];
    p.buffer_octets(BUFFER_WORDS, &mut area);
    api::buffer::decode_claim(&area).unwrap_or_else(|e| panic!("it doesn't decode: {e:?}"))
}

crate::kernel_test!(a_claim_hands_the_console_over_once, {
    // Through the library, in the order a driver, the same driver started
    // again, and a hardware driver would call.
    if !here() {
        return;
    }
    let mut sc = scratch(21);
    let none = words(&());
    let run = |sc: &mut Scratch, methods: &[u16]| {
        let mut p = Proc::new(sc);
        // So that a claim that writes nothing shows.
        p.set_buffer_octets(BUFFER_WORDS, &[0xff; 88]);
        for m in methods {
            p.push(iface::BOOT_FRAMEBUFFER, *m, target(), &none);
        }
        p.run(sc);
        p
    };
    let ok = |p: &Proc, n: usize| {
        for i in 0..n {
            assert_eq!(p.ret(i), 0, "call {i}");
        }
    };
    use fb::{claim, retire, state as st};
    let state_of = |p: &Proc, i: usize| p.out::<st::Out>(i).result;

    let want = console();
    let p = run(&mut sc, &[st::INDEX, claim::INDEX, st::INDEX]);
    ok(&p, 3);
    assert_eq!((state_of(&p, 0), state_of(&p, 2)), (0, 1));
    assert_eq!(claimed(&p), want, "the first claim");
    assert_eq!(state(), State::Claimed);

    let p = run(&mut sc, &[claim::INDEX, st::INDEX]);
    ok(&p, 2);
    let again = api::plain::Console {
        on_screen: false,
        ..want
    };
    assert_eq!(claimed(&p), again, "a later claim");
    assert_eq!(state_of(&p, 1), 1);

    let p = run(
        &mut sc,
        &[
            retire::INDEX,
            st::INDEX,
            retire::INDEX,
            st::INDEX,
            claim::INDEX,
        ],
    );
    ok(&p, 4);
    assert_eq!((state_of(&p, 1), state_of(&p, 3)), (2, 2));
    assert_eq!(p.ret(4), own(Status::InvalidArgument as u16));
    assert_eq!(p.buffer_word(BUFFER_WORDS), u64::MAX, "a refused claim");
    assert_eq!(state(), State::Retired);

    // And straight from the kernel's.
    put_back();
    let p = run(&mut sc, &[retire::INDEX, claim::INDEX, st::INDEX]);
    assert_eq!((p.ret(0), p.ret(2)), (0, 0));
    assert_eq!(p.ret(1), own(Status::InvalidArgument as u16));
    assert_eq!(state_of(&p, 2), 2);
    put_back();
    testkit::finish(sc);
});

/// Calls `f`, a handler, for `t`, which never runs.
fn call(t: Tcb, f: fn(Tcb, &[u64; 8]), to: u64) -> Status {
    f(t, &[to, 0, 0, 0, 0, 0, 0, 0]);
    status(t).0
}

crate::kernel_test!(a_refused_framebuffer_call_changes_nothing, {
    use crate::framebuffer::{claim, info, read_state, retire};
    if !here() {
        return;
    }
    let mut sc = scratch(20);
    let slot = cboot::root_slot(cboot::BOOT_FRAMEBUFFER);
    let writer = copy_with(&mut sc, slot, Rights::WRITE);
    let reader = copy_with(&mut sc, slot, Rights::READ);
    let ep = sc.make(ObjectType::Endpoint);
    let empty = sc.take();
    let (writer, reader) = (sc.addr_of(writer), sc.addr_of(reader));
    let (ep, empty) = (sc.addr_of(ep), sc.addr_of(empty));
    let s = space(&mut sc);
    let (thread, t) = idle_thread_in(&mut sc, s, 10);
    let (_, pa) = give_buffer(&mut sc, s, thread, 0);
    let (_, bare) = idle_thread(&mut sc, 10);
    const MARK: u64 = 0xfeed_f00d_dead_beef;
    for i in 0..11 {
        set_buf(pa, BUFFER_WORDS + 8 * i, MARK);
    }
    let all: [fn(Tcb, &[u64; 8]); 4] = [claim, retire, read_state, info];
    for from in [State::Kernel, State::Claimed, State::Retired] {
        if from != State::Kernel {
            assert_eq!(advance(from), Ok(()));
        }
        let refused = |got: Status, want: Status, what: &str| {
            assert_eq!(got, want, "{what} in {from:?}");
            assert_eq!(state(), from, "{what} moved the state");
        };
        // The kind, then the right, then the buffer, then the state.
        for u in [t, bare] {
            for f in all {
                refused(call(u, f, ep), Status::WrongKind, "an endpoint");
                refused(call(u, f, empty), Status::InvalidCapability, "nothing");
            }
            for f in [claim, retire] {
                refused(call(u, f, reader), Status::MissingRight, "a read-only copy");
            }
            for f in [read_state, info] {
                refused(
                    call(u, f, writer),
                    Status::MissingRight,
                    "a write-only copy",
                );
            }
        }
        refused(
            call(bare, claim, writer),
            Status::InvalidArgument,
            "a claim with no buffer",
        );
        // The read calls need no buffer, and change nothing.
        refused(call(bare, read_state, reader), Status::Ok, "state");
        assert_eq!(x(bare, 1), from as u64);
        refused(call(bare, info, reader), Status::Ok, "info");
    }
    refused_claim(t, writer);
    for i in 0..11 {
        assert_eq!(buf(pa, BUFFER_WORDS + 8 * i), MARK, "buffer word {i}");
    }
    put_back();
    // With the console off, the first claim says there is nothing to take
    // over.
    let shown = crate::log::shows_on_screen();
    crate::log::set_shows_on_screen(false);
    assert_eq!(call(t, claim, writer), Status::Ok);
    crate::log::set_shows_on_screen(shown);
    assert_eq!(buf(pa, BUFFER_WORDS + 8 * 10), 0, "on_screen");
    put_back();
    testkit::finish(sc);
});

/// A claim of a retired screen is refused.
fn refused_claim(t: Tcb, writer: u64) {
    assert_eq!(state(), State::Retired);
    let r = call(t, crate::framebuffer::claim, writer);
    assert_eq!(r, Status::InvalidArgument);
    assert_eq!(state(), State::Retired);
}

crate::kernel_test!(a_claimed_screen_keeps_its_pixels, {
    // After a claim a record the kernel would show changes no pixel, but
    // is in the ring; the same after a retire. Put back, the kernel draws
    // again, so the comparison can fail.
    if !here() || !drawn() {
        return;
    }
    let mut sc = scratch(20);
    let mut p = Proc::new(&mut sc);
    let i = p.push(
        iface::BOOT_FRAMEBUFFER,
        fb::claim::INDEX,
        target(),
        &words(&()),
    );
    // The console keeps its glyphs and its pixels' address whatever the
    // state is, but only `with_console` gives it out: read before, and once
    // the state is back.
    let picture = || {
        let mut h = 0;
        crate::with_console(|c| h = c.picture());
        h
    };
    let lines = || LINE_ENDS.load(Ordering::Relaxed);
    let before = (picture(), lines());
    p.run(&mut sc);
    assert_eq!(p.ret(i), 0);
    for to in [State::Claimed, State::Retired] {
        if state() != to {
            assert_eq!(advance(to), Ok(()));
        }
        let (_, at) = crate::log::bounds();
        crate::klog!(Error, "test", "nobody sees this on the screen: {to:?}");
        let r = crate::log::next(at).expect("the record is in the ring");
        assert_eq!((r.level, r.tag), (Level::Error, "test"));
        assert!(r.text.starts_with("nobody sees this"));
    }
    put_back();
    assert_eq!((picture(), lines()), before, "the kernel drew");
    crate::klog!(Error, "test", "and this one is drawn again");
    assert_ne!(picture(), before.0);
    assert_eq!(lines(), before.1 + 1);
    testkit::finish(sc);
});

crate::kernel_test!(the_claimed_state_lays_out_the_same_text, {
    // What a display driver does after a claim: `klog::screen::replay` over
    // the real ring, from the claim's position and line, gives the
    // characters whose pixels are on the screen, in every text cell. The
    // claim's handler is called directly, so that everything from the first
    // line to the last cell is under the kernel lock.
    if !here() || !drawn() {
        return;
    }
    let mut sc = scratch(20);
    let s = space(&mut sc);
    let (thread, t) = idle_thread_in(&mut sc, s, 10);
    let (_, pa) = give_buffer(&mut sc, s, thread, 0);
    // A screen of new text, since tests before this one may have written
    // records without drawing them: some lines wrap, some records are below
    // the level or a server's, and aren't drawn.
    let rows = u64::from(console().rows);
    let lines = || LINE_ENDS.load(Ordering::Relaxed);
    let start = lines();
    const LONG: [u8; 700] = {
        let mut b = [b'.'; 700];
        let mut i = 0;
        while i < 700 {
            b[i] = b'!' + (i % 90) as u8;
            i += 1;
        }
        b
    };
    let long = core::str::from_utf8(&LONG).unwrap();
    let mut n = 0usize;
    while lines() - start < rows + 4 {
        assert!(n < 2_000, "the console doesn't move");
        match n % 7 {
            0 => crate::klog!(
                Error,
                "test",
                "record {n}: {}",
                &long[..150 + 40 * (n % 11)]
            ),
            1 => crate::klog!(Debug, "test", "record {n}, below the level by default"),
            2 => crate::klog!(Notice, "test", "record {n}, notice: prêt, 3 €"),
            3 => {
                // Over its limit nothing is written, which is as good.
                let _ = crate::log::user(Level::Error, 0x77, "a server's line");
            }
            4 => crate::klog!(Warning, "test", ""),
            5 => crate::klog!(Info, "test", "record {n}, info"),
            _ => crate::klog!(Error, "test", "record {n}, error"),
        }
        n += 1;
    }
    assert_eq!(call(t, crate::framebuffer::claim, target()), Status::Ok);
    let mut area = [0u8; 88];
    for (i, b) in area.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *b = buf(pa, BUFFER_WORDS + 8 * i as u64).to_le_bytes();
    }
    let c = api::buffer::decode_claim(&area).unwrap_or_else(|e| panic!("{e:?}"));
    // To look at the pixels. Nothing is logged before the comparison ends.
    put_back();
    assert!(c.on_screen);
    let screen = klog::screen::OnScreen {
        position: c.position,
        line: c.line,
        columns: c.columns,
        rows: c.rows,
        first_row: c.first_row,
        cursor_column: c.cursor_column,
        cursor_row: c.cursor_row,
    };
    let level = klog::Level::from_u8(c.level);
    let color = Cell::new(TEXT);
    // How many cells of each row have a character: the rest are empty.
    let mut filled = [0u32; 512];
    let (mut wrong, mut compared) = (0u64, 0u64);
    crate::with_console(|con| {
        let end = klog::screen::replay(
            &screen,
            level,
            |at| {
                let item = crate::log::next(at)?;
                color.set(crate::log::color(item.level, TEXT));
                Some(item)
            },
            |put, ch| {
                assert!(!put.scroll, "the text is longer than the screen");
                if let Some((col, row)) = put.at {
                    assert_eq!(filled[row as usize], col, "row {row}");
                    filled[row as usize] = col + 1;
                    compared += 1;
                    wrong += u64::from(!con.shows((col, row), ch, color.get()));
                }
            },
        );
        for row in c.first_row..c.rows {
            for col in filled[row as usize]..c.columns {
                compared += 1;
                wrong += u64::from(!con.shows((col, row), ' ', BACKGROUND));
            }
        }
        assert_eq!(end.position, crate::log::bounds().1);
        assert_eq!(
            (end.layout.column, end.layout.row),
            (c.cursor_column, c.cursor_row)
        );
    });
    assert_eq!(
        compared,
        u64::from(c.columns) * u64::from(c.rows - c.first_row)
    );
    assert_eq!(wrong, 0, "cells of {compared} that differ");
    // The first record on the screen is one of this test's.
    assert!(filled[c.first_row as usize] > 0 || c.line > 0);
    testkit::finish(sc);
});

crate::kernel_test!(info_is_the_boot_informations, {
    // The formats, by name and by their masks, and where the pixels lie in
    // the memory object, which starts at a page.
    let mut fb_ = Framebuffer {
        base: 0x8000_0800,
        size: 1290 * 800 * 4,
        width: 1280,
        height: 800,
        stride: 1290,
        format: pixel_format::BGRX8888,
        red_mask: 0,
        green_mask: 0,
        blue_mask: 0,
        reserved_mask: 0,
    };
    let known = |format: api::types::PixelFormat| {
        [
            1280,
            800,
            1290,
            u64::from(format.0),
            0x800,
            0x800 + 1290 * 800 * 4,
        ]
    };
    use api::types::PixelFormat as P;
    assert_eq!(info_of(&fb_), known(P::BGRX8888));
    fb_.format = pixel_format::RGBX8888;
    assert_eq!(info_of(&fb_), known(P::RGBX8888));
    fb_.format = pixel_format::BITMASK;
    // With no reserved bits, a pixel of the same colors has three octets, and
    // one of 16 bits has two: the console doesn't draw on either.
    for (r, g, b, reserved, want, drawn) in [
        (0xff_0000, 0xff00, 0xff, 0xff00_0000, P::BGRX8888, true),
        (0xff, 0xff00, 0xff_0000, 0xff00_0000, P::RGBX8888, true),
        (0xff_0000, 0xff00, 0xff, 0, P::OTHER, false),
        (0xff, 0xff00, 0xff_0000, 0, P::OTHER, false),
        (0xff00_0000, 0xff_0000, 0xff00, 0xff, P::OTHER, true),
        (0xf800, 0x7e0, 0x1f, 0, P::OTHER, false),
    ] {
        (fb_.red_mask, fb_.green_mask, fb_.blue_mask) = (r, g, b);
        fb_.reserved_mask = reserved;
        let masks = [r, g, b, reserved];
        assert_eq!(info_of(&fb_), known(want), "{masks:#x?}");
        let shifts = [r, g, b].map(u32::trailing_zeros);
        let console = crate::console::shifts_of(&fb_);
        assert_eq!(console, drawn.then_some(shifts), "{masks:#x?}");
    }
    if !here() {
        assert!(cap::cap(cboot::root_slot(cboot::BOOT_FRAMEBUFFER)).is_null());
        return;
    }
    // This machine's, through the library.
    let real = crate::mm::boot_information()
        .and_then(|i| i.framebuffer())
        .expect("the boot information has the record");
    let mut sc = scratch(20);
    let mut p = Proc::new(&mut sc);
    let i = p.push(
        iface::BOOT_FRAMEBUFFER,
        fb::info::INDEX,
        target(),
        &words(&()),
    );
    p.run(&mut sc);
    assert_eq!(p.ret(i), 0);
    let o = p.out::<fb::info::Out>(i);
    assert_eq!(
        [o.width, o.height, o.stride, o.format, o.offset, o.octets],
        info_of(&real)
    );
    assert_eq!(o.octets - o.offset, real.size);
    // The memory object holds all of it.
    let pixels = cap::cap(cboot::root_slot(cboot::BOOT_MEMORY + 3));
    let kcap::cap::Cap::MemoryObject { ptr, .. } = pixels else {
        panic!("root slot {} holds {pixels:x?}", cboot::BOOT_MEMORY + 3);
    };
    let size = kvm::object::read(&crate::vm::KStore, kvm::Obj(ptr))
        .expect("an object")
        .size;
    assert!(o.octets <= size * PAGE_SIZE, "{size} pages");
    testkit::finish(sc);
});
