// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Frames, buffers, modes and claims on an honest device.

mod common;

use std::rc::Rc;

use aspis_display::{PixelFormat, Refusal};
use aspis_virtio_gpu::Fail;
use aspis_virtio_gpu::modes::{FALLBACK, Mode};
use aspis_virtio_gpu::screen::{MIRROR_MS, Mirror};
use common::driver::each;
use common::{Bench, Did, FOREIGN, Picture, SMALL, owner, play, rect};

const NO_DAMAGE: [aspis_display::Rect; 0] = [];

fn no<T>(why: Refusal) -> Result<T, Fail> {
    Err(Fail::No(why))
}

fn whole(m: Mode) -> aspis_display::Rect {
    rect(0, 0, m.width, m.height)
}

const ALL: (u32, u32, u32, u32) = (0, 0, SMALL.width, SMALL.height);

#[test]
fn what_the_device_does_for_a_frame() {
    let mut b = Bench::small();
    let by = owner(1, 1);
    let (memory, buffer) = b.client(by, 0x10);
    b.did();
    // The first one: all of it. Its list has one entry, behind an IOMMU.
    assert_eq!(b.gpu.present(by.badge, 0, buffer, [whole(SMALL)]), Ok(1));
    let [front, back] = [3, 4].map(|n| n - 2);
    let first = [
        Did::Attach(front, 1),
        Did::Transfer(front, ALL),
        Did::SetScanout(front),
        Did::Flush(front, ALL),
    ];
    assert_eq!(b.did(), first);

    // The next one goes to the other picture, which lacks all.
    let mut p = Picture::of(SMALL, 0x10);
    p.fill(&rect(2, 3, 4, 5), |_, _| 0x20);
    b.write(memory, &p);
    assert_eq!(
        b.gpu.present(by.badge, 0, buffer, [rect(2, 3, 4, 5)]),
        Ok(2)
    );
    let second = [
        Did::Attach(back, 1),
        Did::Transfer(back, ALL),
        Did::SetScanout(back),
        Did::Flush(back, (2, 3, 4, 5)),
    ];
    assert_eq!(b.did(), second);
    assert_eq!(b.screen().unwrap(), p);

    // From now on: this frame's damage and the last one's, and nothing else.
    p.fill(&rect(20, 30, 6, 7), |_, _| 0x30);
    b.write(memory, &p);
    assert_eq!(
        b.gpu.present(by.badge, 0, buffer, [rect(20, 30, 6, 7)]),
        Ok(3)
    );
    let third = [
        Did::Transfer(front, (2, 3, 4, 5)),
        Did::Transfer(front, (20, 30, 6, 7)),
        Did::SetScanout(front),
        Did::Flush(front, (20, 30, 6, 7)),
    ];
    assert_eq!(b.did(), third);
    assert_eq!(b.gpu.copied().pixels, 20 + 42);
    assert_eq!(b.screen().unwrap(), p);

    // Nothing changed: it counts, and the device hears nothing.
    assert_eq!(b.gpu.present(by.badge, 0, buffer, NO_DAMAGE), Ok(4));
    assert_eq!(
        b.gpu.present(by.badge, 0, buffer, [rect(9, 9, 0, 3)]),
        Ok(5)
    );
    assert_eq!(b.did(), []);
    assert_eq!(b.gpu.copied().pixels, 0);
}

/// Each run is one client after the other, who draw, drop, end, move and
/// lose their memory at any step. `play` holds the screen against a plain
/// picture at every command of the device's.
#[test]
fn honest_runs() {
    let seen = std::sync::Mutex::new([0u32; 4]);
    each(2_000, |r| {
        let mut script = vec![0; 80 + r.below(300) as usize];
        for o in &mut script {
            *o = r.next() as u8;
        }
        script[0] &= !1;
        let s = play(&script);
        assert_eq!((s.gone, s.ended), (0, 0));
        let mut all = seen.lock().unwrap();
        for (to, from) in all.iter_mut().zip([s.frames, s.lost, s.moves, s.mirrors]) {
            *to = to.saturating_add(from);
        }
    });
    let [frames, lost, moves, mirrors] = *seen.lock().unwrap();
    assert!(
        frames > 5_000 && lost > 200 && moves > 2_000 && mirrors > 1_000,
        "{frames} {lost} {moves} {mirrors}"
    );
}

/// Until the first frame the screen has what the kernel draws, also what it draws
/// just before the claim. Then its picture is gone from the device.
#[test]
fn the_kernels_console_until_the_first_frame() {
    for scattered in [false, true] {
        let mut b = Bench::small();
        b.world.borrow_mut().scattered = scattered;
        let mut console = Picture::new(80, 31, 0x0014_181f);
        let memory = b.kernels(&console);
        b.did();
        assert_eq!(b.gpu.mirror(), Ok(true));
        assert!(b.screen().as_ref() == Some(&console));
        let all = (0, 0, 80, 31);
        // 9,920 octets in three pages.
        let entries = if scattered { 3 } else { 1 };
        let first = [
            Did::Create(1, 80, 31),
            Did::Attach(1, entries),
            Did::Transfer(1, all),
            Did::SetScanout(1),
            Did::Flush(1, all),
        ];
        assert_eq!(b.did(), first);
        // It draws a line, and the next look has it.
        console.fill(&rect(0, 5, 60, 1), |x, _| x);
        b.write(memory, &console);
        assert_eq!(b.gpu.mirror(), Ok(true));
        assert_eq!(b.did(), [Did::Transfer(1, all), Did::Flush(1, all)]);
        assert!(b.screen().as_ref() == Some(&console));
        // Another one right before the claim.
        console.fill(&rect(0, 9, 60, 1), |x, _| 2 * x);
        b.write(memory, &console);
        let by = owner(1, 1);
        assert_eq!(b.gpu.claim(by, 0), Ok(Some("the kernel's")));
        assert!(b.screen().as_ref() == Some(&console));
        // The kernel draws no more, and nothing is copied.
        b.did();
        assert_eq!(b.gpu.mirror(), Ok(false));
        assert_eq!(b.did(), []);

        let (_, buffer) = b.client(by, 0x10);
        assert!(b.screen().as_ref() == Some(&console));
        assert_eq!(b.back(|d| d.resources()), 3);
        b.did();
        assert_eq!(b.gpu.present(by.badge, 0, buffer, [whole(SMALL)]), Ok(1));
        let did = b.did();
        assert_eq!(did[did.len() - 2..], [Did::Detach(1), Did::Unref(1)]);
        assert_eq!(b.screen(), Some(Picture::of(SMALL, 0x10)));
        assert_eq!(b.back(|d| d.resources()), 2);
        assert_eq!(b.gpu.mirror(), Ok(false));
    }
}

/// A run that starts after a claim, or without a framebuffer of the kernel's, has
/// no console to show. What it shows is black.
#[test]
fn no_console_after_a_claim() {
    let mut b = Bench::small();
    b.kernels(&Picture::new(80, 31, 0x55));
    b.world.borrow_mut().console = None;
    b.did();
    assert_eq!(b.gpu.mirror(), Ok(false));
    assert_eq!(b.did(), []);
    b.gpu.darken().unwrap();
    assert_eq!(b.screen(), Some(Picture::of(SMALL, 0)));
    assert_eq!(Bench::small().gpu.mirror(), Ok(false));
    // Nor is there one if the device has no memory for it.
    let mut b = Bench::start(Some(SMALL), |d| d.most = 1_000).unwrap();
    b.kernels(&Picture::new(80, 31, 0x55));
    assert_eq!(b.gpu.mirror(), Ok(false));
}

/// Somebody claims the kernel's console through the other driver, and draws where the
/// kernel drew. None of that is ever seen here, neither by the next look nor by a
/// claim, and the kernel's old text goes.
#[test]
fn a_console_that_is_claimed_elsewhere() {
    for looks in [false, true] {
        let mut b = Bench::small();
        let console = Picture::new(80, 31, 0x55);
        let memory = b.kernels(&console);
        assert_eq!(b.gpu.mirror(), Ok(true));
        assert!(b.screen().as_ref() == Some(&console));
        b.world.borrow_mut().console = None;
        b.write(memory, &Picture::new(80, 31, 0xbad));
        let black = Picture::of(SMALL, 0);
        b.back(|d| d.allowed = Some(vec![console.clone(), black.clone()]));
        if looks {
            assert_eq!(b.gpu.mirror(), Ok(false));
            assert!(b.screen().as_ref() == Some(&black));
            assert_eq!(b.back(|d| d.resources()), 1);
        }
        assert_eq!(b.gpu.claim(owner(1, 1), 0), Ok(None));
        let left = if looks { &black } else { &console };
        assert!(b.screen().as_ref() == Some(left));
        assert_eq!(b.gpu.mirror(), Ok(false));
        assert!(b.screen().as_ref() == Some(left));
    }
}

/// Another mode while the kernel's console is there, and a claim that ends before
/// its first frame.
#[test]
fn the_console_goes_with_a_mode_and_in_the_dark() {
    for dark in [false, true] {
        let mut b = Bench::start(None, |_| {}).unwrap();
        b.kernels(&Picture::new(80, 31, 0x55));
        assert_eq!(b.gpu.mirror(), Ok(true));
        let by = owner(1, 1);
        b.gpu.claim(by, 0).unwrap();
        if dark {
            b.gpu.settle(|_| false).unwrap();
            b.gpu.darken().unwrap();
        } else {
            b.gpu.set_mode(by.badge, 0, 1280, 800).unwrap();
        }
        assert_eq!(b.screen(), Some(Picture::of(b.mode(), 0)));
        assert_eq!(b.back(|d| d.resources()), 1);
    }
}

/// The client takes its memory away at each step of a frame. The screen keeps
/// the last whole one, and nobody sees the foreign pages.
#[test]
fn memory_taken_away_at_each_step() {
    for scattered in [false, true] {
        let mut told = 0;
        for step in 0..6 {
            let mut b = Bench::small();
            b.world.borrow_mut().scattered = scattered;
            let by = owner(1, 1);
            let (memory, buffer) = b.client(by, 0x10);
            b.gpu.present(by.badge, 0, buffer, [whole(SMALL)]).unwrap();
            let old = b.screen().unwrap();
            let mut p = old.clone();
            p.fill(&rect(0, 0, 30, 30), |x, y| x * y);
            b.write(memory, &p);
            let world = Rc::clone(&b.world);
            let mut n = 0;
            b.back(|d| {
                d.allowed = Some(vec![old.clone(), p.clone()]);
                d.before = Some(Box::new(move |_| {
                    if n == step {
                        world.borrow_mut().revoke(memory);
                    }
                    n += 1;
                }));
            });
            let r = b.gpu.present(by.badge, 0, buffer, [rect(0, 0, 30, 30)]);
            let screen = b.screen().unwrap();
            assert!(!screen.pixels.contains(&FOREIGN));
            match r {
                Ok(2) => assert_eq!(screen, p),
                no => {
                    assert_eq!(no, Err(Fail::No(Refusal::BufferLost)), "step {step}");
                    assert_eq!(screen, old);
                    assert_eq!(b.gpu.frame(), 1);
                    told += 1;
                }
            }
            // The next frame, from another buffer, has all in it.
            b.back(|d| (d.before, d.allowed) = (None, None));
            if !b.world.borrow().memories[memory].gone {
                b.world.borrow_mut().revoke(memory);
            }
            b.gpu.drop_buffer(by.badge, buffer).unwrap();
            let more = b.memory(SMALL.octets());
            p.fill(&rect(50, 40, 3, 3), |_, _| 7);
            b.write(more, &p);
            let next = b.import(by, more).unwrap();
            let damage = [rect(0, 0, 30, 30), rect(50, 40, 3, 3)];
            b.gpu.present(by.badge, 0, next, damage).unwrap();
            assert_eq!(b.screen().unwrap(), p);
        }
        assert!(told >= 2, "{told}");
    }
}

/// The mapping goes while the list is made.
#[test]
fn memory_that_is_gone_before() {
    let mut b = Bench::small();
    let by = owner(1, 1);
    let (memory, buffer) = b.client(by, 0x10);
    b.world.borrow_mut().revoke(memory);
    b.did();
    let r = b.gpu.present(by.badge, 0, buffer, [whole(SMALL)]);
    assert_eq!(r, no(Refusal::BufferLost));
    assert_eq!(b.did(), []);
    assert_eq!(b.gpu.drop_buffer(by.badge, buffer), Ok(()));
    let r = b.import(by, memory);
    assert_eq!(r, no(Refusal::BadBuffer));
}

#[test]
fn a_buffer_must_fit() {
    let mut b = Bench::small();
    let by = owner(1, 1);
    let m = b.memory(SMALL.octets());
    let (w, h) = (SMALL.width, SMALL.height);
    let good = PixelFormat::BGRX8888;
    let mut import = |by, format, size| b.gpu.import(by, m, format, size);
    assert_eq!(import(1, good, (w, h, w * 4)), no(Refusal::NotClaimed));
    b.gpu.claim(by, 0).unwrap();
    let mut import = |format, size| b.gpu.import(by.badge, m, format, size);
    // Rows with something between them, more than the screen, another format,
    // more than the memory.
    for (format, size) in [
        (good, (w, h, w * 4 + 4)),
        (good, (w, h + 1, w * 4)),
        (PixelFormat::RGBX8888, (w, h, w * 4)),
        (good, (w, 0, w * 4)),
        (good, (u32::MAX, h, u32::MAX)),
    ] {
        assert_eq!(import(format, size), no(Refusal::BadBuffer), "{size:?}");
    }
    // One that isn't the screen's size can be imported, but not shown.
    let id = import(good, (w - 1, h, w * 4 - 4)).unwrap();
    let r = b.gpu.present(by.badge, 0, id, [rect(0, 0, 1, 1)]);
    assert_eq!(r, no(Refusal::BadDamage));
    for bad in [
        rect(0, 0, w + 1, 1),
        rect(1, 0, w, 1),
        rect(u32::MAX, 0, 2, 1),
    ] {
        let id = b.import(by, m).unwrap();
        let r = b.gpu.present(by.badge, 0, id, [bad]);
        assert_eq!(r, no(Refusal::BadDamage));
        b.gpu.drop_buffer(by.badge, id).unwrap();
    }
    assert_eq!(
        b.gpu.present(by.badge, 1, id, NO_DAMAGE),
        no(Refusal::NoSuchOutput)
    );
    assert_eq!(
        b.gpu.present(by.badge, 0, 99, NO_DAMAGE),
        no(Refusal::NoSuchBuffer)
    );
    assert_eq!(b.gpu.present(1, 0, id, NO_DAMAGE), no(Refusal::NotClaimed));
    assert_eq!(b.gpu.flip(by.badge, 0, id), Refusal::NotSupported);
    assert_eq!(b.gpu.flip(by.badge, 0, 99), Refusal::NoSuchBuffer);
}

/// Only the last frame's client may claim the output anew, and whoever gets it
/// begins with a whole frame.
#[test]
fn one_client_after_the_other() {
    let mut b = Bench::small();
    let (one, two, other) = (owner(1, 1), owner(2, 1), owner(3, 2));
    assert_eq!(b.gpu.claim(one, 0), Ok(Some("the kernel's")));
    assert_eq!(b.gpu.claim(one, 0), Ok(None));
    assert_eq!(b.gpu.claim(one, 1), no(Refusal::NoSuchOutput));
    assert_eq!(b.gpu.claim(other, 0), no(Refusal::AlreadyClaimed));
    let (_, buffer) = b.client(one, 0x10);
    b.gpu.present(one.badge, 0, buffer, [whole(SMALL)]).unwrap();
    b.gpu.present(one.badge, 0, buffer, [whole(SMALL)]).unwrap();
    // A newer session of the same grant takes it, and all buffers are gone.
    let (_, new) = b.client(two, 0x20);
    assert_eq!(b.world.borrow().mappings.iter().flatten().count(), 1);
    assert_eq!(
        b.gpu.present(one.badge, 0, buffer, NO_DAMAGE),
        no(Refusal::NotClaimed)
    );
    // The picture stays until the new one's first frame, which is whole even
    // if the client says that hardly anything changed.
    assert_eq!(b.screen().unwrap(), Picture::of(SMALL, 0x10));
    b.gpu
        .present(two.badge, 0, new, [rect(0, 0, 1, 1)])
        .unwrap();
    assert_eq!(b.screen().unwrap(), Picture::of(SMALL, 0x20));
    // It ends, and the output is free.
    b.gpu.settle(|_| false).unwrap();
    assert_eq!(b.gpu.owner(), None);
    assert_eq!(b.screen().unwrap(), Picture::of(SMALL, 0x20));
    assert_eq!(b.gpu.claim(other, 0), Ok(None));
}

#[test]
fn the_screen_goes_dark() {
    let mut b = Bench::small();
    let by = owner(1, 1);
    let (_, buffer) = b.client(by, 0x10);
    b.gpu.present(by.badge, 0, buffer, [whole(SMALL)]).unwrap();
    b.gpu.settle(|_| false).unwrap();
    b.gpu.darken().unwrap();
    assert_eq!(b.screen().unwrap(), Picture::of(SMALL, 0));
    assert_eq!(b.back(|d| d.resources()), 1);
    // Without memory for a black picture it shows nothing.
    b.back(|d| d.most = 0);
    b.gpu.darken().unwrap();
    assert_eq!(b.back(|d| d.scanout), 0);
    // And goes on with the next client.
    b.back(|d| d.most = 1 << 20);
    let (_, buffer) = b.client(by, 0x20);
    b.gpu
        .present(by.badge, 0, buffer, [rect(0, 0, 1, 1)])
        .unwrap();
    assert_eq!(b.screen().unwrap(), Picture::of(SMALL, 0x20));
}

#[test]
fn another_mode() {
    let mut b = Bench::start(None, |_| {}).unwrap();
    assert_eq!(b.mode(), FALLBACK);
    let all: Vec<Mode> = b.gpu.modes(0).unwrap().collect();
    assert_eq!((all.len(), all[0]), (7, FALLBACK));
    assert!(b.gpu.modes(1).is_err());
    let by = owner(1, 1);
    let (_, buffer) = b.client(by, 0x10);
    b.gpu
        .present(by.badge, 0, buffer, [whole(FALLBACK)])
        .unwrap();
    b.did();
    // The one that it has changes nothing, nor does one that there isn't, or
    // that somebody else asks for, or that the device has no memory for.
    assert_eq!(b.gpu.set_mode(by.badge, 0, 1024, 768), Ok(()));
    for (w, h) in [(1600, 900), (0, 0), (1 << 31, 1 << 31), (1025, 768)] {
        assert_eq!(b.gpu.set_mode(by.badge, 0, w, h), no(Refusal::NotSupported));
    }
    assert_eq!(b.gpu.set_mode(1, 0, 1280, 800), no(Refusal::NotClaimed));
    assert_eq!(b.did(), []);
    b.back(|d| d.most = 2 * FALLBACK.octets());
    assert_eq!(
        b.gpu.set_mode(by.badge, 0, 1280, 800),
        no(Refusal::NoMemory)
    );
    assert_eq!(b.screen().unwrap(), Picture::of(FALLBACK, 0x10));
    assert_eq!(b.gpu.present(by.badge, 0, buffer, NO_DAMAGE), Ok(2));

    b.back(|d| d.most = 1 << 26);
    assert_eq!(b.gpu.set_mode(by.badge, 0, 1920, 1080), Ok(()));
    let wide = Mode::of(1920, 1080).unwrap();
    assert_eq!((b.mode(), b.gpu.owner()), (wide, Some(by)));
    assert_eq!(b.screen().unwrap(), Picture::of(wide, 0));
    assert_eq!(b.back(|d| d.resources()), 1);
    assert!(b.world.borrow().mappings.iter().all(Option::is_none));
    assert_eq!(
        b.gpu.present(by.badge, 0, buffer, NO_DAMAGE),
        no(Refusal::NoSuchBuffer)
    );
    // The first frame has all in it, whatever its damage is.
    let m = b.memory(wide.octets());
    b.write(m, &Picture::of(wide, 5));
    let buffer = b.import(by, m).unwrap();
    b.gpu
        .present(by.badge, 0, buffer, [rect(3, 3, 1, 1)])
        .unwrap();
    assert_eq!(b.screen().unwrap(), Picture::of(wide, 5));
    // The window has room for one of these, and not for two.
    let m = b.memory(wide.octets());
    assert_eq!(b.import(by, m), no(Refusal::NoMemory));
    b.gpu.drop_buffer(by.badge, buffer).unwrap();
    b.import(by, m).unwrap();
}

/// Every mode's frame in pages that lie one by one, as without an IOMMU.
#[test]
fn scattered_pages() {
    for (w, h) in [(1024, 768), (1680, 1050), (1920, 1200)] {
        let mode = Mode::of(w, h).unwrap();
        let mut b = Bench::start(Some(mode), |d| d.world.borrow_mut().scattered = true).unwrap();
        let by = owner(1, 1);
        b.gpu.claim(by, 0).unwrap();
        let m = b.memory(mode.octets());
        let mut p = Picture::of(mode, 0);
        p.fill(&whole(mode), |x, y| x << 16 | y);
        b.write(m, &p);
        let buffer = b.import(by, m).unwrap();
        b.did();
        b.gpu.present(by.badge, 0, buffer, [whole(mode)]).unwrap();
        let entries = mode.octets().div_ceil(4096) as u32;
        assert_eq!(b.did()[0], Did::Attach(1, entries));
        assert_eq!(b.screen().unwrap(), p);
    }
}

/// No memory: for the kernel's mapping, or for the device's pictures.
#[test]
fn no_memory_for_a_buffer() {
    let mut b = Bench::small();
    let by = owner(1, 1);
    b.gpu.claim(by, 0).unwrap();
    let m = b.memory(SMALL.octets());
    b.world.borrow_mut().full = true;
    assert_eq!(b.import(by, m), no(Refusal::NoMemory));
    b.world.borrow_mut().full = false;
    for most in [0, SMALL.octets()] {
        b.back(|d| d.most = most);
        assert_eq!(b.import(by, m), no(Refusal::NoMemory));
        assert_eq!(b.gpu.owner(), Some(by), "the claim stays");
        assert!(b.world.borrow().mappings.iter().all(Option::is_none));
    }
    b.back(|d| d.most = 1 << 20);
    let all: Vec<u32> = (0..4).map(|_| b.import(by, m).unwrap()).collect();
    assert_eq!(b.import(by, m), no(Refusal::TooManyBuffers { maximum: 4 }));
    for id in all {
        b.gpu.present(by.badge, 0, id, [whole(SMALL)]).unwrap();
        b.gpu.drop_buffer(by.badge, id).unwrap();
    }
}

/// A device without a screen has no output, and one that can't say its modes
/// has all of the table.
#[test]
fn other_devices() {
    let mut b = Bench::start(None, |d| d.scanouts = 0).unwrap();
    assert_eq!(b.gpu.mode(), None);
    assert!(b.gpu.modes(0).is_err());
    assert_eq!(b.gpu.claim(owner(1, 1), 0), no(Refusal::NoSuchOutput));
    assert_eq!(b.gpu.set_mode(0, 0, 1024, 768), no(Refusal::NoSuchOutput));
    b.gpu.darken().unwrap();
    b.rest().unwrap();
    let b = Bench::start(None, |d| d.edid = Vec::new()).unwrap();
    assert_eq!(b.gpu.modes(0).unwrap().count(), 8);
}

// ---- How often it wakes up for the kernel's console ---------------------------

/// The driver's loop, which sleeps until something is due: how often it wakes up in
/// 10 s, if the console is shown until this time.
fn wakes(output: Option<()>, until: u64) -> u64 {
    let (mut now, mut wakes) = (5_000, 0);
    let end = now + 10_000;
    let mut mirror = Mirror::of(&output);
    while let Some(at) = mirror.due() {
        now = at.max(now);
        if now >= end {
            break;
        }
        wakes += 1;
        assert!(wakes < 1_000, "it never sleeps");
        // Without a device the loop ends here.
        if output.is_some() && mirror.is_due(now) {
            mirror.did(now < until, now);
        }
    }
    wakes
}

#[test]
fn a_driver_without_an_output_never_wakes() {
    assert_eq!(wakes(None, u64::MAX), 0);
    assert!(!Mirror::of(&None::<()>).is_due(u64::MAX));
}

#[test]
fn the_console_is_copied_ten_times_a_second_until_it_is_gone() {
    assert_eq!(wakes(Some(()), u64::MAX), 10_000 / MIRROR_MS);
    // The last one finds that it is gone.
    assert_eq!(wakes(Some(()), 5_000 + 1_000), 11);
}
