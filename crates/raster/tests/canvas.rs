// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The canvas, whole pixels and masks: octet for octet, by the kernel
//! console's formula.

mod common;

use aspis_raster::{Canvas, Color, Error, Format, MAX_SIDE, Mask, Opacity, Paint, PixelRect};
use common::Random;

/// `kernel/src/console.rs`, `blend`, for one color.
fn kernel(from: u8, to: u8, t: u8) -> u8 {
    ((from as u32 * (255 - t as u32) + to as u32 * t as u32) / 255) as u8
}

#[test]
fn the_kernels_formula_is_still_the_one_that_these_tests_have() {
    let source = include_str!("../../../kernel/src/console.rs");
    let formula = "((a as u32 * (255 - t as u32) + b as u32 * t as u32) / 255) as u8";
    assert!(source.contains(formula), "the console blends another way");
}

#[test]
fn a_mask_is_drawn_as_the_kernel_draws_a_glyph() {
    let mut r = Random(5);
    let cover: Vec<u8> = (0..=255).collect();
    let mask = Mask::new(&cover, 256, 1).unwrap();
    for from in 0..=255u8 {
        let color = Color::rgb(r.next() as u8, from, 255 - from);
        for format in [Format::Bgrx8888, Format::Rgbx8888] {
            let mut octets = vec![from; 256 * 4];
            let mut canvas = Canvas::new(&mut octets, 256, 1, 1024, format).unwrap();
            canvas.draw_mask(&mask, 0, 0, &Paint::new(color));
            for (t, pixel) in octets.chunks(4).enumerate() {
                let t = t as u8;
                let [r, g, b] = [color.r, color.g, color.b].map(|to| kernel(from, to, t));
                let want = match (t, format) {
                    (0, _) => [from; 4],
                    (_, Format::Bgrx8888) => [b, g, r, 0],
                    (_, Format::Rgbx8888) => [r, g, b, 0],
                };
                assert_eq!(pixel, want, "{t} over {from}");
            }
        }
    }
}

#[test]
fn alpha_and_opacity_are_rounded_once() {
    for (alpha, opacity) in [
        (255, 65535),
        (128, 65535),
        (255, 32768),
        (77, 12345),
        (1, 1),
        (0, 9),
    ] {
        let paint = Paint::with_opacity(Color::rgba(0, 0, 0, alpha), Opacity(opacity));
        for cover in 0..=255u8 {
            // To the nearest: 2 |t w - product| is at most w.
            let whole = 255 * 65535u64;
            let product = cover as u64 * alpha as u64 * opacity as u64;
            let off = (paint.t(cover) as u64 * whole).abs_diff(product);
            assert!(2 * off <= whole, "{cover} {alpha} {opacity}");
        }
        assert_eq!(paint.t(0), 0);
    }
    let full = Paint::new(Color::rgb(1, 2, 3));
    assert!((0..=255).all(|cover| full.t(cover) == cover));
    assert_eq!(
        Paint::with_opacity(Color::rgb(0, 0, 0), Opacity::NONE).t(255),
        0
    );
    // A half of 255 is 127.5, and 32768 is a little more than a half.
    assert_eq!(
        Paint::with_opacity(Color::rgb(0, 0, 0), Opacity(32768)).t(255),
        128
    );
    assert_eq!(
        Paint::with_opacity(Color::rgb(0, 0, 0), Opacity(32767)).t(255),
        127
    );
}

#[test]
fn a_canvas_checks_its_shape_once() {
    let mut octets = [0; 100];
    let mut new = |w, h, stride| Canvas::new(&mut octets, w, h, stride, Format::Bgrx8888).err();
    assert_eq!(new(5, 5, 20), None);
    // The last row may end with its last pixel.
    assert_eq!(new(4, 5, 21), None);
    assert_eq!(new(5, 5, 21), Some(Error::Shape));
    assert_eq!(new(5, 5, 19), Some(Error::Shape));
    assert_eq!(new(5, 6, 20), Some(Error::Shape));
    assert_eq!(new(0, 9, 0), None);
    assert_eq!(new(9, 0, 36), None);
    assert_eq!(new(1, 3, usize::MAX), Some(Error::Shape));
    assert_eq!(new(MAX_SIDE + 1, 0, 1 << 20), Some(Error::Shape));
    assert_eq!(new(0, MAX_SIDE + 1, 0), Some(Error::Shape));

    assert!(Mask::new(&[0; 12], 3, 4).is_ok());
    assert_eq!(Mask::new(&[0; 12], 3, 3).err(), Some(Error::Shape));
    assert_eq!(Mask::new(&[0; 12], 4, 4).err(), Some(Error::Shape));
    assert_eq!(Mask::new(&[], 0, MAX_SIDE + 1).err(), Some(Error::Shape));

    let mut some = [0; 16];
    let canvas = Canvas::new(&mut some, 4, 1, 16, Format::Rgbx8888).unwrap();
    assert_eq!(canvas.at(i32::MAX - 3, 0).err(), Some(Error::Overflow));
    let canvas = Canvas::new(&mut some, 4, 1, 16, Format::Rgbx8888).unwrap();
    assert!(canvas.at(i32::MAX - 4, i32::MIN).is_ok());
}

/// A slow drawing of a mask, pixel by pixel in all of the canvas.
#[test]
fn random_rectangles_and_masks_change_their_own_pixels_alone() {
    let mut r = Random(9);
    for round in 0..3_000 {
        let (w, h) = (r.within(0, 12) as u32, r.within(0, 12) as u32);
        let stride = w as usize * 4 + r.within(0, 9) as usize;
        let origin = (r.within(-20, 20) as i32, r.within(-20, 20) as i32);
        let mut near = || (r.within(-8, 20) as i32, r.within(-8, 20) as i32);
        let (a, b, c) = (near(), near(), near());
        let clip = PixelRect::new(
            origin.0 + a.0,
            origin.1 + a.1,
            origin.0 + b.0,
            origin.1 + b.1,
        );
        let at = (origin.0 + c.0, origin.1 + c.1);
        let (mw, mh) = (r.within(0, 10) as u32, r.within(0, 10) as u32);
        let cover: Vec<u8> = (0..mw * mh)
            .map(|_| if r.one_in(3) { 255 } else { r.next() as u8 })
            .collect();
        let whole = r.one_in(2);
        let color = Color::rgba(
            r.next() as u8,
            r.next() as u8,
            r.next() as u8,
            r.next() as u8,
        );
        let paint = Paint::with_opacity(color, Opacity(r.next() as u16));

        let before: Vec<u8> = (0..stride * h as usize).map(|_| r.next() as u8).collect();
        let mut got = before.clone();
        let mut canvas = Canvas::new(&mut got, w, h, stride, Format::Rgbx8888)
            .unwrap()
            .at(origin.0, origin.1)
            .unwrap();
        canvas.set_clip(clip);
        if whole {
            canvas.fill_rect(PixelRect::sized(at.0, at.1, mw, mh), &paint);
        } else {
            canvas.draw_mask(&Mask::new(&cover, mw, mh).unwrap(), at.0, at.1, &paint);
        }

        let mut want = before;
        for y in 0..h as i32 {
            for x in 0..w as i32 {
                let (sx, sy) = (origin.0 + x, origin.1 + y);
                let (mx, my) = (sx - at.0, sy - at.1);
                let clipped = sx < clip.x0 || sx >= clip.x1 || sy < clip.y0 || sy >= clip.y1;
                if clipped || mx < 0 || my < 0 || mx >= mw as i32 || my >= mh as i32 {
                    continue;
                }
                let c = if whole {
                    255
                } else {
                    cover[(my as u32 * mw + mx as u32) as usize]
                };
                let t = paint.t(c);
                if t == 0 {
                    continue;
                }
                let start = y as usize * stride + x as usize * 4;
                let pixel = &mut want[start..start + 4];
                for (from, to) in pixel.iter_mut().zip([color.r, color.g, color.b]) {
                    *from = kernel(*from, to, t);
                }
                pixel[3] = 0;
            }
        }
        assert_eq!(got, want, "round {round}");
    }
}

#[test]
fn rectangles_at_the_ends_of_the_numbers() {
    let all = PixelRect::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX);
    assert_eq!(all.width(), u32::MAX);
    assert_eq!(all.area(), u32::MAX as u64 * u32::MAX as u64);
    let backward = PixelRect::new(5, 5, 4, 9);
    assert_eq!(
        (backward.width(), backward.height(), backward.area()),
        (0, 0, 0)
    );
    let some = PixelRect::new(1, 2, 3, 4);
    assert_eq!(some.union(&backward), some);
    assert_eq!(backward.union(&some), some);
    assert_eq!(some.intersect(&backward), PixelRect::EMPTY);
    assert!(all.contains(&some) && !some.contains(&all) && some.contains(&backward));
    assert_eq!(
        some.union(&PixelRect::new(-1, 9, 0, 10)),
        PixelRect::new(-1, 2, 3, 10)
    );
    assert_eq!(PixelRect::sized(i32::MAX - 1, 0, 5, 1).width(), 1);

    let mut octets = [7; 16];
    let mut canvas = Canvas::new(&mut octets, 2, 2, 8, Format::Rgbx8888).unwrap();
    canvas.fill_rect(all, &Paint::new(Color::rgb(1, 2, 3)));
    let cover = [255; 4];
    let mask = Mask::new(&cover, 2, 2).unwrap();
    canvas.draw_mask(&mask, i32::MAX, i32::MIN, &Paint::new(Color::rgb(9, 9, 9)));
    assert_eq!(octets, [1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0]);
}
