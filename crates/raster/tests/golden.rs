// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Checksums of a fixed set of pictures. They are the same on every machine
//! and at every level of optimization: the library works in whole numbers,
//! and takes the few functions of `f64` that it needs from `libm`. Nothing
//! here takes a sine or a root from `std` either.
//!
//! **A changed checksum is a changed picture.** The other tests say whether a
//! picture is right, and only then the new number goes in here.

mod common;

use aspis_raster::{
    Color, FillRule, Format, Mask, Opacity, Paint, Path, PixelRect, Raster, Renderer, Transform,
};
use common::{Picture, Random, k, n, p, paths};

/// FNV-1a, 64 bits.
fn checksum(octets: &[u8]) -> u64 {
    octets.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &octet| {
        (hash ^ u64::from(octet)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

const ALL: PixelRect = PixelRect::new(0, 0, 64, 48);

/// One picture in both formats, over a gray that isn't even. The second holds
/// the same colors in the other order.
fn both(draw: impl Fn(&mut Raster, &mut aspis_raster::Canvas<'_>)) -> u64 {
    let mut raster = Raster::new().unwrap();
    let mut picture = |format| {
        let mut picture = Picture::new(ALL);
        for (i, pixel) in picture.octets.chunks_mut(4).enumerate() {
            pixel.copy_from_slice(&[(i * 5 % 251) as u8; 4]);
        }
        draw(&mut raster, &mut picture.canvas(format));
        picture.octets
    };
    let (bgrx, rgbx) = (picture(Format::Bgrx8888), picture(Format::Rgbx8888));
    for (a, b) in bgrx.chunks(4).zip(rgbx.chunks(4)) {
        assert_eq!([a[2], a[1], a[0], a[3]], b);
    }
    checksum(&bgrx)
}

fn fill(path: &Path, t: Transform, rule: FillRule, paint: Paint) -> u64 {
    both(|raster, canvas| raster.fill_path(canvas, path, &t, rule, &paint).unwrap())
}

const INK: Paint = Paint::new(Color::rgb(20, 90, 200));
const GLASS: Paint = Paint::with_opacity(Color::rgba(250, 120, 10, 200), Opacity(40_000));

fn star() -> Path {
    let points = [
        p(32.0, 2.0),
        p(45.0, 44.0),
        p(8.5, 17.25),
        p(55.5, 17.25),
        p(19.0, 44.0),
    ];
    Path::polygon(&points).unwrap()
}

fn pie() -> Path {
    let mut path = Path::new();
    path.move_to(p(30.0, 24.0)).unwrap();
    path.line_to(p(52.0, 24.0)).unwrap();
    path.arc_to(n(22.0), n(17.0), n(30.0), true, true, p(30.0, 6.0))
        .unwrap();
    path.close().unwrap();
    path
}

fn curves() -> Path {
    let mut path = Path::new();
    path.move_to(p(3.0, 40.0)).unwrap();
    path.quad_to(p(10.0, -20.0), p(24.5, 30.0)).unwrap();
    path.cubic_to(p(70.0, 70.0), p(-5.0, -30.0), p(60.0, 9.0))
        .unwrap();
    path.line_to(p(44.0, 46.0)).unwrap();
    path
}

#[test]
fn a_fixed_set_of_pictures() {
    use FillRule::{EvenOdd, NonZero};
    let one = Transform::IDENTITY;
    let turned = Transform::rotate_about(n(33.0), p(32.0, 24.0)).unwrap();
    let leaning = Transform::skew_x(n(-20.0)).unwrap();
    let small = Transform::scale(k(0.25), k(0.3125));
    let frame =
        Path::rect_stroke(n(5.25), n(6.0), n(50.0), n(33.0), n(9.0), n(9.0), n(3.0)).unwrap();
    let boxed = Path::rounded_rect(n(4.0), n(4.5), n(55.0), n(39.0), n(20.0), n(7.5)).unwrap();
    let oval = Path::ellipse(p(31.5, 23.25), n(28.0), n(12.5)).unwrap();
    let got = [
        ("oval", fill(&oval, one, NonZero, INK)),
        ("oval, turned", fill(&oval, turned, NonZero, GLASS)),
        ("box", fill(&boxed, one, NonZero, GLASS)),
        ("box, leaning", fill(&boxed, leaning, NonZero, INK)),
        ("frame", fill(&frame, one, EvenOdd, INK)),
        ("frame, small", fill(&frame, small, NonZero, INK)),
        ("star, nonzero", fill(&star(), one, NonZero, INK)),
        ("star, even-odd", fill(&star(), one, EvenOdd, GLASS)),
        ("star, turned", fill(&star(), turned, EvenOdd, INK)),
        ("pie", fill(&pie(), one, NonZero, INK)),
        ("pie, turned", fill(&pie(), turned, NonZero, GLASS)),
        ("curves, nonzero", fill(&curves(), one, NonZero, GLASS)),
        ("curves, even-odd", fill(&curves(), one, EvenOdd, INK)),
        (
            "whole pixels",
            both(|raster, canvas| {
                raster.fill_rect(canvas, PixelRect::new(-3, 5, 40, 30), &INK);
                raster.fill_rect(canvas, PixelRect::new(30, 20, 99, 44), &GLASS);
            }),
        ),
        (
            "a mask",
            both(|raster, canvas| {
                let mut cover = vec![0; 64 * 48];
                raster
                    .cover_path(&star(), &one, NonZero, ALL, &mut cover)
                    .unwrap();
                let mask = Mask::new(&cover, 64, 48).unwrap();
                raster.draw_mask(canvas, &mask, 7, -4, &GLASS);
            }),
        ),
        (
            "500 random paths",
            both(|raster, canvas| {
                let mut r = Random(61);
                for _ in 0..500 {
                    let path = paths::path(&mut r, 48, 2_000);
                    let t = paths::transform(&mut r, 48);
                    let rule = if r.one_in(2) { NonZero } else { EvenOdd };
                    let mut octet = || r.next() as u8;
                    let color = Color::rgba(octet(), octet(), octet(), octet());
                    raster
                        .fill_path(canvas, &path, &t, rule, &Paint::new(color))
                        .unwrap();
                }
            }),
        ),
    ];
    let shown: Vec<String> = got
        .iter()
        .map(|(name, sum)| format!("(\"{name}\", 0x{sum:016x}),"))
        .collect();
    let want = WANT.map(|(name, sum)| format!("(\"{name}\", 0x{sum:016x}),"));
    assert_eq!(shown, want, "\n{}", shown.join("\n"));
}

const WANT: [(&str, u64); 16] = [
    ("oval", 0xe357_155f_7da4_56c7),
    ("oval, turned", 0xb1f1_13a7_3c70_7d97),
    ("box", 0x7848_bca5_9749_eeda),
    ("box, leaning", 0x85dd_1d99_7b0b_666b),
    ("frame", 0x6bc9_c804_e46e_7f3c),
    ("frame, small", 0x3805_e866_d751_7e01),
    ("star, nonzero", 0xde95_4fc6_7ee0_3c76),
    ("star, even-odd", 0x9022_6d9c_1781_0e50),
    ("star, turned", 0x37e9_054f_1f18_5c12),
    ("pie", 0xedce_6160_4ec4_888e),
    ("pie, turned", 0xe537_88f4_f4d4_29a4),
    ("curves, nonzero", 0xfc63_ebfe_7e08_45c7),
    ("curves, even-odd", 0x98a4_1d91_2db9_05b2),
    ("whole pixels", 0x9d66_7109_c0b0_c5c8),
    ("a mask", 0x824e_ca15_0718_9e36),
    ("500 random paths", 0xed95_a6fa_1261_568c),
];
