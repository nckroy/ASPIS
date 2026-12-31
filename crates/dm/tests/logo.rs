// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logo: that `build.rs` reads its file as SVG means it, and refuses what it
//! doesn't know. **resvg is the judge,** which reads the same file with a reader of
//! its own.

#[path = "../../svg/tests/common/letters.rs"]
#[allow(dead_code, reason = "there is no letter here")]
mod letters;
#[path = "../build/svg.rs"]
#[allow(dead_code, reason = "build.rs uses the rest")]
mod reader;
#[path = "common/sheet.rs"]
mod sheet;

use aspis_dm::{
    logo::{PARTS, RING, RING_INSIDE, RING_STEPS, VIEW},
    look::LETTERS,
    relief,
    scene::{Fixed, Scene, Shape},
    windows::Area,
};
use aspis_raster::{Color, FillRule};
use aspis_svg::ROOT;
use resvg::{tiny_skia, usvg};
use sheet::Sheet;

const FILE: &str = include_str!("../../../assets/logo/aspis-boot.svg");
const SIZE: (i32, i32) = (640, 224);
/// How much finer resvg draws on each axis: at the same size its own edges are off
/// by more than ours.
const FINER: i32 = 8;

/// The file's names, how many paths each part has, and all pieces of them.
#[test]
fn it_has_these_parts() {
    let parts: Vec<_> = PARTS.iter().map(|p| (p.name, p.pieces.len())).collect();
    let want = [
        ("body", 5),
        ("helmet", 1),
        ("spear", 1),
        ("shield", 1),
        ("word", 6),
    ];
    assert_eq!(parts, want);
    let paths = PARTS.iter().flat_map(|part| part.pieces);
    assert_eq!(
        paths
            .clone()
            .filter(|p| p.rule == FillRule::EvenOdd)
            .count(),
        1
    );
    // The file has 248 commands with their repeats, and the shield is an ellipse,
    // which has six here.
    let is_shield = |p: &&aspis_dm::logo::Piece| p.path == PARTS[3].pieces[0].path;
    let segments: usize = paths
        .clone()
        .filter(|p| !is_shield(p))
        .map(|p| p.path.len())
        .sum();
    assert_eq!(segments, commands(FILE));
    assert_eq!((RING.len(), RING_INSIDE.len(), RING_STEPS.len()), (6, 6, 3));
    assert_eq!(VIEW, [0, -176, 2421, 905]);
}

/// Counts the pieces of all paths in the file, in another way than the reader: by
/// how many numbers follow each command.
fn commands(text: &str) -> usize {
    let mut all = 0;
    for path in text.split(" d=\"").skip(1) {
        let path = path.split('"').next().unwrap();
        let mut rest = path;
        while let Some(command) = rest.chars().next() {
            let end = rest[1..].find(|c: char| c.is_ascii_alphabetic());
            let (numbers, next) = rest[1..].split_at(end.unwrap_or(rest.len() - 1));
            let spaced = numbers.replace('-', " -");
            let many = spaced.split([' ', ',']).filter(|n| !n.is_empty()).count();
            let each = match command {
                'M' | 'L' => 2,
                'H' | 'V' => 1,
                'C' => 6,
                'A' => 7,
                _ => 1,
            };
            assert!(command == 'Z' || many % each == 0);
            all += (many / each).max(1);
            rest = next;
        }
    }
    all
}

// ---- Against resvg ------------------------------------------------------------

/// The document around these elements, with the file's own `defs` and word.
fn svg(ground: &str, elements: &str) -> String {
    let between = |from: &str, to: &str| {
        let at = FILE.find(from).unwrap();
        &FILE[at..at + FILE[at..].find(to).unwrap() + to.len()]
    };
    let defs = between("<defs>", "</defs>");
    let word = between("<g transform=\"translate(657 0)\">", "</g>");
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{0}\" height=\"{1}\">\
         {defs}<defs><g id=\"word\">{word}</g>\
         <ellipse id=\"ring\" cx=\"284\" cy=\"274\" rx=\"98\" ry=\"59\" \
         transform=\"rotate(-45 284 274)\"/>\
         <ellipse id=\"inside\" cx=\"284\" cy=\"274\" rx=\"93\" ry=\"54\" \
         transform=\"rotate(-45 284 274)\"/></defs>\
         <rect width=\"{0}\" height=\"{1}\" fill=\"{ground}\"/>{elements}</svg>",
        SIZE.0, SIZE.1
    )
}

/// One part at its place on the pad, so many pixels away from it.
fn part(id: &str, by: f64, fill: &str) -> String {
    let scale = 430.0 / 2421.0;
    let (x, y) = (105.0 + by, 36.0 + 176.0 * scale + by);
    let figure = match id {
        "word" => "",
        _ => "translate(-127.2 -222.1) scale(1.62)",
    };
    format!(
        "<g fill=\"{fill}\" transform=\"translate({x} {y}) scale({scale}) {figure}\">\
         <use href=\"#{id}\"/></g>"
    )
}

/// What resvg makes of it, as three colors for each pixel.
fn theirs(svg: &str) -> Vec<[i32; 3]> {
    let tree = usvg::Tree::from_str(svg, &usvg::Options::default()).unwrap();
    let (wide, high) = (SIZE.0 * FINER, SIZE.1 * FINER);
    let mut map = tiny_skia::Pixmap::new(wide as u32, high as u32).unwrap();
    let finer = tiny_skia::Transform::from_scale(FINER as f32, FINER as f32);
    resvg::render(&tree, finer, &mut map.as_mut());
    let mut sums = vec![[0; 3]; (SIZE.0 * SIZE.1) as usize];
    for (i, pixel) in map.pixels().iter().enumerate() {
        let (x, y) = (i as i32 % wide / FINER, i as i32 / wide / FINER);
        let sum = &mut sums[(y * SIZE.0 + x) as usize];
        for (sum, one) in sum
            .iter_mut()
            .zip([pixel.red(), pixel.green(), pixel.blue()])
        {
            *sum += i32::from(one);
        }
    }
    let whole = FINER * FINER;
    sums.iter()
        .map(|sum| sum.map(|n| (n + whole / 2) / whole))
        .collect()
}

fn ours(sheet: &Sheet) -> Vec<[i32; 3]> {
    let pixels = sheet.pixels.chunks(4);
    pixels.map(|p| [p[2], p[1], p[0]].map(i32::from)).collect()
}

/// How two pictures differ: the most, the mean of all pixels in which either isn't
/// one of the two plain colors, and how many of those there are.
fn compare(a: &[[i32; 3]], b: &[[i32; 3]], plain: &[[i32; 3]]) -> (i32, f64, u32) {
    let (mut worst, mut sum, mut many) = (0, 0, 0);
    for (a, b) in a.iter().zip(b) {
        let off = (0..3).map(|n| (a[n] - b[n]).abs()).max().unwrap();
        worst = worst.max(off);
        if off > 0 || !plain.contains(a) {
            sum += i64::from(off);
            many += 1;
        }
    }
    (worst, sum as f64 / f64::from(many), many)
}

/// Each part alone, white on black, has the shape that the file says. **Where one
/// piece lies over another, a pixel that both edges cross can be heavier** here than
/// in resvg, which draws finer (ADR 0104, rule 6, proposed). So it is in the limbs
/// of the body and where the word's bowls meet their stems.
///
/// The bounds are what was measured on 2026-12-31, with some room, in parts of 255:
/// 121 and 6.4 in the mean for the body, 55 and 1.7 for the word, and 3 and 0.5 for
/// the parts of one piece.
#[test]
fn each_part_has_resvgs_shape() {
    let mut scene = Scene::new();
    relief::emblem(&mut scene, |_| &[]);
    for name in [
        "body", "helmet", "spear", "shield", "word", "ring", "inside",
    ] {
        let mut one = Scene::new();
        let all = Area::new(0, 0, SIZE.0, SIZE.1);
        one.rect(1, ROOT, all, Color::rgb(0, 0, 0));
        let paths: Vec<_> = match name {
            "ring" => vec![&RING[..]],
            "inside" => vec![&RING_INSIDE[..]],
            _ => {
                let part = PARTS.iter().find(|part| part.name == name).unwrap();
                part.pieces.iter().map(|piece| piece.path).collect()
            }
        };
        // All faces stand at the same place, so any group is that of all.
        let Some(Shape::Group([to])) = scene.elements().first().map(|e| &e.shape) else {
            panic!("the first element is a group");
        };
        one.group_by(2, ROOT, *to);
        let pieces = PARTS.iter().flat_map(|part| part.pieces);
        let white = Color::rgb(255, 255, 255);
        for (path, number) in paths.iter().zip(3..) {
            let (steps, rule) = match pieces.clone().find(|p| core::ptr::eq(p.path, *path)) {
                Some(piece) => (piece.steps, piece.rule),
                None => (&RING_STEPS[..], FillRule::NonZero),
            };
            let shape = (Fixed::Own(steps), Fixed::Own(path));
            one.shape(number, 2, shape, rule, white);
        }
        let mut sheet = Sheet::new(SIZE, letters::console(), LETTERS);
        sheet.show(&one);
        let theirs = theirs(&svg("#000", &part(name, 0.0, "#fff")));
        let (worst, mean, many) = compare(&ours(&sheet), &theirs, &[[0; 3], [255; 3]]);
        println!("{name}: {worst} at most, {mean:.2} in the mean of {many} pixels");
        assert!(many > 100, "{name}");
        let (most, mean_most) = match name {
            "body" => (130, 8.0),
            "word" => (64, 2.5),
            _ => (8, 1.0),
        };
        assert!(worst <= most, "{name}: {worst}");
        assert!(mean < mean_most, "{name}: {mean}");
    }
}

/// The whole of it in the pad's shades, against the drawing that was chosen: the
/// five copies of each part. **Measured, in parts of 255:** 54 at most and 1.4 in the
/// mean as it is on the pad, where only the spear has five. With three of each it is
/// 69 and 2.2, and the spear's edges are visibly thinner. With five of each it is 46
/// and 1.6, but then the pad is over what one turn of drawing may take.
#[test]
fn it_looks_like_the_drawing() {
    let all: [(&str, relief::Lifts); 3] = [
        ("here", relief::lifts),
        ("three", |_| &[2]),
        ("five", |_| &[2, 1]),
    ];
    for (which, lifts) in all {
        let mut scene = Scene::new();
        let all = Area::new(0, 0, SIZE.0, SIZE.1);
        scene.rect(1, ROOT, all, Color::rgb(0xec, 0xd9, 0x8f));
        relief::emblem(&mut scene, lifts);
        let mut sheet = Sheet::new(SIZE, letters::console(), LETTERS);
        let took = sheet.show(&scene);
        let mut elements = String::new();
        for id in ["body", "helmet", "spear", "shield", "", "word"] {
            if id.is_empty() {
                elements += &part("ring", -0.7, "#94803c");
                elements += &part("ring", 0.7, "#fff8d8");
                elements += &part("inside", 0.0, "#ecd98f");
                continue;
            }
            for (sign, color) in [(1, "#94803c"), (-1, "#fff8d8")] {
                // The drawing has five of each.
                for lift in lifts(id).iter().chain(&[1][lifts(id).len() - 1..]) {
                    elements += &part(id, f64::from(sign * lift), color);
                }
            }
            elements += &part(id, 0.0, "#ecd98f");
        }
        let theirs = theirs(&svg("#ecd98f", &elements));
        let ground = [0xec, 0xd9, 0x8f];
        let (worst, mean, many) = compare(&ours(&sheet), &theirs, &[ground]);
        println!(
            "{which}: {took:?}, {} units in all; {worst} at most, {mean:.2} in the mean of \
             {many} pixels",
            sheet.document.work()
        );
        let (most, mean_most) = match which {
            "three" => (76, 2.5),
            _ => (60, 1.8),
        };
        assert!(worst <= most && mean < mean_most, "{which}: {worst} {mean}");
        if let Some(to) = std::env::var_os("ASPIS_PAD_PICTURES") {
            let to = std::path::PathBuf::from(to);
            let name = format!("logo-{which}");
            sheet::write(&to.join(format!("{name}.ppm")), &sheet.pixels, SIZE.0, 1);
            let theirs: Vec<u8> = theirs
                .iter()
                .flat_map(|p| [p[2] as u8, p[1] as u8, p[0] as u8, 0])
                .collect();
            sheet::write(&to.join(format!("{name}-resvg.ppm")), &theirs, SIZE.0, 1);
        }
    }
}

// ---- What it refuses ------------------------------------------------------------

/// The file with one thing changed.
fn with(from: &str, to: &str) -> Result<reader::Logo, String> {
    assert!(FILE.contains(from), "{from}");
    reader::logo(&FILE.replacen(from, to, 1))
}

/// **Whatever isn't known stops the build,** and nothing is left out in silence.
#[test]
fn what_it_does_not_know_stops_the_build() {
    let good = reader::logo(FILE).unwrap();
    // The same file gives the same code, and another place other code.
    assert_eq!(good.code(), reader::logo(FILE).unwrap().code());
    let moved = with("M386 118H426", "M387 118H426").unwrap();
    assert_ne!(good.code(), moved.code());
    let all = [
        ("<title", "<circle r=\"3\"/><title"),
        ("<title id=\"t\">", "<title id=\"t\"><b/>"),
        ("fill=\"#fff\">", "fill=\"red\">"),
        ("fill=\"#fff\">", "fill=\"#fff\" opacity=\"0.5\">"),
        ("scale(1.62)", "scale(1.62 1.5)"),
        ("scale(1.62)", "matrix(1 0 0 1 0 0)"),
        ("scale(1.62)", "scale(1.62"),
        ("M386 118H426", "m386 118H426"),
        ("M386 118H426", "M386 118Q426 1 2 3"),
        ("M386 118H426", "H426"),
        ("M386 118H426", "M386H426"),
        ("M386 118H426", "M386 118H4e2"),
        ("M386 118H426", "M386 118H4.2.6"),
        ("M386 118H426", "M386 118H99999999"),
        ("0 0 1 426 324", "0 2 1 426 324"),
        ("fill-rule=\"evenodd\"", "fill-rule=\"nonzero\""),
        ("fill-rule=\"evenodd\"", "clip-rule=\"evenodd\""),
        ("<use href=\"#body\"/>", "<use href=\"#boy\"/>"),
        ("<use href=\"#body\"/>", "<use href=\"#body\" x=\"3\"/>"),
        ("<use href=\"#body\"/>", "<use href=\"#helmet\"/>"),
        ("<use href=\"#body\"/>", ""),
        ("<use href=\"#body\"/>", "text"),
        ("id=\"spear\"", "id=\"helmet\""),
        ("id=\"spear\"", "id=\"spear\" id=\"x\""),
        ("stroke-width=\"6\"/>", "stroke-width=\"6\"/><ellipse/>"),
        ("fill=\"none\" stroke=\"#000\"", "fill=\"none\""),
        ("rx=\"112\"", "rx=\"-112\""),
        ("viewBox=\"0 -176 2421 905\"", "viewBox=\"0 -176 2421\""),
        (
            "viewBox=\"0 -176 2421 905\"",
            "viewBox=\"0 -176 2421.5 905\"",
        ),
        ("width=\"2421\"", "width=\"2400\""),
        ("</svg>", ""),
        ("</svg>", "</svg><svg/>"),
        ("</svg>", "</g></svg>"),
    ];
    for (from, to) in all {
        let got = with(from, to);
        assert!(got.is_err(), "{from} as {to} is taken");
    }
}
