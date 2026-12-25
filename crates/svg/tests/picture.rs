// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test picture, with the console's real letters: its checksums, and that
//! what is repaired is what is drawn from nothing.
//!
//! The checksums are the same however this crate is built and on every
//! machine. If one changes, look at the picture before the number:
//! `ASPIS_PICTURES=DIR` writes each as a file, in the format PPM.

mod common;

use aspis_svg::{
    Document, Size, Tools, limits,
    testing::{self, Scene},
};
use common::{ANY, draw::Pads, draw::Picture, letters::real, runs, try_keep};

const SMALL: Size = Size {
    width: 800,
    height: 600,
};
const LARGE: Size = Size {
    width: 1024,
    height: 768,
};

const SCENES: [(&str, Scene); 6] = [
    ("all", Scene::All),
    ("typed", Scene::Typed(1)),
    ("typed-more", Scene::Typed(9)),
    ("moved", Scene::Moved(-90, 25)),
    ("scrolled", Scene::Scrolled(1)),
    ("scrolled-twice", Scene::Scrolled(2)),
];

type Real = Tools<aspis_svg::Console<'static>>;

fn step(document: &mut Document, tools: &mut Real, picture: &mut Picture, scene: Scene) -> u64 {
    let batch = testing::Picture {
        size: document.size(),
        scene,
    };
    try_keep(document, &batch, ANY, &real()).unwrap();
    let mut work = 0;
    // Each call but the last does so many units.
    for _ in 0..=document.work() * 5 / 2 / 1_000 {
        let painted = document.paint(tools, &mut Pads, &mut picture.canvas(), 1_000);
        work += u64::from(painted.work);
        if painted.done {
            return work;
        }
    }
    panic!("it never ends");
}

fn write(name: &str, picture: &Picture) {
    let Some(place) = std::env::var_os("ASPIS_PICTURES") else {
        return;
    };
    let Size { width, height } = picture.size;
    let mut file = format!("P6 {width} {height} 255\n").into_bytes();
    for pixel in picture.octets.chunks(4) {
        file.extend([pixel[2], pixel[1], pixel[0]]);
    }
    let name = format!("{name}-{width}x{height}.ppm");
    std::fs::write(std::path::Path::new(&place).join(name), file).unwrap();
}

#[test]
fn the_picture_has_its_checksums() {
    let expected: [(Size, [u64; 6]); 2] = [
        (
            SMALL,
            [
                0x6a25e367ea7d2394,
                0x6faeb5a9feb57229,
                0x37b18d8f087af47a,
                0x346fa4987c4bc72c,
                0x280052806f65ed2e,
                0xbc76f2740ce92b4f,
            ],
        ),
        (
            LARGE,
            [
                0xe613fddb584cf3dc,
                0x89d4d723c29b2521,
                0xdbb894eb109ea0c2,
                0x364675c369cad460,
                0x289dc18cc8be12a2,
                0xdd4ea3051f980315,
            ],
        ),
    ];
    let mut tools = Tools::new(real()).unwrap();
    for (size, sums) in expected {
        let mut document = Document::new(size, true);
        let mut picture = Picture::new(size);
        let mut is = Vec::new();
        let mut steps = Vec::new();
        for (name, scene) in SCENES {
            let work = step(&mut document, &mut tools, &mut picture, scene);
            write(name, &picture);
            is.push(picture.checksum());
            steps.push(work);
            // From nothing it is the same.
            document.redraw(picture.all());
            let mut whole = Picture::new(size);
            assert!((document.paint(&mut tools, &mut Pads, &mut whole.canvas(), u32::MAX)).done);
            assert_eq!(picture.differs(&whole), None, "{name}");
        }
        println!(
            "{size:?}: {is:#018x?}, work {steps:?}, {} octets",
            document.octets()
        );
        // A letter is a hundredth of the picture's work, and a client's budget for
        // a turn has room for all of it.
        assert!(steps[1] * 100 < steps[0], "{steps:?}");
        assert!(document.work() < limits::WORK / 8);
        assert_eq!(is, sums, "{size:?}");
    }
}

#[test]
fn there_is_a_picture_for_every_size() {
    let mut tools = Tools::new(real()).unwrap();
    let mut r = common::Random(3);
    for round in 0..runs(60) {
        let most = r.of(&[2, 40, 200, 700]);
        let size = Size {
            width: r.within(0, most) as u32,
            height: r.within(0, most) as u32,
        };
        let mut document = Document::new(size, true);
        let mut picture = Picture::new(size);
        for (name, scene) in SCENES {
            step(&mut document, &mut tools, &mut picture, scene);
            let mut whole = Picture::new(size);
            document.redraw(picture.all());
            assert!((document.paint(&mut tools, &mut Pads, &mut whole.canvas(), u32::MAX)).done);
            let differs = picture.differs(&whole);
            assert_eq!(differs, None, "round {round}, {size:?}, {name}");
        }
    }
    // The largest screens that are sold: this only says that it can be made.
    let size = Size {
        width: 7680,
        height: 4320,
    };
    let mut document = Document::new(size, true);
    let all = testing::Picture {
        size,
        scene: Scene::All,
    };
    try_keep(&mut document, &all, ANY, &real()).unwrap();
    assert!(document.elements() > 200);
}
