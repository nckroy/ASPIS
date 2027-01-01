// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which fonts a text gets.

use aspis_font_info::{About, Font, Fonts, Generic, Name, Want, limits::CHAIN};

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn font(serial: u32, family: &str, weight: u16, italic: bool) -> Font {
    Font {
        serial,
        about: About {
            family: name(family),
            weight,
            italic,
            monospaced: false,
            units: 1000,
            ascent: 900,
            descent: 200,
            advance: 500,
            cell: None,
        },
    }
}

fn fonts(list: Vec<Font>) -> Fonts {
    Fonts {
        list,
        mono: name("Mono"),
        sans: name("Sans"),
        fallbacks: vec![name("Math"), name("Symbols")],
    }
}

#[test]
fn a_weight_is_matched_as_css_has_it() {
    // What is asked for, and the weights that there are, the best first.
    for (want, order) in [
        (400, [400, 450, 500, 350, 100, 550, 900]),
        (450, [450, 500, 400, 350, 100, 550, 900]),
        (500, [500, 450, 400, 350, 100, 550, 900]),
        (430, [450, 500, 400, 350, 100, 550, 900]),
        (399, [350, 100, 400, 450, 500, 550, 900]),
        (300, [100, 350, 400, 450, 500, 550, 900]),
        (501, [550, 900, 500, 450, 400, 350, 100]),
        (700, [900, 550, 500, 450, 400, 350, 100]),
        (1000, [900, 550, 500, 450, 400, 350, 100]),
    ] {
        for from in 0..order.len() {
            // Those that are left, in another order.
            let mut left: Vec<u16> = order[from..].to_vec();
            left.sort_by_key(|weight| weight * 7 % 13);
            let list = left.iter().map(|weight| font(0, "A", *weight, false));
            let all = fonts(list.collect());
            let nearest = all.list[all.nearest("a", want).unwrap()].about.weight;
            assert_eq!(nearest, order[from], "{want} of {left:?}");
        }
    }
}

#[test]
fn an_upright_face_comes_before_one_that_leans_and_a_later_one_before_an_earlier() {
    let all = fonts(vec![
        font(1, "A", 400, true),
        font(2, "A", 900, false),
        font(3, "B", 400, true),
        font(4, "A", 900, false),
    ]);
    assert_eq!(all.nearest("A", 400), Some(3));
    assert_eq!(all.nearest("B", 400), Some(2));
    assert_eq!(all.nearest("C", 400), None);
}

#[test]
fn a_letter_is_looked_for_in_the_names_then_the_generic_one_then_the_rest() {
    let all = fonts(vec![
        font(1, "Symbols", 400, false),
        font(2, "Mono", 400, false),
        font(3, "Mono", 700, false),
        font(4, "Math", 400, false),
        font(5, "Größe", 400, false),
        font(6, "Sans", 400, false),
    ]);
    let chain = |names: &[&str], generic, weight| {
        let chain = all.chain(Want {
            names: names.iter().copied(),
            generic,
            weight,
        });
        let serial = |i: usize| all.list[i].serial;
        chain.fonts().map(serial).collect::<Vec<_>>()
    };
    assert_eq!(chain(&[], Generic::Mono, 600), [3, 4, 1]);
    assert_eq!(chain(&[], Generic::Sans, 400), [6, 2, 4, 1]);
    assert_eq!(
        chain(&["Nobody's", "GRÖSSE", "größe"], Generic::Mono, 1),
        [5, 2, 4, 1]
    );
    // Each is there once.
    assert_eq!(chain(&["math", "Mono"], Generic::Mono, 400), [4, 2, 1]);
    let none = Fonts {
        list: Vec::new(),
        ..all.clone()
    };
    let want = Want {
        names: [].into_iter(),
        generic: Generic::Mono,
        weight: 400,
    };
    assert_eq!(none.chain(want).fonts().count(), 0);
}

#[test]
fn a_chain_has_an_end() {
    let families: Vec<String> = (0..20).map(|i| format!("F{i}")).collect();
    let list = families
        .iter()
        .zip(1..)
        .map(|(f, i)| font(i, f, 400, false));
    let all = fonts(list.collect());
    let chain = all.chain(Want {
        names: families.iter().map(String::as_str),
        generic: Generic::Mono,
        weight: 400,
    });
    assert_eq!(
        chain.fonts().collect::<Vec<_>>(),
        (0..CHAIN).collect::<Vec<_>>()
    );
    assert!(all.is_sound());
    let twice = fonts(vec![font(1, "A", 400, false), font(1, "B", 400, false)]);
    assert!(!twice.is_sound());
}

#[test]
fn a_name_is_text_that_can_be_shown() {
    for good in ["A", "Noto Sans Mono", "思源黑体", &"é".repeat(32)] {
        assert_eq!(Name::new(good).unwrap().as_str(), good);
    }
    let long = "é".repeat(33);
    for bad in [
        "",
        " A",
        "A ",
        "a\0",
        "a\u{ad}b",
        "\u{202e}a",
        "a\u{200b}",
        &long,
    ] {
        assert!(Name::new(bad).is_none(), "{bad:?}");
    }
    assert!(name("ÉA").is("éa") && !name("A").is("AB") && !name("AB").is("A"));
}
