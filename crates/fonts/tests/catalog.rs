// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fonts that come and go.

mod common;

use aspis_fonts::{
    Catalog, Checked, Full,
    info::{Block, Name},
    limits::LOADED,
};
use common::Made;

type Files = Catalog<Vec<u8>>;

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn add(catalog: &mut Files, made: &Made, shipped: bool) -> Result<u32, Full> {
    let file = made.file();
    let checked = Checked::new(&file).unwrap();
    catalog.add(file, checked, shipped)
}

#[test]
fn each_change_has_a_number_and_a_shipped_font_stays() {
    let mut catalog = Files::new(name("Plain"), name("Plain"), vec![]);
    assert_eq!(catalog.generation(), 1);
    let mut bold = Made::plain("Plain");
    bold.weight = 700;
    let first = add(&mut catalog, &Made::plain("Plain"), true).unwrap();
    let second = add(&mut catalog, &bold, false).unwrap();
    assert_eq!((first, second, catalog.generation()), (1, 2, 3));
    assert_eq!(add(&mut catalog, &bold, false), Err(Full::Twice(2)));
    assert_eq!(catalog.remove(first), None);
    assert_eq!(catalog.generation(), 3);
    let fonts = catalog.fonts();
    assert!(fonts.is_sound());
    assert_eq!(fonts.nearest("plain", 600), Some(1));
    // One that says it is the same takes its place, and gives it back.
    let mut again = bold.clone();
    again.letters[6].advance = 499;
    let third = add(&mut catalog, &again, false).unwrap();
    assert_eq!(catalog.fonts().nearest("PLAIN", 700), Some(2));
    assert_eq!(catalog.remove(third), Some(again.file()));
    assert_eq!(catalog.remove(third), None);
    assert_eq!(catalog.fonts(), fonts);
    assert_eq!(catalog.generation(), 5);
    // No number is given twice.
    assert_eq!(add(&mut catalog, &again, false), Ok(4));

    let octets = catalog.block(first, 'A' as u32 / 32).unwrap();
    let block = Block::open(octets, &fonts.list[0].about).unwrap();
    assert_eq!(block.letter('A' as usize % 32).unwrap().advance, 500);
    // U+007F has none.
    let octets = catalog.block(first, 3).unwrap();
    let block = Block::open(octets, &fonts.list[0].about).unwrap();
    assert!(block.letter(31).is_none() && block.letter(30).is_some());
    assert!(catalog.block(first, u32::MAX).is_some());
    assert_eq!(catalog.block(99, 1), None);
}

#[test]
fn only_so_many_are_loaded_and_only_one_of_one_width_is_for_windows() {
    let mut catalog = Files::new(name("Plain"), name("Plain"), vec![]);
    add(&mut catalog, &Made::plain("Plain"), true).unwrap();
    let mut made = Made::plain("Other");
    for i in 0..LOADED {
        made.letters[41].advance = i as u16;
        add(&mut catalog, &made, false).unwrap();
    }
    made.letters[41].advance = 999;
    assert_eq!(add(&mut catalog, &made, false), Err(Full::Fonts));
    // A file that wasn't the one checked.
    let checked = Checked::new(&made.file()).unwrap();
    let other = [made.file(), vec![0]].concat();
    assert_eq!(catalog.add(other, checked, true), Err(Full::Other));

    for (i, no) in ["Other", "Nobody's"].into_iter().enumerate() {
        let before = catalog.generation();
        catalog.choose(Some(name(no)));
        assert_eq!(catalog.fonts().mono, name("Plain"), "{i}");
        assert_eq!(catalog.chosen(), Some(name(no)));
        assert_eq!(catalog.generation(), before + 1);
        catalog.choose(Some(name(no)));
        assert_eq!(catalog.generation(), before + 1);
    }
}

/// It counts while it is there, whenever that is.
#[test]
fn a_chosen_family_stands_for_monospace_while_it_is_there() {
    let mut catalog = Files::new(name("Plain"), name("Plain"), vec![]);
    add(&mut catalog, &Made::plain("Plain"), true).unwrap();
    catalog.choose(Some(name("third")));
    assert_eq!(catalog.fonts().mono, name("Plain"));
    let third = add(&mut catalog, &Made::plain("Third"), false).unwrap();
    assert!(catalog.fonts().mono.is("Third"));
    catalog.remove(third).unwrap();
    assert_eq!(catalog.fonts().mono, name("Plain"));
    add(&mut catalog, &Made::plain("Third"), false).unwrap();
    assert!(catalog.fonts().mono.is("Third"));
    catalog.choose(None);
    assert_eq!(catalog.fonts().mono, name("Plain"));
}
