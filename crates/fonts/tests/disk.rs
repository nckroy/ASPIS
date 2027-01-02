// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The font disk: what is read of it, whoever writes it meanwhile.

mod common;
#[path = "common/disks.rs"]
mod disks;

use aspis_fonts::{
    disk::{self, FILES, FileName, MARK, Unread},
    limits,
};
use common::{Made, Random};
use disks::{Drive, Then, image};
use initfs::{Builder, Kind};

fn two() -> [(&'static str, Vec<u8>); 2] {
    [
        ("a.ttf", Made::plain("A").file()),
        ("b.ttf", vec![7; 100_000]),
    ]
}

#[test]
fn files_are_read_as_they_were_written() {
    let mut drive = Drive::new(image(&two()));
    let offers = disk::offers(&mut drive).unwrap();
    assert_eq!(offers.len(), 2);
    for ((name, octets), offer) in two().iter().zip(&offers) {
        assert_eq!(
            (offer.name.as_str(), offer.octets),
            (*name, octets.len() as u64)
        );
        assert_eq!(disk::read(&mut drive, offer).as_ref(), Ok(octets));
    }
    // An empty one is a font disk too.
    let mut none = Drive::new(image(&[]));
    assert_eq!(disk::offers(&mut none), Ok(vec![]));
}

#[test]
fn what_is_no_font_disk_offers_nothing() {
    let zeros = Drive::new(Vec::new());
    let mut other = Builder::new(4096);
    other.manifest(b"something".to_vec());
    other.add("a.ttf", Kind::Data, vec![1]).unwrap();
    let other = Drive::new(other.build().unwrap());
    // Its end isn't on the disk.
    let mut long = Drive::new(image(&two()));
    long.octets.truncate(20 * 4096);
    let mut tiny = Drive::new(image(&[]));
    tiny.octets.truncate(512);
    for mut drive in [zeros, other, long, tiny] {
        assert_eq!(disk::offers(&mut drive), Err(Unread::Unreadable));
    }
    let mut none = Drive::default();
    assert_eq!(disk::offers(&mut none), Err(Unread::NoDisk));
}

/// The table of as many files as there may be is in the first page.
#[test]
fn so_many_files_fit() {
    let names: Vec<String> = (0..FILES).map(|i| format!("{i:02}")).collect();
    let files: Vec<_> = names.iter().map(|n| (&**n, vec![1, 2])).collect();
    let mut drive = Drive::new(image(&files));
    assert_eq!(disk::offers(&mut drive).unwrap().len(), FILES);
    let one_more: Vec<_> = [("zz", vec![1])].into_iter().chain(files).collect();
    let mut drive = Drive::new(image(&one_more));
    assert_eq!(disk::offers(&mut drive), Err(Unread::Unreadable));
}

#[test]
fn a_file_that_is_too_long_is_not_read() {
    let octets = vec![0; limits::FILE + 1];
    let mut builder = Builder::new(4096);
    builder.manifest(MARK.to_vec());
    builder.add("long", Kind::Data, octets).unwrap();
    let mut drive = Drive {
        octets: builder.build().unwrap(),
        there: true,
        ..Drive::default()
    };
    let offers = disk::offers(&mut drive).unwrap();
    let calls = drive.calls;
    assert_eq!(disk::read(&mut drive, &offers[0]), Err(Unread::TooLong));
    assert_eq!(drive.calls, calls);
}

/// At every read the disk fails, or somebody has written it anew.
#[test]
fn a_disk_that_changes_gives_a_whole_file_or_none() {
    let new = image(&[("b.ttf", vec![8; 100_000])]);
    let mut half = image(&two());
    let end = half.len();
    half[end - 50_000..].fill(9);
    let mut headless = image(&two());
    headless[..4096].fill(0);
    let whole = |drive: &mut Drive| -> Result<Vec<u8>, Unread> {
        let offers = disk::offers(drive)?;
        let offer = offers.iter().find(|o| o.name.as_str() == "b.ttf");
        disk::read(drive, offer.expect("it is in all of them"))
    };
    let mut drive = Drive::new(image(&two()));
    assert_eq!(whole(&mut drive), Ok(vec![7; 100_000]));
    let calls = drive.calls;
    assert!(calls >= 4);
    for at in 0..calls {
        for then in [
            Then::Fails,
            Then::Is(new.clone()),
            Then::Is(half.clone()),
            Then::Is(headless.clone()),
        ] {
            let fails = matches!(then, Then::Fails);
            let mut drive = Drive::new(image(&two()));
            drive.then = Some((at, then));
            match whole(&mut drive) {
                Ok(file) => {
                    assert!(!fails);
                    assert!(file == vec![7; 100_000] || file == vec![8; 100_000]);
                }
                Err(why) => assert!(matches!(why, Unread::Unreadable | Unread::Changed)),
            }
        }
    }
}

/// Whatever is on the disk, nothing panics, and nothing but what the table says
/// is given.
#[test]
fn a_table_by_chance_does_no_harm() {
    let good = image(&two());
    let mut random = Random(0xd15c);
    let mut read = 0;
    for _ in 0..3_000 {
        let mut octets = good.clone();
        for _ in 0..1 + random.below(3) {
            let at = random.below(512);
            octets[at] = random.next() as u8;
        }
        let mut drive = Drive::new(octets);
        let Ok(offers) = disk::offers(&mut drive) else {
            continue;
        };
        for offer in &offers {
            if let Ok(file) = disk::read(&mut drive, offer) {
                assert_eq!(initfs::sha512(&file), offer.digest);
                read += 1;
            }
        }
    }
    assert!(read > 0);
}

#[test]
fn names_are_the_images() {
    for good in ["a", "a.ttf", "0_-.", &"x".repeat(40)] {
        assert_eq!(FileName::new(good).unwrap().as_str(), good);
    }
    for bad in ["", "A", "a b", "a/b", "é", &"x".repeat(41)] {
        assert_eq!(FileName::new(bad), None);
    }
}
