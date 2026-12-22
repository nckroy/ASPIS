// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The simulated disk's own behavior: what a crash can leave and what it
//! can't. The store's crash tests are worth as much as this disk.

use std::collections::BTreeSet;

use aspis_store::{
    Block, BlockDevice, IoError,
    testing::{Image, Loss, SimDisk, disk::SECTOR, runs},
};

fn filled(with: u8) -> Block {
    Block([with; 4096])
}

fn write(disk: &mut SimDisk, block: u64, with: u8) {
    disk.write(block, &filled(with)).unwrap();
}

/// A block's sectors, each of which must be of one value.
fn sectors(image: &Image, block: u64) -> [u8; 8] {
    std::array::from_fn(|i| {
        let sector = &image.block(block)[i * SECTOR..(i + 1) * SECTOR];
        assert!(sector.iter().all(|o| *o == sector[0]), "half a sector");
        sector[0]
    })
}

fn whole(image: &Image, block: u64) -> u8 {
    let s = sectors(image, block);
    assert_eq!(s, [s[0]; 8], "a torn block");
    s[0]
}

#[test]
fn a_device() {
    let mut disk = SimDisk::new(10);
    assert_eq!(disk.blocks(), 10);
    let mut into = filled(1);
    disk.read(9, &mut into).unwrap();
    assert!(into.is_zero());
    // A write shows at once, and is a copy.
    let mut from = filled(7);
    disk.write(3, &from).unwrap();
    from.clear();
    disk.read(3, &mut into).unwrap();
    assert_eq!(into.0, filled(7).0);
    assert_eq!(disk.read(10, &mut into), Err(IoError::OutOfRange));
    assert_eq!(disk.write(10, &from), Err(IoError::OutOfRange));
    assert_eq!(disk.write(u64::MAX, &from), Err(IoError::OutOfRange));
    disk.flush().unwrap();
    assert_eq!(disk.events(), 2, "what failed for its address is no event");
    assert_eq!((disk.written_by(0), disk.is_flush(1)), (Some(3), true));
    assert_eq!(disk.calls(), (3, 3, 1));
    // The trait is the reference's too.
    fn blocks(d: impl BlockDevice) -> u64 {
        d.blocks()
    }
    assert_eq!(blocks(&mut disk), 10);
}

/// What a flush covered is there whatever happens, and what it didn't is
/// as the loss says.
#[test]
fn crash_points() {
    let mut disk = SimDisk::new(10);
    write(&mut disk, 1, 1);
    write(&mut disk, 2, 2);
    disk.flush().unwrap();
    write(&mut disk, 1, 3);
    write(&mut disk, 4, 4);

    let at = |point, loss| {
        let image = disk.crash(point, loss);
        [1, 2, 4].map(|b| whole(&image, b))
    };
    // At each point: everything open lost, kept, and only the last kept.
    // The crash at point 2 is inside the flush.
    let want = [
        ([0, 0, 0], [0, 0, 0], [0, 0, 0]),
        ([0, 0, 0], [1, 0, 0], [1, 0, 0]),
        ([0, 0, 0], [1, 2, 0], [0, 2, 0]),
        ([1, 2, 0], [1, 2, 0], [1, 2, 0]),
        ([1, 2, 0], [3, 2, 0], [3, 2, 0]),
        ([1, 2, 0], [3, 2, 4], [1, 2, 4]),
    ];
    for (point, (all, none, last)) in want.into_iter().enumerate() {
        assert_eq!(at(point, Loss::All), all, "{point}");
        assert_eq!(at(point, Loss::None), none, "{point}");
        assert_eq!(at(point, Loss::AllButLast), last, "{point}");
    }
    assert_eq!(disk.events(), 5);
    assert_eq!(*disk.image(), disk.crash(5, Loss::None));

    // The walk gives the same images as each point on its own.
    let mut crashes = disk.crashes();
    let mut open = Vec::new();
    for point in 0..=5 {
        assert_eq!(crashes.point(), point);
        open.push(crashes.open());
        for loss in [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(7)] {
            assert_eq!(crashes.image(loss), disk.crash(point, loss));
        }
        assert_eq!(crashes.advance(), point < 5);
    }
    assert_eq!(open, [0, 1, 2, 0, 1, 2]);
}

/// Every outcome that a disk allows for three writes turns up, by sector,
/// and none that it doesn't.
#[test]
fn random_losses() {
    let mut disk = SimDisk::new(10);
    write(&mut disk, 1, 1);
    disk.flush().unwrap();
    write(&mut disk, 1, 2);
    write(&mut disk, 1, 3);
    write(&mut disk, 5, 4);
    let mut whole = BTreeSet::new();
    let (mut torn, mut mixed) = (0, 0);
    for seed in 0..runs(4000) {
        let image = disk.crash(5, Loss::Random(seed));
        assert_eq!(image, disk.crash(5, Loss::Random(seed)), "not seeded");
        let (one, five) = (sectors(&image, 1), sectors(&image, 5));
        assert!(one.iter().all(|s| [1, 2, 3].contains(s)), "{one:?}");
        assert!(five.iter().all(|s| [0, 4].contains(s)), "{five:?}");
        if one == [one[0]; 8] && five == [five[0]; 8] {
            whole.insert((one[0], five[0]));
        } else {
            torn += 1;
        }
        let kinds: BTreeSet<_> = one.into_iter().collect();
        mixed += u32::from(kinds.len() == 3);
    }
    let all = [1, 2, 3].into_iter().flat_map(|a| [(a, 0), (a, 4)]);
    assert_eq!(whole, all.collect());
    assert!(torn > 100, "{torn}");
    assert!(mixed > 0, "a block with sectors of three writes");
}

#[test]
fn a_flush_that_lies() {
    let mut disk = SimDisk::new(10);
    disk.lie_from(1, false);
    write(&mut disk, 1, 1);
    disk.flush().unwrap();
    write(&mut disk, 2, 2);
    disk.flush().unwrap(); // the lie
    write(&mut disk, 3, 3);
    let lost = disk.crash(5, Loss::All);
    assert_eq!([1, 2, 3].map(|b| whole(&lost, b)), [1, 0, 0]);
    // The next flush that doesn't lie covers what the lie didn't.
    disk.flush().unwrap();
    let kept = disk.crash(6, Loss::All);
    assert_eq!([1, 2, 3].map(|b| whole(&kept, b)), [1, 2, 3]);

    let mut disk = SimDisk::new(10);
    disk.lie_from(0, true);
    for i in 1..4 {
        write(&mut disk, i, 1);
        disk.flush().unwrap();
    }
    assert_eq!(disk.crash(6, Loss::All), Image::new(10));
    disk.mend();
    disk.flush().unwrap();
    assert_eq!(disk.crash(7, Loss::All), *disk.image());
}

#[test]
fn one_lost_write() {
    let mut disk = SimDisk::new(10);
    write(&mut disk, 1, 1);
    disk.flush().unwrap();
    write(&mut disk, 1, 2);
    disk.flush().unwrap();
    assert_eq!(whole(&disk.without(4, &[2]), 1), 1);
    assert_eq!(whole(&disk.without(4, &[0]), 1), 2);
    assert_eq!(whole(&disk.without(4, &[0, 2]), 1), 0);
    assert_eq!(disk.without(4, &[]), *disk.image());
}

#[test]
fn faults() {
    let mut disk = SimDisk::new(10);
    let mut into = Block::ZERO;
    disk.fail_read(1, false);
    let reads: Vec<_> = (0..3).map(|_| disk.read(0, &mut into).is_ok()).collect();
    assert_eq!(reads, [true, false, true]);
    disk.fail_read(1, true);
    let reads: Vec<_> = (0..3).map(|_| disk.read(0, &mut into).is_ok()).collect();
    assert_eq!(reads, [true, false, false]);
    disk.mend();
    disk.break_block(4);
    assert_eq!(disk.read(4, &mut into), Err(IoError::Device));
    assert!(disk.read(5, &mut into).is_ok());
    disk.mend();
    assert!(disk.read(4, &mut into).is_ok());

    // A flush that fails covers nothing.
    write(&mut disk, 1, 1);
    disk.fail_flush(0, false);
    assert_eq!(disk.flush(), Err(IoError::Device));
    assert_eq!(disk.crash(disk.events(), Loss::All), Image::new(10));
    disk.flush().unwrap();
    assert_eq!(whole(&disk.crash(disk.events(), Loss::All), 1), 1);
}

/// A write that fails doesn't show, and may still be there after a crash,
/// even after a flush: until another write to its block is durable.
#[test]
fn failed_writes() {
    let mut disk = SimDisk::new(10);
    disk.fail_write(0, false);
    assert_eq!(disk.write(1, &filled(9)), Err(IoError::Device));
    let mut into = Block::ZERO;
    disk.read(1, &mut into).unwrap();
    assert!(into.is_zero());
    disk.flush().unwrap();
    let after = disk.events();
    for loss in [Loss::All, Loss::None, Loss::AllButLast] {
        assert_eq!(whole(&disk.crash(after, loss), 1), 0);
    }
    let landed = |disk: &SimDisk, point| {
        (0..200).any(|seed| sectors(&disk.crash(point, Loss::Random(seed)), 1).contains(&9))
    };
    assert!(landed(&disk, after));
    write(&mut disk, 1, 5);
    disk.flush().unwrap();
    assert!(!landed(&disk, disk.events()));
}

#[test]
fn images() {
    let mut image = Image::new(10);
    image.set_block(1, &[1; 4096]);
    image.set_block(2, &[2; 4096]);
    image.swap(1, 2);
    assert_eq!((whole(&image, 1), whole(&image, 2)), (2, 1));
    image.swap(1, 7);
    assert_eq!((whole(&image, 1), whole(&image, 7)), (0, 2));
    image.flip(7, 100, 0x81);
    assert_eq!(image.block(7)[100], 0x83);
    assert_eq!(image.written().collect::<Vec<_>>(), [1, 2, 7]);

    // A disk made from an image, and one that was settled, start durable.
    let mut disk = SimDisk::from_image(image.clone());
    assert_eq!(disk.crash(0, Loss::All), image);
    write(&mut disk, 3, 3);
    disk.settle();
    assert_eq!(disk.events(), 0);
    assert_eq!(whole(&disk.crash(0, Loss::All), 3), 3);
}
