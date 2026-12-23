// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The octets of every kind of block (ADR 0077, rules 2, 5 and 10). With
//! the tables in the documentation of the codecs and of `seal`, these are
//! the format: a change here breaks every volume there is.
//!
//! Another encoder, a script written from the tables alone with a cipher of
//! its own, made the octets. First each block open, as it is in memory:
//! each line is 16 octets at an offset, and the lines of zeros are left out.
//! Then what the disk gets.

mod common;

use aspis_crypto::hash::sha3_256;
use aspis_store::{
    BLOCK_SIZE, Block,
    format::{
        log::LogRef,
        node::{self, NodeRef, Place},
        root::{ROOT_LEN, Root},
    },
    testing::{KEY, LOCK},
};
use common::*;

const LEAF: &[(usize, &str)] = &[
    (32, "0200000802d400000000000000000007"),
    (48, "000000000000000100000000000000c8"),
    (64, "01020304050687088900aabbccddeeff"),
    (80, "0000000000010000010001a1a2a3a4a5"),
    (96, "00000000000000000000000001000040"),
    (112, "0000000000002000ffffffffffffffff"),
    (128, "00000000000000030000000900000000"),
    (176, "01020304050687088900aabbccddeeff"),
    (192, "0000000000010000010001a1a2a3a4a5"),
    (208, "00000001000000000000000002000030"),
    (224, "000000000000012c0000000000000005"),
    (240, "31313131313131313131313131313131"),
    (256, "31313131313131313131313131313131"),
    (272, "01020304050687088900aabbccddeeff"),
    (288, "0000000000010000010001a1a2a3a4a5"),
    (304, "00000001000000000000100002000030"),
    (320, "000000000000012d0000000000000006"),
    (336, "32323232323232323232323232323232"),
    (352, "32323232323232323232323232323232"),
    (368, "01020304050687088900aabbccddeeff"),
    (384, "0000000000010000010001a1a2a3a4a5"),
    (400, "00000100000000000000000003000004"),
    (416, "6e616d6501020304050687088900aabb"),
    (432, "ccddeeff0000000000010000010001a1"),
    (448, "a2a3a4a5800000000000000000000000"),
    (464, "01000040000000000000138800000000"),
    (480, "00000001000000000000000300000009"),
    (496, "00000001000000000000000000000000"),
    (528, "0000000001020304050687088900aabb"),
    (544, "ccddeeff0000000000010000010001a1"),
    (560, "a2a3a4a5800000010000000000001000"),
    (576, "02000030000000000000012e00000000"),
    (592, "00000007333333333333333333333333"),
    (608, "33333333333333333333333333333333"),
    (624, "3333333301020304050687088900aabb"),
    (640, "ccddeeff0000000000010000010001a1"),
    (656, "a2a3a4a5800001000000000000000000"),
    (672, "0400000001020304050687088900aabb"),
    (688, "ccddeeff0000000000010001010001b1"),
    (704, "b2b3b4b5000000000000000000000000"),
    (720, "010000400000000000000000ffffffff"),
    (736, "ffffffff000000000000000100000009"),
];

const INTERIOR: &[(usize, &str)] = &[
    (32, "01010003011400000000000000000008"),
    (48, "000000000000000100000000000000c9"),
    (112, "000000c8000000000000000741414141"),
    (128, "41414141414141414141414141414141"),
    (144, "41414141414141414141414101020304"),
    (160, "050687088900aabbccddeeff00000000"),
    (176, "00010000010001a1a2a3a4a500000001"),
    (192, "000000000000100000000000000000ca"),
    (208, "00000000000000084242424242424242"),
    (224, "42424242424242424242424242424242"),
    (240, "42424242424242420102030405068708"),
    (256, "8900aabbccddeeff0000000000010001"),
    (272, "010001b1b2b3b4b50000000000000000"),
    (288, "0000000000000000000000cb00000000"),
    (304, "00000002434343434343434343434343"),
    (320, "43434343434343434343434343434343"),
    (336, "43434343000000000000000000000000"),
];

const ROOT: &[(usize, &str)] = &[
    (0, "4153504953544f52000100000c020000"),
    (32, "00000000000000000011223344554677"),
    (48, "8899aabbccddeeff0000000000000009"),
    (64, "00000000000010000000000000000080"),
    (80, "d72e9857da67a3fda3909db6308713ef"),
    (96, "1582c0d9c55681daeb5ace55aa43aab9"),
    (112, "00000000000000c90000000000000008"),
    (128, "51515151515151515151515151515151"),
    (144, "51515151515151515151515151515151"),
    (160, "01000000000000000000000000000009"),
    (176, "00000000000001900000000000000000"),
    (224, "00020000000000000102030405068708"),
    (240, "8900aabbccddeeff000000000001ffff"),
    (256, "00112233445546778899aabbccddeeff"),
    (1760, "00000000000000000100000000000000"),
    (1776, "000102030405060708090a0b0c0d0e0f"),
    (1792, "101112131415161718191a1b1c1d1e1f"),
    (1808, "202122232425262728292a2b2c2d2e2f"),
    (1824, "303132333435363738393a3b3c3d3e3f"),
    (1840, "00050000000000006f70617175000000"),
    (10032, "0000000000000000ffff415350495320"),
    (10048, "73746f72652074657374206c6f636b00"),
    (16320, "9f921af9a8cf4496c3591261bab4e958"),
    (16336, "838e3e90dc686164abe4cf8d6a9a608a"),
    (16352, "7023c6617f8273b79fa03e4abbffb8f6"),
    (16368, "9d0d7d4f0dbabc0e16c15cc658a7d721"),
];

const ROOT_KEPT: &[(usize, &str)] = &[
    (0, "4153504953544f52000100000c020000"),
    (32, "00000000000000000011223344554677"),
    (48, "8899aabbccddeeff0000000000000009"),
    (64, "00000000000010000000000000000080"),
    (80, "d72e9857da67a3fda3909db6308713ef"),
    (96, "1582c0d9c55681daeb5ace55aa43aab9"),
    (112, "00000000000000c90000000000000008"),
    (128, "51515151515151515151515151515151"),
    (144, "51515151515151515151515151515151"),
    (160, "01000000000000000000000000000008"),
    (176, "00000000000001900000000000000003"),
    (192, "61616161616161616161616161616161"),
    (208, "61616161616161616161616161616161"),
    (10032, "0000000000000000ffff415350495320"),
    (10048, "73746f72652074657374206c6f636b00"),
    (16320, "8ded0e984ff22b3fa02e0a6aa88f4f4e"),
    (16336, "e19997749210ad2b4012e29ee96fc69a"),
    (16352, "ffc3cc6f1dae7ca3ee8af41738d563d1"),
    (16368, "efdb863574025dd1d00c614fb311bc8e"),
];

const LOG_FIRST: &[(usize, &str)] = &[
    (0, "81dd043232b73e22cd46238255996bad"),
    (16, "0100000400c400000000000000000009"),
    (32, "00000000000000000000000000000190"),
    (48, "00000000000001910000000000000000"),
    (64, "0100002001020304050687088900aabb"),
    (80, "ccddeeff0000000000010000010001a1"),
    (96, "a2a3a4a5020100408000000000000000"),
    (112, "00000000000000000000138800000000"),
    (128, "00000001000000000000000300000009"),
    (144, "00000001000000000000000000000000"),
    (176, "00000000020200308000000100000000"),
    (192, "00001000000000000000012e00000000"),
    (208, "0000000a333333333333333333333333"),
    (224, "33333333333333333333333333333333"),
    (240, "33333333020400008000010000000000"),
    (4064, "b552eecc4df0150f84e0a58d64c08d67"),
    (4080, "b1b9ca515a4c881031898f829312e469"),
];

const LOG_LAST: &[(usize, &str)] = &[
    (0, "a23dc591348f1fbd2226789529973029"),
    (16, "0200000400a900000000000000000009"),
    (32, "00000000000000010000000000000191"),
    (48, "00000000000001920000000000000000"),
    (64, "0100002001020304050687088900aabb"),
    (80, "ccddeeff0000000000010000010001a1"),
    (96, "a2a3a4a5020300018000010100000000"),
    (112, "00000000760100002001020304050687"),
    (128, "088900aabbccddeeff00000000000100"),
    (144, "01010001b1b2b3b4b502010040800000"),
    (176, "00ffffffffffffffff00000000000000"),
    (192, "01000000090000000300000000000000"),
    (4064, "2a8bdedc7d6ffe6331fba8fae6e7db23"),
    (4080, "e8b2a3725ed7f63d07d012a68534b3d2"),
];

const LOG_COUNTER: &[(usize, &str)] = &[
    (0, "1fbb48561f079c747e47f7c157e2fc5c"),
    (16, "03000001001c00000000000000000009"),
    (32, "00000000000000020000000000000192"),
    (48, "00000000000001930000000000000000"),
    (64, "0300001801020304050687088900aabb"),
    (80, "ccddeeff000000000002ffff00000000"),
    (4064, "496af0bf3fb0fc1339e1e3f3396051a8"),
    (4080, "0f1dd037f0551189b59a8e4edd412a6c"),
];

/// Some octets of a block, each with where they are.
type Places = [(usize, &'static str); 3];

/// Every block as it is on the disk: 16 octets at each of three places, and
/// SHA3-256 of the whole.
const SEALED: [(&str, Places, &str); 9] = [
    (
        "leaf",
        [
            (0, "9c464fb3ce72c055552168e1a8e5bbe9"),
            (16, "e474aa6aece573edabac1826b448b24e"),
            (32, "28afcb8e6378922f4e466acb94ab56b2"),
        ],
        "e4b8967c297873ba1a94d5bc4fb7b1cb14c0eb8453fc7ca2773e4366e5bc7424",
    ),
    (
        "interior",
        [
            (0, "210f57b5c26d26f1ee95f752ed48f206"),
            (16, "327ffa35e8bbfa7bd334ef3471c0e0f8"),
            (4080, "1e6868076789f5f6507a61a9ddef7a8a"),
        ],
        "203fb68aa46b8449fbff6ae417ff1f0d20bbccfb06ea5d3840bba66f96661b9c",
    ),
    (
        "root",
        [
            (112, "f25b0fb3b1e7275ee53d2957058f865e"),
            (1824, "35227f1392165f2234018ccb46bb6541"),
            (16320, "9f921af9a8cf4496c3591261bab4e958"),
        ],
        "de3d67855a064fe0cc5074845d27d5a745cd8c604f666ecd2dcac7e6fa844fb8",
    ),
    (
        "kept",
        [
            (112, "87c1b711246fed15e130092ac0251cbf"),
            (1824, "7800512ac2ed7c8c65b3e47611d77c66"),
            (16336, "e19997749210ad2b4012e29ee96fc69a"),
        ],
        "3723afcb705315ea58b567218073788a5737135f0dcbb62dba7248ca883456ef",
    ),
    (
        "log 0",
        [
            (0, "81dd043232b73e22cd46238255996bad"),
            (16, "56827a92381f3a5ec63b2e8e1c671594"),
            (4064, "b552eecc4df0150f84e0a58d64c08d67"),
        ],
        "d010e3d2545dba12e3aa70ed56f06f9d431a00380f05281b8e4db841c0eaeb6a",
    ),
    (
        "log 1",
        [
            (0, "a23dc591348f1fbd2226789529973029"),
            (16, "54beafedd04b53e644c97d953a3d6d91"),
            (4064, "2a8bdedc7d6ffe6331fba8fae6e7db23"),
        ],
        "8bdf8c008963cdbb122571d71b1ecfe5e256d19c3c775d234c67cdcfcc513f09",
    ),
    (
        "log 2",
        [
            (0, "1fbb48561f079c747e47f7c157e2fc5c"),
            (16, "d9a0d227060aff17f49669a2bf7e24b2"),
            (4080, "0f1dd037f0551189b59a8e4edd412a6c"),
        ],
        "edd22d86c9cd8a122b3c6a154469d54447889649a99df86cdf42cf05df1211a6",
    ),
    (
        "page",
        [
            (0, "91b7d094dd253483d0c941ad83bfc981"),
            (2048, "53055244135be5ec9401d9486eec8273"),
            (4080, "dfd02fb133c280c3ed244cf790a556a1"),
        ],
        "2cade3a8aabf27bce2299325a16401c9234e3534c1a99dd1bdc1c987d6e1d025",
    ),
    (
        "wiped",
        [
            (0, "f3cb4a29cb3a7209b0801263116c333d"),
            (4064, "be9cf8112a38a1071dffb827498712ac"),
            (4080, "26e30229074d729eb4d3926ab486528a"),
        ],
        "5a4501102363b16d54a8df901268e95fc6bd57cb1f6c5a4c318271c7756d8e16",
    ),
];

/// What a pointer to the page has.
const PAGE_SEAL: &str = "73616d706c6570726566697800000008e2975aacfb538702e778664d5d0aa4be";

fn octets(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn lay<const N: usize>(lines: &[(usize, &str)]) -> Box<[u8; N]> {
    let mut out = Box::new([0; N]);
    for (at, line) in lines {
        let line = octets(line);
        out[*at..at + line.len()].copy_from_slice(&line);
    }
    out
}

fn assert_same(what: &str, got: &[u8], want: &[u8]) {
    assert_eq!(got.len(), want.len(), "{what}");
    for (i, (got, want)) in got.chunks(16).zip(want.chunks(16)).enumerate() {
        assert_eq!(got, want, "{what}, at octet {}", i * 16);
    }
}

#[test]
fn nodes() {
    for (what, lines, block) in [("leaf", LEAF, leaf()), ("interior", INTERIOR, interior())] {
        let want = lay::<BLOCK_SIZE>(lines);
        assert_same(what, &*block, &*want);
        assert!(NodeRef::check(&*want).is_ok());
    }
}

#[test]
fn roots() {
    for (what, lines, root) in [("root", ROOT, root()), ("kept", ROOT_KEPT, root_kept())] {
        assert_same(what, root.octets(), &*lay::<ROOT_LEN>(lines));
        assert_eq!(root.lock(), LOCK);
    }
}

#[test]
fn log_blocks() {
    let lines = [LOG_FIRST, LOG_LAST, LOG_COUNTER];
    for (i, ((block, position), lines)) in logs().iter().zip(lines).enumerate() {
        let want = lay::<BLOCK_SIZE>(lines);
        assert_same(&format!("log block {i}"), &**block, &*want);
        assert!(LogRef::check(&*want, &VOLUME, position).is_ok());
    }
}

/// What the disk gets, and that it opens to the blocks above.
#[test]
fn sealed_blocks() {
    let page = Block(std::array::from_fn(|i| (i % 251) as u8));
    let (sealed_leaf, leaf_pointer) = seal_node(&leaf(), 200, 1);
    let (sealed_inner, _) = seal_node(&interior(), 201, 2);
    let (sealed_page, page_pointer) = seal_page(&page, 4096, (300, 7), 8);
    let mut found: Vec<Vec<u8>> = vec![
        sealed_leaf.to_vec(),
        sealed_inner.to_vec(),
        seal_root(&mut root(), 3).to_vec(),
        seal_root(&mut root_kept(), 4).to_vec(),
    ];
    for (n, (block, position)) in (5..).zip(logs()) {
        found.push(seal_log(&block, &position, n).0.to_vec());
    }
    found.push(sealed_page.to_vec());
    found.push(wiped(404, 9).to_vec());
    assert_eq!(found.len(), SEALED.len());
    for (found, (what, places, digest)) in found.iter().zip(SEALED) {
        for (at, want) in places {
            assert_eq!(found[at..at + 16], octets(want), "{what}, at octet {at}");
        }
        assert_eq!(sha3_256(found).to_vec(), octets(digest), "{what}");
    }

    assert_eq!(page_pointer.seal.octets().to_vec(), octets(PAGE_SEAL));
    let mut open = sealed_page;
    assert_eq!(
        page_pointer.open_page(&KEY, &UUID, &a(), 4096, &mut open),
        Ok(())
    );
    assert_same("page", &*open, &page.0);
    let mut open = sealed_leaf;
    let place = Place {
        pointer: leaf_pointer,
        level: 0,
        lower: aspis_store::format::key::Key::MIN,
        upper: None,
        root: true,
    };
    assert!(node::open(&mut open, &KEY, &VOLUME, &place).is_ok());
    assert_same("leaf", &*open, &*leaf());
    for (sealed, want) in found[2..4].iter().zip([root(), root_kept()]) {
        let mut root = Box::new(Root::ZERO);
        root.octets_mut().copy_from_slice(sealed);
        assert_eq!(root.check(1), Ok(()));
        assert_eq!(root.open(&KEY), Ok(()));
        assert_same("root", root.octets(), want.octets());
    }
}
