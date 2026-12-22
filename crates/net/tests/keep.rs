// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The identifiers of the node's addresses, and the record that outlives a
//! run of the server.

use core::net::Ipv6Addr;

use aspis_net::{
    Keep, Mac, Prefix,
    dhcp::message::ClientId,
    keep::{COUNTS, KEEP_OCTETS, Network, is_reserved},
};

fn prefix(text: &str) -> Prefix {
    Prefix::slash_64(&text.parse::<Ipv6Addr>().unwrap())
}

#[test]
fn an_identifier_depends_on_everything() {
    let (a, b) = (prefix("2001:db8:1::"), prefix("2001:db8:2::"));
    let keep = Keep::new([1; 32]);
    let first = keep.address(&a, 0);
    assert_eq!(first, Keep::new([1; 32]).address(&a, 0));
    assert_eq!(first.1, 0);
    let low = |ip: Ipv6Addr| ip.to_bits() as u64;
    let others = [
        keep.address(&b, 0).0,
        keep.address(&a, 1).0,
        Keep::new([2; 32]).address(&a, 0).0,
    ];
    for other in others {
        assert_ne!(low(first.0), low(other));
    }
    assert!(a.contains(&first.0) && b.contains(&others[0]));
}

/// The formula, worked out once by hand with another SHA3-256 (Python's
/// hashlib): the label, the secret, the prefix's upper half, card 0 and the
/// count, and of the hash the last 8 octets.
#[test]
fn an_identifier_is_the_formulas() {
    let keep = Keep::new(core::array::from_fn(|i| i as u8));
    let (ip, count) = keep.address(&prefix("2001:db8:1:2::"), 3);
    assert_eq!(ip.to_string(), "2001:db8:1:2:e164:f262:4028:6961");
    assert_eq!(count, 3);
}

/// RFC 5453, and IANA's list.
#[test]
fn reserved_identifiers() {
    for (first, last) in [
        (0, 0),
        (0x0200_5eff_fe00_0000, 0x0200_5eff_feff_ffff),
        (0xfdff_ffff_ffff_ff80, 0xfdff_ffff_ffff_ffff),
    ] {
        assert!(is_reserved(first) && is_reserved(last));
        assert!(first == 0 || !is_reserved(first - 1));
        assert!(!is_reserved(last + 1));
    }
}

const PREFIX: Network = Network::Prefix(0x2001_0db8_0001_0002);
const ROUTER: Network = Network::Router(Mac([2, 0, 0, 0, 0, 2]));

#[test]
fn a_record_reads_back() {
    assert_eq!(KEEP_OCTETS, 173);
    for network in [None, Some(PREFIX), Some(ROUTER)] {
        let mut keep = Keep::new(core::array::from_fn(|i| i as u8));
        if let Some(network) = network {
            keep.set_network(network);
        }
        let record = keep.write();
        assert_eq!(record[..4], [0, 0, 0, 2]);
        // Its last part before the checksum.
        assert_eq!(
            record[132..141],
            match network {
                None => [0; 9],
                Some(Network::Prefix(_)) => [1, 0x20, 1, 0x0d, 0xb8, 0, 1, 0, 2],
                Some(Network::Router(_)) => [2, 2, 0, 0, 0, 0, 2, 0, 0],
            }
        );
        // A page is longer than the record.
        let page = [&record[..], &[0xff; 100]].concat();
        let read = Keep::read(&page).unwrap();
        assert_eq!(read, keep);
        assert_eq!(read.network(), network);
    }
}

/// A record's checksum: a hash of a label that has the version, and of what
/// comes before it.
fn signed(label: &str, checked: &[u8]) -> Vec<u8> {
    let mut hash = aspis_crypto::hash::Sha3_256::new();
    hash.update(label.as_bytes());
    hash.update(checked);
    [checked, &hash.finalize()].concat()
}

/// Version 1 had no network: 132 octets and a checksum. A record of it is
/// refused, and so is one of this version's form with another version, or
/// one with either label.
#[test]
fn another_version_is_none() {
    let record = Keep::new([7; 32]).write();
    let label = "aspis-net keep page 2";
    assert_eq!(signed(label, &record[..141]), record);
    let mut checked = record[..141].to_vec();
    for version in [0, 1, 3] {
        checked[3] = version;
        for label in [label, "aspis-net keep page 1"] {
            let first = signed(label, &checked[..132]);
            assert_eq!(first.len(), 164);
            let page = [&first[..], &[0; 100]].concat();
            assert_eq!(Keep::read(&first), None);
            assert_eq!(Keep::read(&page), None, "version {version}, {label}");
            assert_eq!(Keep::read(&signed(label, &checked)), None);
        }
    }
    checked[3] = 2;
    assert!(Keep::read(&signed(label, &checked)).is_some());
    assert_eq!(
        Keep::read(&signed("aspis-net keep page 1", &checked)),
        None,
        "the other version's label"
    );
}

/// Each network has one form, and nothing else is one, even with a right
/// checksum.
#[test]
fn a_network_has_one_form() {
    let record = Keep::new([7; 32]).write();
    let read = |network: [u8; 9]| {
        let checked = [&record[..132], &network].concat();
        Keep::read(&signed("aspis-net keep page 2", &checked)).map(|k| k.network())
    };
    assert_eq!(read([0; 9]), Some(None));
    assert_eq!(
        read([1; 9]),
        Some(Some(Network::Prefix(0x0101010101010101)))
    );
    // The prefix of all zeros isn't the same as none.
    let zeros = [1, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(read(zeros), Some(Some(Network::Prefix(0))));
    for at in 1..9 {
        let mut none = [0; 9];
        none[at] = 1;
        assert_eq!(read(none), None, "no network, but octet {at} is set");
    }
    for kind in 3..=255 {
        assert_eq!(read([kind, 0, 0, 0, 0, 0, 0, 0, 0]), None, "kind {kind}");
    }
    let mac = [2, 2, 0, 0, 0, 0, 2, 0, 0];
    assert_eq!(read(mac), Some(Some(ROUTER)));
    for at in [7, 8] {
        let mut long = mac;
        long[at] = 1;
        assert_eq!(read(long), None, "a card's address of {at} octets");
    }
}

/// The name for DHCPv6, worked out with another SHA3-256 (Python's
/// hashlib): the label, the secret, the kind and the network. The hash
/// starts with 12e87ac0a825c0e09992, and with 75771feeb111dbc72cd4 for the
/// router. 789,004,800 s after 2000 is 2025.
#[test]
fn a_name_is_the_formulas() {
    let keep = Keep::new(core::array::from_fn(|i| i as u8));
    let name = |high: u8, time: u32, link: [u8; 6]| {
        let time = (789_004_800 + time).to_be_bytes();
        let start = [0, high, 0, 1];
        ClientId(
            [&start[..], &time, &link]
                .concat()
                .try_into()
                .expect("14 octets"),
        )
    };
    let golden = [
        0, 1, 0, 1, 0x2f, 0xef, 0xbc, 0xc0, 0xaa, 0x25, 0xc0, 0xe0, 0x99, 0x92,
    ];
    assert_eq!(keep.client_id(PREFIX), ClientId(golden));
    let link = [0xaa, 0x25, 0xc0, 0xe0, 0x99, 0x92];
    assert_eq!(ClientId(golden), name(1, 0x00e8_7ac0, link));
    let link = [0xb2, 0x11, 0xdb, 0xc7, 0x2c, 0xd4];
    assert_eq!(keep.client_id(ROUTER), name(1, 0x0177_1fee, link));
}

/// It is another one for another secret, prefix or kind, and the same one
/// after a restart. Its address is made up, and no group's.
#[test]
fn a_name_depends_on_everything() {
    let mut names = std::collections::BTreeSet::new();
    let mut networks: Vec<_> = (0..200).map(Network::Prefix).collect();
    // The same 8 octets, as a prefix and as a card's.
    networks.extend([Network::Prefix(0x0200_0000_0002_0000), ROUTER]);
    networks.push(Network::of_prefix(&prefix("2001:db8:1:2::")));
    assert_eq!(networks.last(), Some(&PREFIX));
    for secret in 0..20 {
        for network in &networks {
            let mut keep = Keep::new([secret; 32]);
            let ClientId(name) = keep.client_id(*network);
            keep.set_network(*network);
            keep = Keep::read(&keep.write()).unwrap();
            assert_eq!(keep.client_id(keep.network().unwrap()).0, name);
            assert_eq!(name[..4], [0, 1, 0, 1]);
            let time = u32::from_be_bytes([name[4], name[5], name[6], name[7]]);
            assert!((789_004_800..789_004_800 + (1 << 25)).contains(&time));
            assert_eq!(name[8] & 3, 2, "made up, and one card's");
            // The network's own card isn't in it.
            if let Network::Router(card) = network {
                assert_ne!(name[8..], card.0);
            }
            names.insert(name);
        }
    }
    assert_eq!(names.len(), 20 * networks.len());
}

/// A run that ended while it wrote leaves a record that isn't one. The next
/// run then draws a new secret.
#[test]
fn a_damaged_record_is_none() {
    let mut keep = Keep::new([7; 32]);
    keep.set_network(PREFIX);
    let record = keep.write();
    for at in 0..KEEP_OCTETS {
        let mut bad = record;
        bad[at] ^= 1;
        assert_eq!(Keep::read(&bad), None, "octet {at}");
        assert_eq!(Keep::read(&record[..at]), None, "cut at {at}");
    }
    assert_eq!(Keep::read(&[0; 4096]), None, "a new page");
}

#[test]
fn a_debug_print_has_no_secret() {
    let text = format!("{:?}", Keep::new([0xab; 32]));
    assert!(!text.contains("171") && !text.contains("ab, "), "{text}");
    assert_eq!(COUNTS, 8);
}
