// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The registry's own store: its rows' octets, and what becomes of a damaged
//! one.

use aspis_interfaces::aspis::registry::v1::consts;
use aspis_object_id::{Uuid, well_known::node_object};
use aspis_registry::{
    history::{History, KnownKey, MAX_KEYS, MAX_OTHERS, Suspension, Warning},
    request::Address,
    rows::{Former, Pending, ROWS, Row, Rows, SLOT, Slot},
};
use aspis_x509::UnixTime;

/// A UUID that a node can have.
const NODE: Uuid = Uuid::v8_from_hash(&[9; 16]);

fn time(n: i64) -> UnixTime {
    UnixTime::new(1_798_761_600 + n).unwrap()
}

fn node(n: u8) -> Uuid {
    Uuid::from_octets([n; 16])
}

fn address(n: u8) -> Address {
    Address {
        ip: [n; 16],
        port: 4_000 + u16::from(n),
    }
}

fn known(n: u8) -> KnownKey {
    KnownKey {
        key: [n; 32],
        left: None,
        asked: time(i64::from(n)),
        address: Some(address(n)),
    }
}

/// A row that has everything, each part as long as it can be.
fn full() -> Row {
    let mut keys: Vec<_> = (0..MAX_KEYS as u8).map(known).collect();
    for key in &mut keys[..MAX_KEYS - 1] {
        key.left = Some(time(9));
    }
    Row {
        node: node(1),
        genesis_certificate: Some(vec![0xA5; consts::MAX_GENESIS_CERTIFICATE as usize]),
        certificate: Some(vec![0x5A; consts::MAX_CERTIFICATE as usize]),
        genesis_key: None,
        pending: Some(Pending::SUSPENSION),
        chosen_by: None,
        history: History {
            keys,
            others: (0..MAX_OTHERS as u8).map(|n| known(77 + n)).collect(),
            bound: false,
            suspended: Some(Suspension::TOO_OFTEN),
            boots: u64::MAX,
            returns: u32::MAX,
            returned: Some(time(3)),
            warning: Warning(Warning::NO_KEY.0 | Warning::FEWER_STARTS.0),
            warned: Some(time(4)),
        },
        former: Some(Former {
            node: node(2),
            proved: true,
            said: time(5),
        }),
        addresses: (0..consts::MAX_ADDRESSES as u8).map(address).collect(),
    }
}

fn read(slot: &[u8]) -> Option<Row> {
    match Slot::read(slot) {
        Slot::Row(row) => Some(*row),
        Slot::Empty | Slot::Damaged => None,
    }
}

#[test]
fn a_row_comes_back() {
    let slot = full().encode().unwrap();
    assert_eq!(slot.len(), SLOT);
    let len = u32::from_be_bytes(slot[..4].try_into().unwrap());
    println!("a suspended node's longest row: {len} octets");
    // The newest key and the others are never left, which is 36 octets less
    // than the type allows.
    assert_eq!(len, 18_213);
    assert_eq!(read(&slot), Some(full()));
    let mut joins = full();
    joins.history.suspended = None;
    joins.genesis_key = Some(vec![0xC3; consts::GENESIS_KEY_LEN as usize]);
    joins.pending = Some(Pending::CERTIFICATE);
    let slot = joins.encode().unwrap();
    let len = u32::from_be_bytes(slot[..4].try_into().unwrap());
    println!("the longest row: {len} octets");
    assert!(len as usize + 4 <= SLOT);
    assert_eq!(read(&slot), Some(joins));
    let bare = Row::new(node(3));
    assert_eq!(read(&bare.encode().unwrap()), Some(bare));
    let bound = Row {
        certificate: None,
        pending: Some(Pending::RESUMPTION),
        chosen_by: node_object(NODE),
        history: History {
            bound: true,
            ..History::begun([1; 32], time(0))
        },
        ..full()
    };
    assert_eq!(read(&bound.encode().unwrap()), Some(bound));
}

/// Neither written nor taken: a row that no registry makes.
#[test]
fn a_row_that_contradicts_itself() {
    let refused = |what: &str, change: &dyn Fn(&mut Row)| {
        let mut changed = full();
        change(&mut changed);
        assert_eq!(changed.encode(), None, "{what}");
    };
    refused("a long certificate", &|r| {
        r.certificate.as_mut().unwrap().push(0);
    });
    refused("a long genesis certificate", &|r| {
        r.genesis_certificate.as_mut().unwrap().push(0);
    });
    refused("a key that isn't needed any more", &|r| {
        r.genesis_key = Some(vec![0; consts::GENESIS_KEY_LEN as usize]);
    });
    refused("a short key", &|r| {
        (r.pending, r.history.suspended) = (Some(Pending::CERTIFICATE), None);
        r.genesis_key = Some(vec![0; 9]);
    });
    refused("a change that there isn't", &|r| {
        r.pending = Some(Pending(4));
    });
    refused("no such suspension", &|r| r.history.suspended = None);
    refused("no such choice", &|r| {
        (r.pending, r.chosen_by) = (Some(Pending::RESUMPTION), node_object(NODE));
    });
    refused("nobody's choice", &|r| {
        (r.pending, r.certificate) = (Some(Pending::RESUMPTION), None);
        r.history = History {
            bound: true,
            ..History::begun([1; 32], time(0))
        };
    });
    refused("a choice that is over", &|r| {
        r.chosen_by = node_object(NODE);
    });
    refused("no such certificate", &|r| {
        (r.pending, r.certificate) = (Some(Pending::CERTIFICATE), None);
    });
    refused("a fifth address", &|r| r.addresses.push(address(9)));
    refused("no port", &|r| r.addresses[1].port = 0);
    refused("a certificate for no key", &|r| r.history.keys.clear());
    refused("a seventh key", &|r| r.history.keys.insert(0, known(50)));
    refused("one key twice", &|r| r.history.keys[1].key = [4; 32]);
    refused("a newest key that was left", &|r| {
        r.history.keys[5].left = Some(time(0));
    });
    refused("another key that is known", &|r| {
        r.history.others[1] = known(2);
    });
    refused("another key twice", &|r| {
        r.history.others[1] = known(77);
    });
    refused("a third other key", &|r| r.history.others.push(known(90)));
    refused("another key that was left", &|r| {
        r.history.others[1].left = Some(time(0));
    });
    refused("suspended and bound", &|r| r.history.bound = true);
    refused("bound to nothing", &|r| {
        r.certificate = None;
        r.history = History {
            bound: true,
            ..History::default()
        };
    });
    refused("no reason that there is", &|r| {
        r.history.suspended = Some(Suspension(3));
    });
    refused("returns without a date", &|r| r.history.returned = None);
    refused("a return that wasn't", &|r| r.history.returns = 0);
    refused("a warning without a date", &|r| r.history.warned = None);
    refused("a warning of nothing", &|r| {
        r.history.warning = Warning::default();
    });
    refused("a warning that there isn't", &|r| {
        r.history.warning = Warning(16);
    });
}

/// Every octet of a slot, changed: it is damaged, or another row with exactly
/// these octets. No row has two forms.
#[test]
fn a_damaged_slot() {
    let mut row = full();
    // Short certificates, so that most octets are something else.
    row.certificate = Some(vec![7; 5]);
    row.genesis_certificate = Some(vec![8; 3]);
    let good = row.encode().unwrap();
    let len = 4 + u32::from_be_bytes(good[..4].try_into().unwrap()) as usize;
    let (mut damaged, mut others) = (0, 0);
    for at in (0..len + 9).chain([SLOT - 1]) {
        for bits in [0x01, 0x04, 0x80, 0xFF] {
            let mut slot = good.clone();
            slot[at] ^= bits;
            match Slot::read(&slot) {
                Slot::Damaged => damaged += 1,
                Slot::Row(read) => {
                    assert_ne!(*read, row);
                    assert_eq!(read.encode(), Some(slot), "octet {at}, {bits:#x}");
                    others += 1;
                }
                Slot::Empty => panic!("octet {at} makes it empty"),
            }
        }
    }
    println!("{damaged} damaged, {others} other rows");
    assert!(damaged > 100 && others > 100);

    let cut = |len: usize| Slot::read(&good[..len]);
    assert_eq!([0, 4, SLOT - 1].map(cut), [(); 3].map(|()| Slot::Damaged));
    assert_eq!(Slot::read(&[&good[..], &[0]].concat()), Slot::Damaged);
    assert_eq!(Slot::read(&[0; SLOT]), Slot::Empty);
    // Shorter or longer than it says.
    for wrong in [0, 1, len as u32 - 5, len as u32 - 3, u32::MAX, SLOT as u32] {
        let mut slot = good.clone();
        slot[..4].copy_from_slice(&wrong.to_be_bytes());
        assert_eq!(Slot::read(&slot), Slot::Damaged, "{wrong}");
    }
}

/// A date with a part of a second, and a second key that says it is the
/// newest, are no row's: neither can be written again as it was.
#[test]
fn a_record_that_no_row_writes() {
    let good = full().encode().unwrap();
    let find = |octets: &[u8]| {
        let mut all = good.windows(octets.len());
        all.position(|window| window == octets).unwrap()
    };
    let refused = |at: usize, to: u8| {
        let mut slot = good.clone();
        assert_ne!(slot[at], to);
        slot[at] = to;
        assert_eq!(Slot::read(&slot), Slot::Damaged, "octet {at}");
    };
    // After a key's 32 octets comes whether it is the newest.
    let [first, last, other] = [0, 5, 77].map(|n| find(&[n; 32]) + 32);
    refused(first, 1);
    refused(last, 0);
    refused(other, 1);
    // The date of a former node's statement: 8 octets, then the nanoseconds.
    let said = find(&time(5).seconds().to_be_bytes()) + 11;
    refused(said, 1);
}

#[test]
fn rows_and_slots() {
    let with = |n: u8| {
        let mut row = full();
        row.node = node(n);
        for key in &mut row.history.keys {
            key.key[0] = n;
        }
        for other in &mut row.history.others {
            other.key[0] = n;
        }
        row
    };
    let mut rows = Rows::new();
    assert_eq!((rows.all().count(), rows.free()), (0, Some(0)));
    assert!(rows.load(0, &[0; SLOT]));
    assert!(rows.load(1, &with(1).encode().unwrap()));
    // A damaged one counts as empty, and the node in it can come again.
    let mut bad = with(2).encode().unwrap();
    bad[SLOT - 1] = 1;
    assert!(!rows.load(2, &bad));
    assert_eq!(rows.find(&node(2)), None);
    // A node has one row.
    assert!(!rows.load(3, &with(1).encode().unwrap()));
    assert!(!rows.put(3, with(1)));
    assert!(rows.put(1, with(1)));
    assert_eq!(rows.all().map(|(n, _)| n).collect::<Vec<_>>(), [1]);
    assert_eq!(rows.free(), Some(0));

    for (n, slot) in (2u8..).zip((0..ROWS).filter(|slot| *slot != 1)) {
        assert_eq!(rows.free(), Some(slot));
        assert!(rows.put(slot, with(n)));
        assert_eq!(rows.find(&node(n)), Some((slot, &with(n))));
    }
    assert_eq!((rows.all().count(), rows.free()), (32, None));
    assert!(!rows.put(ROWS, with(99)));

    // A key of another node, each that is remembered.
    let keys = |n: u8| {
        let row = with(n);
        let keys: Vec<_> = row.history.keys.iter().chain(&row.history.others).collect();
        keys.iter().map(|known| known.key).collect::<Vec<_>>()
    };
    for key in keys(7) {
        assert!(rows.is_anothers(&node(8), &key));
        assert!(rows.is_anothers(&node(200), &key));
        assert!(!rows.is_anothers(&node(7), &key));
    }
    assert!(!rows.is_anothers(&node(7), &[250; 32]));
    let (slot, _) = rows.find(&node(7)).unwrap();
    rows.end(slot);
    rows.end(ROWS);
    assert_eq!((rows.find(&node(7)), rows.free()), (None, Some(slot)));
    assert!(!rows.is_anothers(&node(8), &keys(7)[0]));
}
