// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The writer's octets. The ones expected come from another encoder, in
//! Python, with its own CRC-32 and GUIDs, written from the UEFI
//! Specification's tables.

use aspis_gpt::{
    BACK_SECTORS, FRONT_SECTORS, Guid, NewPartition, SECTOR_SIZE, WriteError, crc32, write,
};

const MBR: &str = "\
    00000200eeffffff01000000ff0f0000\
";
const FIRST: &str = "\
    4546492050415254000001005c000000bf917ae4000000000100000000000000\
    ff0f0000000000002200000000000000de0f000000000000e5ddc7d12b40d343\
    b1febd562bbfd9ee02000000000000008000000080000000ab72821c\
";
const BACKUP: &str = "\
    4546492050415254000001005c0000007db6021300000000ff0f000000000000\
    01000000000000002200000000000000de0f000000000000e5ddc7d12b40d343\
    b1febd562bbfd9eedf0f0000000000008000000080000000ab72821c\
";
const ENTRIES: &str = "\
    28732ac11ff8d211ba4b00a0c93ec93bf33c643c33ed1449adc4d2f2c452c4b3\
    0008000000000000b80b00000000000001000000000000004500530050000000\
    0000000000000000000000000000000000000000000000000000000000000000\
    0000000000000000000000000000000000000000000000000000000000000000\
    edb591a51b958d4bb631926a1281e4ea05ae1dde26f1234391272d8f6fab5bc8\
    c00b000000000000d70f00000000000000000000000000004100530050004900\
    5300200073007400f60072006500000000000000000000000000000000000000\
    0000000000000000000000000000000000000000000000000000000000000000\
";

fn octets(hex: &str) -> Vec<u8> {
    let digits: Vec<char> = hex.chars().filter(|c| !c.is_whitespace()).collect();
    let pair = |p: &[char]| u8::from_str_radix(&p.iter().collect::<String>(), 16).unwrap();
    digits.chunks(2).map(pair).collect()
}

const SECTORS: u64 = 4096;
const DISK: Guid = Guid::new(0xd1c7dde5_402b_43d3_b1fe_bd562bbfd9ee);

fn partitions() -> [NewPartition<'static>; 2] {
    [
        NewPartition {
            kind: Guid::EFI_SYSTEM,
            unique: Guid::new(0x3c643cf3_ed33_4914_adc4_d2f2c452c4b3),
            first: 2048,
            last: 3000,
            attributes: 1,
            name: "ESP",
        },
        NewPartition {
            kind: Guid::ASPIS_STORE,
            unique: Guid::new(0xde1dae05_f126_4323_9127_2d8f6fab5bc8),
            first: 3008,
            last: 4055,
            attributes: 0,
            name: "ASPIS störe",
        },
    ]
}

type Table = (Vec<u8>, Vec<u8>);

fn table(sectors: u64, partitions: &[NewPartition<'_>]) -> Result<Table, WriteError> {
    // What the buffers held before must not show.
    let mut front = Box::new([0xa5; FRONT_SECTORS * SECTOR_SIZE]);
    let mut back = Box::new([0xa5; BACK_SECTORS * SECTOR_SIZE]);
    write(sectors, DISK, partitions, &mut front, &mut back)?;
    Ok((front.to_vec(), back.to_vec()))
}

#[test]
fn the_table_is_the_specifications() {
    let (front, back) = table(SECTORS, &partitions()).unwrap();
    let mut want = vec![0; FRONT_SECTORS * SECTOR_SIZE];
    want[446..462].copy_from_slice(&octets(MBR));
    want[510..512].copy_from_slice(&[0x55, 0xaa]);
    want[512..604].copy_from_slice(&octets(FIRST));
    want[1024..1280].copy_from_slice(&octets(ENTRIES));
    assert!(front == want);
    let mut want = vec![0; BACK_SECTORS * SECTOR_SIZE];
    want[..256].copy_from_slice(&octets(ENTRIES));
    want[32 * 512..32 * 512 + 92].copy_from_slice(&octets(BACKUP));
    assert!(back == want);
}

#[test]
fn guids_and_checksums() {
    // The check value of CRC-32/ISO-HDLC.
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b""), 0);
    // UEFI's own example of the order: an EFI system partition's type.
    let on_disk = [
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9,
        0x3b,
    ];
    assert_eq!(Guid::EFI_SYSTEM.octets(), on_disk);
    assert_eq!(Guid::from_octets(on_disk), Guid::EFI_SYSTEM);
    assert_eq!(
        Guid::ASPIS_STORE.to_string(),
        "a591b5ed-951b-4b8d-b631-926a1281e4ea"
    );
    // The partition for copies of crashed servers' memory has had other names,
    // and always this type.
    assert_eq!(
        Guid::ASPIS_ESCHATOLOGY.to_string(),
        "c3c59457-7723-4ba4-9878-d60ac2fc5e41"
    );
}

#[test]
fn the_writer_refuses_what_the_reader_would() {
    let [esp, store] = partitions();
    let ends_at = |last| NewPartition { last, ..store };
    let long = "n".repeat(37);
    let many = vec![esp; 129];
    for (sectors, partitions, want) in [
        (0, vec![], WriteError::TooSmall),
        (67, vec![], WriteError::TooSmall),
        (SECTORS, many, WriteError::TooMany),
        (SECTORS, vec![esp, ends_at(4063)], WriteError::Range),
        (SECTORS, vec![ends_at(3007)], WriteError::Range),
        (
            SECTORS,
            vec![NewPartition { first: 33, ..esp }],
            WriteError::Range,
        ),
        (
            SECTORS,
            vec![
                esp,
                NewPartition {
                    first: 3000,
                    ..store
                },
            ],
            WriteError::Overlap,
        ),
        (
            SECTORS,
            vec![
                esp,
                NewPartition {
                    unique: esp.unique,
                    ..store
                },
            ],
            WriteError::SameGuid,
        ),
        (
            SECTORS,
            vec![NewPartition {
                kind: Guid::NONE,
                ..esp
            }],
            WriteError::NoGuid,
        ),
        (
            SECTORS,
            vec![NewPartition { name: &long, ..esp }],
            WriteError::Name,
        ),
    ] {
        assert_eq!(table(sectors, &partitions), Err(want));
    }
    // The least and the most.
    assert!(table(68, &[]).is_ok());
    assert!(table(SECTORS, &[ends_at(4062)]).is_ok());
    let name = &long[1..];
    assert!(table(u64::MAX, &[NewPartition { name, ..store }]).is_ok());
}
