// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Decoding GIC specifiers, cpu `reg` and `status`.

use kirq::affinity::{Affinity, MPIDR_AFFINITY_MASK};
use kirq::dt::{
    DtError, Specifier, be_u32, be_u32_or_u64, cpu_affinity, gic_specifier, is_enabled, phandle,
    spi_of, stdout_path,
};
use kirq::intid::Intid;

fn cells(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|c| c.to_be_bytes()).collect()
}

#[test]
fn qemu_timer_entry_2_is_intid_27() {
    // QEMU virt's timer node: secure, non-secure, virtual and hypervisor
    // physical timers, with the GICv2 form of the flags and the GICv3 one.
    for flags in [0xf04, 0x04] {
        let prop = cells(&[1, 13, flags, 1, 14, flags, 1, 11, flags, 1, 10, flags]);
        assert_eq!(
            gic_specifier(&prop, 3, 2),
            Ok(Specifier {
                intid: Intid(27),
                flags
            })
        );
        assert_eq!(gic_specifier(&prop, 3, 0).unwrap().intid, Intid(29));
        assert_eq!(gic_specifier(&prop, 3, 4), Err(DtError::Short));
    }
}

#[test]
fn spis_and_bad_specifiers() {
    assert_eq!(
        gic_specifier(&cells(&[0, 1, 4]), 3, 0).unwrap().intid,
        Intid(33)
    );
    assert_eq!(
        gic_specifier(&cells(&[0, 987, 4]), 3, 0).unwrap().intid,
        Intid(1019)
    );
    assert_eq!(
        gic_specifier(&cells(&[0, 988, 4]), 3, 0),
        Err(DtError::Number(988))
    );
    assert_eq!(
        gic_specifier(&cells(&[1, 16, 4]), 3, 0),
        Err(DtError::Number(16))
    );
    assert_eq!(
        gic_specifier(&cells(&[2, 1, 4]), 3, 0),
        Err(DtError::Type(2))
    );
    assert_eq!(gic_specifier(&cells(&[1, 11]), 3, 0), Err(DtError::Short));
    assert_eq!(
        gic_specifier(&cells(&[1, 11, 4]), 2, 0),
        Err(DtError::Cells)
    );
    assert_eq!(gic_specifier(&[0, 0, 0, 1, 0], 3, 0), Err(DtError::Short));
}

#[test]
fn cpu_reg_with_one_and_two_cells() {
    assert_eq!(
        cpu_affinity(&cells(&[0x0003]), 1),
        Some(Affinity {
            aff0: 3,
            ..Affinity::default()
        })
    );
    assert_eq!(
        cpu_affinity(&cells(&[0x0001_0203]), 1),
        Some(Affinity {
            aff3: 0,
            aff2: 1,
            aff1: 2,
            aff0: 3
        })
    );
    assert_eq!(
        cpu_affinity(&cells(&[0x7f, 0x0001_0203]), 2),
        Some(Affinity {
            aff3: 0x7f,
            aff2: 1,
            aff1: 2,
            aff0: 3
        })
    );
    // Bits that aren't affinity, a short property, or three cells.
    assert_eq!(cpu_affinity(&cells(&[0x0100_0000]), 1), None);
    assert_eq!(cpu_affinity(&cells(&[0x100, 0]), 2), None);
    assert_eq!(cpu_affinity(&cells(&[0]), 2), None);
    assert_eq!(cpu_affinity(&cells(&[0, 0, 0]), 3), None);
}

#[test]
fn the_mpidr_mask_drops_mt_u_and_res1() {
    let mpidr = 0x8000_0000 | 1 << 30 | 1 << 24 | 0x12_0003_0405;
    assert_eq!(mpidr & MPIDR_AFFINITY_MASK, 0x12_0003_0405);
    let a = Affinity::from_mpidr(mpidr);
    assert_eq!(
        a,
        Affinity {
            aff3: 0x12,
            aff2: 3,
            aff1: 4,
            aff0: 5
        }
    );
    assert_eq!(a.mpidr(), 0x12_0003_0405);
    assert_eq!(a.irouter(), 0x12_0003_0405);
    assert_eq!(Affinity::from_packed(a.packed()), a);
    assert_eq!(a.packed(), 0x1203_0405);
}

#[test]
fn status_and_cells() {
    assert!(is_enabled(None));
    assert!(is_enabled(Some(b"okay\0")));
    assert!(is_enabled(Some(b"ok")));
    assert!(!is_enabled(Some(b"disabled\0")));
    assert!(!is_enabled(Some(b"fail\0")));
    assert_eq!(be_u32(&[0, 0, 1, 0]), Some(256));
    assert_eq!(be_u32(&[0, 1]), None);
    assert_eq!(be_u32_or_u64(&[0, 0, 0, 0, 0, 2, 0, 0]), Some(0x2_0000));
    assert_eq!(be_u32_or_u64(&[0, 2, 0, 0]), Some(0x2_0000));
    assert_eq!(be_u32_or_u64(&[0; 6]), None);
}

#[test]
fn uart_spi_from_interrupts() {
    // QEMU virt's pl011: `interrupts = <0 1 4>`, SPI 1, INTID 33 (C13b).
    assert_eq!(spi_of(&cells(&[0, 1, 4]), 3), Some(Intid(33)));
    // A PPI is no SPI; nor is a specifier the kernel can't decode.
    assert_eq!(spi_of(&cells(&[1, 13, 4]), 3), None);
    assert_eq!(spi_of(&cells(&[0, 1]), 3), None);
    assert_eq!(spi_of(&cells(&[0, 1, 4]), 2), None);
    assert_eq!(spi_of(&cells(&[2, 1, 4]), 3), None);
    assert_eq!(spi_of(&[], 3), None);
    // A GICv3 node's four-cell form: the first three, whatever the fourth.
    assert_eq!(spi_of(&cells(&[0, 1, 4, 0]), 4), Some(Intid(33)));
    assert_eq!(
        spi_of(&cells(&[0, 1, 4, 0, 0, 2, 4, 0]), 4),
        Some(Intid(33))
    );
    assert_eq!(spi_of(&cells(&[0, 1, 4]), 4), None);
    assert_eq!(spi_of(&cells(&[0, 1, 4, 0, 0]), 4), None);
}

#[test]
fn msi_controllers_phandles() {
    // QEMU's v2m@8020000 and its@8080000 children carry one-cell phandles,
    // which the host bridge's msi-map names.
    assert_eq!(phandle(Some(&cells(&[0x8006]))), Some(0x8006));
    assert_eq!(phandle(None), None);
    assert_eq!(phandle(Some(&cells(&[1, 2]))), None);
    assert_eq!(phandle(Some(&[0, 1])), None);
}

#[test]
fn stdout_path_drops_options() {
    // QEMU virt's, with no options; the usual alias with options; a path
    // with options; the NUL optional.
    assert_eq!(stdout_path(b"/pl011@9000000\0"), Some("/pl011@9000000"));
    assert_eq!(stdout_path(b"serial0:115200n8\0"), Some("serial0"));
    assert_eq!(
        stdout_path(b"/pl011@9000000:115200"),
        Some("/pl011@9000000")
    );
    assert_eq!(stdout_path(b"serial1"), Some("serial1"));
    // Nothing named, or not UTF-8.
    assert_eq!(stdout_path(b"\0"), None);
    assert_eq!(stdout_path(b":115200\0"), None);
    assert_eq!(stdout_path(&[0xff, 0]), None);
}
