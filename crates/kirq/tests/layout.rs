// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The GIC node's `reg` entries, by role, as QEMU's `virt` and the Linux
//! bindings give them.

use kirq::layout::{
    Frame, GicKind, GicLayout, LayoutError, MAX_MAPPED, MAX_MSI_FRAMES, MAX_REDIST_REGIONS,
    MsiFrame, MsiKind,
};

const V2: [(u64, u64); 2] = [(0x800_0000, 0x1_0000), (0x801_0000, 0x1_0000)];
const V2_VIRT: [(u64, u64); 4] = [
    (0x800_0000, 0x1_0000),
    (0x801_0000, 0x1_0000),
    (0x803_0000, 0x1_0000),
    (0x804_0000, 0x1_0000),
];
const V3: [(u64, u64); 2] = [(0x800_0000, 0x1_0000), (0x80a_0000, 0xf6_0000)];

fn f(base: u64, size: u64) -> Frame {
    Frame { base, size }
}

fn mapped(l: &GicLayout) -> Vec<Frame> {
    l.mapped().collect()
}

#[test]
fn compatible_strings_name_versions() {
    assert_eq!(
        GicKind::from_compatible("arm,cortex-a15-gic"),
        Some(GicKind::V2)
    );
    assert_eq!(GicKind::from_compatible("arm,gic-400"), Some(GicKind::V2));
    assert_eq!(GicKind::from_compatible("arm,gic-v3"), Some(GicKind::V3));
    assert_eq!(GicKind::from_compatible("arm,gic-v4"), None);
}

#[test]
fn gicv2_maps_the_distributor_and_cpu_interface() {
    for regs in [&V2[..], &V2_VIRT[..]] {
        let l = GicLayout::new(GicKind::V2, regs, None, None).unwrap();
        assert_eq!(l.dist, f(0x800_0000, 0x1_0000));
        assert_eq!(l.cpu, Some(f(0x801_0000, 0x1_0000)));
        assert!(l.redistributor_regions().is_empty());
        // GICH and GICV are never mapped.
        assert_eq!(
            mapped(&l),
            [f(0x800_0000, 0x1_0000), f(0x801_0000, 0x1_0000)]
        );
    }
}

#[test]
fn gicv2_ignores_the_gicv3_properties() {
    let l = GicLayout::new(GicKind::V2, &V2, Some(&[0, 0, 0, 0]), Some(&[1])).unwrap();
    assert_eq!(l.stride, None);
}

#[test]
fn gicv3_maps_the_distributor_and_one_redistributor_region() {
    let l = GicLayout::new(GicKind::V3, &V3, Some(&1u32.to_be_bytes()), None).unwrap();
    assert_eq!(l.cpu, None);
    assert_eq!(l.redistributor_regions(), [f(0x80a_0000, 0xf6_0000)]);
    assert_eq!(
        mapped(&l),
        [f(0x800_0000, 0x1_0000), f(0x80a_0000, 0xf6_0000)]
    );
    // The default is one region.
    assert_eq!(GicLayout::new(GicKind::V3, &V3, None, None).unwrap(), l);
}

#[test]
fn gicv3_never_maps_its_legacy_or_virtual_frames() {
    // With virtualization: GICC, GICH and GICV follow the regions.
    let regs = [
        V3[0],
        V3[1],
        (0x2c00_0000, 0x2000),
        (0x2c01_0000, 0x2000),
        (0x2c02_0000, 0x2000),
    ];
    let l = GicLayout::new(GicKind::V3, &regs, None, None).unwrap();
    assert_eq!(
        mapped(&l),
        [f(0x800_0000, 0x1_0000), f(0x80a_0000, 0xf6_0000)]
    );
}

#[test]
fn gicv3_with_two_regions_and_a_stride() {
    let regs = [
        V3[0],
        (0x80a_0000, 0x4_0000),
        (0x1000_0000, 0x10_0000),
        (0x2c00_0000, 0x2000),
    ];
    let l = GicLayout::new(
        GicKind::V3,
        &regs,
        Some(&2u32.to_be_bytes()),
        Some(&0x4_0000u64.to_be_bytes()),
    )
    .unwrap();
    assert_eq!(
        l.redistributor_regions(),
        [f(0x80a_0000, 0x4_0000), f(0x1000_0000, 0x10_0000)]
    );
    assert_eq!(l.stride, Some(0x4_0000));
    assert_eq!(mapped(&l).len(), 3);
    // A one-cell stride is read too.
    let l = GicLayout::new(GicKind::V3, &V3, None, Some(&0x2_0000u32.to_be_bytes())).unwrap();
    assert_eq!(l.stride, Some(0x2_0000));
}

#[test]
fn malformed_nodes_are_refused() {
    assert_eq!(
        GicLayout::new(GicKind::V2, &V2[..1], None, None),
        Err(LayoutError::TooFewRegs { need: 2, have: 1 })
    );
    assert_eq!(
        GicLayout::new(GicKind::V3, &V3[..1], None, None),
        Err(LayoutError::TooFewRegs { need: 2, have: 1 })
    );
    assert_eq!(
        GicLayout::new(GicKind::V3, &[], None, None),
        Err(LayoutError::TooFewRegs { need: 1, have: 0 })
    );
    // More regions than there are entries.
    assert_eq!(
        GicLayout::new(GicKind::V3, &V3, Some(&2u32.to_be_bytes()), None),
        Err(LayoutError::TooFewRegs { need: 3, have: 2 })
    );
    for bad in [0u32, MAX_REDIST_REGIONS as u32 + 1] {
        assert_eq!(
            GicLayout::new(GicKind::V3, &V3, Some(&bad.to_be_bytes()), None),
            Err(LayoutError::RedistRegions)
        );
    }
    assert_eq!(
        GicLayout::new(GicKind::V3, &V3, Some(&[0, 1]), None),
        Err(LayoutError::RedistRegions)
    );
    for bad in [
        &0u64.to_be_bytes()[..],
        &0x1000u64.to_be_bytes(),
        &[0, 1, 0],
    ] {
        assert_eq!(
            GicLayout::new(GicKind::V3, &V3, None, Some(bad)),
            Err(LayoutError::Stride)
        );
    }
    // Frames too small, or unaligned.
    assert!(matches!(
        GicLayout::new(GicKind::V3, &[(0x800_0000, 0x1000), V3[1]], None, None),
        Err(LayoutError::Frame {
            what: "distributor",
            ..
        })
    ));
    assert!(matches!(
        GicLayout::new(GicKind::V3, &[V3[0], (0x80a_0000, 0x1_0000)], None, None),
        Err(LayoutError::Frame {
            what: "redistributor region",
            ..
        })
    ));
    assert!(matches!(
        GicLayout::new(GicKind::V2, &[V2[0], (0x801_0800, 0x1000)], None, None),
        Err(LayoutError::Frame {
            what: "CPU interface",
            ..
        })
    ));
    assert!(matches!(
        GicLayout::new(
            GicKind::V2,
            &[(u64::MAX - 0xfff, 0x2000), V2[1]],
            None,
            None
        ),
        Err(LayoutError::Frame {
            what: "distributor",
            ..
        })
    ));
}

/// QEMU 11.1.3's `virt` GICv2 node with its `v2m@8020000` child (C13b), as
/// `dumpdtb` gives it with `a72-v2`'s options.
#[test]
fn qemu_v2_with_its_gicv2m_frame() {
    let mut l = GicLayout::new(GicKind::V2, &V2, None, None).unwrap();
    assert_eq!(
        MsiKind::from_compatible("arm,gic-v2m-frame"),
        Some(MsiKind::V2m)
    );
    assert_eq!(
        l.add_msi_frame(MsiKind::V2m, (0x802_0000, 0x1000), Some(0x8006), true),
        Ok(())
    );
    let v2m = MsiFrame {
        kind: MsiKind::V2m,
        frame: f(0x802_0000, 0x1000),
        phandle: Some(0x8006),
        controller: true,
    };
    assert_eq!(l.v2m_frames().collect::<Vec<_>>(), [v2m]);
    assert_eq!(l.its(), None);
    assert_eq!(
        mapped(&l),
        [
            f(0x800_0000, 0x1_0000),
            f(0x801_0000, 0x1_0000),
            f(0x802_0000, 0x1000)
        ]
    );
}

/// QEMU's `virt` GICv3 node with its `its@8080000` child (C13b), as
/// `max-v3`'s options give it.
#[test]
fn qemu_v3_with_its_its() {
    let mut l = GicLayout::new(GicKind::V3, &V3, None, None).unwrap();
    assert_eq!(
        MsiKind::from_compatible("arm,gic-v3-its"),
        Some(MsiKind::Its)
    );
    assert_eq!(MsiKind::from_compatible("arm,gic-v3"), None);
    assert_eq!(
        l.add_msi_frame(MsiKind::Its, (0x808_0000, 0x2_0000), Some(0x8007), true),
        Ok(())
    );
    // A second ITS, and one not marked msi-controller, are recorded and
    // mapped, so the boot can quiesce them; the kernel drives the first
    // marked msi-controller.
    assert_eq!(
        l.add_msi_frame(MsiKind::Its, (0x900_0000, 0x2_0000), None, true),
        Ok(())
    );
    let mut l2 = l;
    assert_eq!(l.its().unwrap().frame, f(0x808_0000, 0x2_0000));
    assert_eq!(l.msi_frames().count(), 2);
    assert_eq!(l.itses().count(), 2);
    assert_eq!(
        mapped(&l),
        [
            f(0x800_0000, 0x1_0000),
            f(0x80a_0000, 0xf6_0000),
            f(0x808_0000, 0x2_0000),
            f(0x900_0000, 0x2_0000)
        ]
    );
    let mut l3 = GicLayout::new(GicKind::V3, &V3, None, None).unwrap();
    assert_eq!(
        l3.add_msi_frame(MsiKind::Its, (0x808_0000, 0x2_0000), None, false),
        Ok(())
    );
    assert_eq!(l3.its(), None);
    assert_eq!(l3.itses().count(), 1);
    assert_eq!(mapped(&l3).len(), 3);
    assert_eq!(
        l3.add_msi_frame(MsiKind::Its, (0x900_0000, 0x2_0000), None, true),
        Ok(())
    );
    assert_eq!(l3.its().unwrap().frame, f(0x900_0000, 0x2_0000));
    assert_eq!(
        l2.add_msi_frame(MsiKind::V2m, (0x802_0000, 0x1000), None, false),
        Ok(())
    );
    assert_eq!(l2.v2m_frames().filter(|m| !m.controller).count(), 1);
}

#[test]
fn msi_frames_too_small_or_too_many() {
    let mut l = GicLayout::new(GicKind::V3, &V3, None, None).unwrap();
    // An ITS needs its two 64 KiB frames, a GICv2m frame 4 KiB, each 4 KiB
    // aligned.
    assert!(matches!(
        l.add_msi_frame(MsiKind::Its, (0x808_0000, 0x1_0000), None, true),
        Err(LayoutError::Frame { what: "ITS", .. })
    ));
    assert!(matches!(
        l.add_msi_frame(MsiKind::V2m, (0x802_0000, 0x800), None, true),
        Err(LayoutError::Frame {
            what: "GICv2m frame",
            ..
        })
    ));
    assert!(matches!(
        l.add_msi_frame(MsiKind::V2m, (0x802_0800, 0x1000), None, true),
        Err(LayoutError::Frame {
            what: "GICv2m frame",
            ..
        })
    ));
    for i in 0..MAX_MSI_FRAMES as u64 {
        assert_eq!(
            l.add_msi_frame(MsiKind::V2m, (0x2000_0000 + i * 0x1000, 0x1000), None, true),
            Ok(())
        );
    }
    // Past the most it records, a frame is an error, which stops the boot.
    assert_eq!(
        l.add_msi_frame(MsiKind::V2m, (0x3000_0000, 0x1000), None, true),
        Err(LayoutError::TooManyMsiFrames { base: 0x3000_0000 })
    );
    assert_eq!(l.v2m_frames().count(), MAX_MSI_FRAMES);
    // Every mapped frame fits the kernel's table of them.
    let mut big = GicLayout::new(
        GicKind::V3,
        &[
            V3[0],
            (0x1000_0000, 0x2_0000),
            (0x1010_0000, 0x2_0000),
            (0x1020_0000, 0x2_0000),
            (0x1030_0000, 0x2_0000),
            (0x1040_0000, 0x2_0000),
            (0x1050_0000, 0x2_0000),
            (0x1060_0000, 0x2_0000),
            (0x1070_0000, 0x2_0000),
        ],
        Some(&(MAX_REDIST_REGIONS as u32).to_be_bytes()),
        None,
    )
    .unwrap();
    for i in 0..MAX_MSI_FRAMES as u64 {
        big.add_msi_frame(MsiKind::V2m, (0x2000_0000 + i * 0x1000, 0x1000), None, true)
            .unwrap();
    }
    assert_eq!(mapped(&big).len(), MAX_MAPPED);
}

#[test]
fn disabled_msi_child_not_recorded() {
    // A child whose status is disabled is never recorded, so never mapped,
    // quiesced or read, even one too small to be checked; an enabled one,
    // with "okay" or no status, is.
    let mut l = GicLayout::new(GicKind::V3, &V3, None, None).unwrap();
    for status in [&b"disabled\0"[..], b"fail\0"] {
        assert_eq!(
            l.add_msi_child(
                MsiKind::Its,
                (0x808_0000, 0x2_0000),
                Some(7),
                true,
                Some(status)
            ),
            Ok(false)
        );
        assert_eq!(
            l.add_msi_child(MsiKind::Its, (0x808_0800, 0x10), None, true, Some(status)),
            Ok(false)
        );
    }
    assert_eq!(l.itses().count(), 0);
    assert_eq!(l.its(), None);
    assert_eq!(mapped(&l).len(), 2);
    assert_eq!(
        l.add_msi_child(
            MsiKind::Its,
            (0x808_0000, 0x2_0000),
            Some(7),
            true,
            Some(b"okay\0")
        ),
        Ok(true)
    );
    assert_eq!(
        l.add_msi_child(MsiKind::V2m, (0x802_0000, 0x1000), None, true, None),
        Ok(true)
    );
    assert_eq!(l.its().unwrap().phandle, Some(7));
    assert_eq!(l.v2m_frames().count(), 1);
    // A recorded child is checked as `add_msi_frame` checks it, and the
    // error names it.
    let e = l.add_msi_child(MsiKind::Its, (0x900_0000, 0x1_0000), None, true, None);
    assert_eq!(
        e,
        Err(LayoutError::Frame {
            what: "ITS",
            base: 0x900_0000,
            size: 0x1_0000,
            min: 0x2_0000
        })
    );
    assert_eq!(
        e.unwrap_err().to_string(),
        "the interrupt controller's ITS at 0x9000000 (size 0x10000) is smaller than 0x20000 or isn't 4 KiB aligned"
    );
}
