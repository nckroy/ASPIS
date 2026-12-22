// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of the SMMUv3 at boot and of its setup (C20a; ADR 0075,
//! rule 2; K85, K87). QEMU's `virt` has one SMMU, which translates for its
//! PCIe host bridge.
//!
//! The setup's tables can't be taken back, so the setup is one ordered test
//! with steps, whose piece of untyped memory comes from `free_piece` and is
//! never returned, as the ITS's. It leaves the SMMU translating, every
//! stream aborting, as the root server's setup will. It runs once every core
//! is up, so after the tests that check that every piece is free. The
//! devices' tests (`super::device_tests`) follow in the same test. Injected
//! failures (`smmu::FAIL_AT`) fail a wait after the SMMU has done its work,
//! since QEMU runs a whole batch inside the write of `CMDQ_PROD`; a command
//! the architecture doesn't have shows a real one.

use super::*;
use crate::cap::testkit::{Scratch, free_piece, watermark};
use crate::ipc::testkit::{ec_obj, scratch};
use crate::mm::devices::{FindError, KernelDevices, MAX_SMMUS};
use crate::testing::audit::audit;
use crate::testing::dtb::Dtb;
use kcap::cap::Kind;
use kcap::mdb;
use kcap::preempt::Always;
use kmem::untyped::ObjectType;

/// Calls `f(base, end)` for each register range of each SMMU in the device
/// tree, and returns how many SMMUs are enabled.
fn each_smmu(mut f: impl FnMut(u64, u64)) -> usize {
    let fdt = mm::device_tree().expect("no device tree");
    let mut enabled = 0;
    for n in fdt.all_nodes().filter(|n| {
        n.compatible()
            .is_some_and(|c| c.all().any(|s| s == "arm,smmu-v3"))
    }) {
        let status = n.property("status").map(|p| p.value);
        enabled += usize::from(kirq::dt::is_enabled(status));
        for r in n.reg().expect("an SMMU with no reg") {
            let base = r.starting_address as u64;
            f(base, base + r.size.expect("a reg with no size") as u64);
        }
    }
    enabled
}

/// What the kernel drives, or `None`, with a line that says so, where the
/// machine has no SMMU. An SMMU the kernel doesn't take fails the test.
fn driven() -> Option<(Tables, Caps, Mmio)> {
    if each_smmu(|_, _| {}) == 0 {
        assert_eq!(state(), SmmuState::Absent);
        crate::uart::write("  (no SMMU: skipped)\n");
        return None;
    }
    let plan = plan_for_tests();
    assert!(plan.is_some(), "the SMMU isn't usable: {:?}", state());
    plan
}

/// Checks that the SMMU is off, by its registers, with every stream
/// aborting.
fn assert_off(f: Mmio) {
    assert_eq!(f.read32(regs::CR0) & CR0_SMMUEN, 0);
    assert_eq!(f.read32(regs::CR0ACK), 0);
    assert!(regs::gbpa_aborts(f.read32(regs::GBPA)));
}

crate::kernel_test!(smmu_frames_are_withheld_and_mapped, {
    // ADR 0048, rule 1; ADR 0075, rule 2: no untyped memory the boot gives
    // holds a byte of an SMMU's registers.
    let enabled = each_smmu(|base, end| {
        cboot::for_each_untyped(|_, c| {
            if let Some((b, size)) = c.object() {
                assert!(
                    b + size <= base || end <= b,
                    "the piece at {b:#x} holds the SMMU's registers at {base:#x}"
                );
            }
        });
    });
    assert_eq!(mm::smmus().count(), enabled);
    for s in mm::smmus() {
        assert!(mm::device_va(s.base, regs::FRAME_BYTES).is_some());
        assert!(mm::device_va(s.base, regs::FRAME_BYTES + 1).is_none());
    }
});

crate::kernel_test!(smmu_is_off_with_every_stream_aborting_at_boot, {
    // Every enabled SMMU, not only the one the kernel drives.
    for s in mm::smmus() {
        let f = registers(s.base);
        assert_off(f);
        assert_eq!(f.read32(regs::IRQ_CTRLACK), 0);
    }
    let Some((tables, caps, _)) = driven() else {
        return;
    };
    assert_eq!(state(), SmmuState::Off);
    // Nothing is made for it until the root server sets it up.
    for (role, _) in tables.sizes() {
        assert!(!made(role), "the {role:?} is made at boot");
    }
    // The end of RAM lies within what it can put out.
    assert!(caps.reaches(mm::ram_end() - 1));
    // Quiescing it again changes nothing.
    quiesce();
    assert_eq!(state(), SmmuState::Off);
});

/// An SMMU's node in a test's tree: its base, the size of its `reg` or
/// `None` for no `reg`, and whether it is enabled.
type Node = (u32, Option<u32>, bool);

/// The kernel's devices in a tree with a GICv2 and `smmus`, on a bus rather
/// than under `/` when `bus` says so.
fn devices_with(smmus: &[Node], bus: bool, check: impl FnOnce(Result<&KernelDevices, FindError>)) {
    let mut t = Dtb::new();
    t.begin("");
    t.cells("#address-cells", &[2]);
    t.cells("#size-cells", &[2]);
    t.begin("intc@8000000");
    t.prop("compatible", b"arm,cortex-a15-gic\0");
    t.cells(
        "reg",
        &[0, 0x800_0000, 0, 0x1_0000, 0, 0x801_0000, 0, 0x1_0000],
    );
    t.end();
    if bus {
        t.begin("bus");
        t.cells("#address-cells", &[2]);
        t.cells("#size-cells", &[2]);
    }
    for (i, &(base, size, enabled)) in smmus.iter().enumerate() {
        t.begin(["smmu@0", "smmu@1", "smmu@2", "smmu@3", "smmu@4"][i]);
        t.prop("compatible", b"arm,smmu-v3\0");
        if let Some(size) = size {
            t.cells("reg", &[0, base, 0, size]);
        }
        t.cells("phandle", &[0x40 + i as u32]);
        if !enabled {
            t.prop("status", b"disabled\0");
        }
        t.end();
    }
    if bus {
        t.end();
    }
    t.end();
    let fdt = fdt::Fdt::new(t.finish()).expect("the test's device tree doesn't parse");
    let mut d = KernelDevices::new();
    let r = d.find(Some(&fdt));
    check(r.map(|()| &d));
}

crate::kernel_test!(every_smmu_of_the_tree_is_withheld_or_stops_the_boot, {
    const SIZE: u32 = regs::FRAME_BYTES as u32;
    let at = |i: u32| 0x905_0000 + i * SIZE;
    // A disabled one is withheld as an enabled one is, and not driven.
    let two = [(at(0), Some(SIZE), false), (at(1), Some(SIZE), true)];
    devices_with(&two, false, |d| {
        let d = d.expect("the tree's devices weren't found");
        for i in 0..2 {
            let r = (u64::from(at(i)), regs::FRAME_BYTES);
            assert!(d.all().contains(&r), "{r:x?} isn't withheld");
        }
        let one = devices::Smmu {
            base: u64::from(at(1)),
            phandle: Some(0x41),
        };
        assert!(d.smmus().eq([one]));
        assert_eq!(d.disabled_smmus, 1);
    });
    // As many as the kernel can turn off, and one more.
    let all: [Node; MAX_SMMUS + 1] = core::array::from_fn(|i| (at(i as u32), Some(SIZE), true));
    devices_with(&all[1..], false, |d| {
        assert_eq!(d.unwrap().smmus().count(), MAX_SMMUS);
    });
    devices_with(&all, false, |d| {
        assert_eq!(d.err(), Some(FindError::TooManySmmus));
    });
    // Registers the kernel can't read, reach or map whole stop the boot. A
    // disabled one's size doesn't matter, but where it lies does.
    devices_with(&[(at(0), Some(SIZE / 2), true)], false, |d| {
        assert_eq!(d.err(), Some(FindError::SmallSmmu));
    });
    devices_with(&[(at(0), Some(SIZE / 2), false)], false, |d| {
        assert!(d.is_ok());
    });
    for enabled in [true, false] {
        devices_with(&[(at(0), None, enabled)], false, |d| {
            assert!(matches!(d.err(), Some(FindError::NoReg(_))));
        });
        devices_with(&[(at(0), Some(SIZE), enabled)], true, |d| {
            assert!(matches!(d.err(), Some(FindError::Translated(_))));
        });
    }
});

/// A [`setup`] run to its end: its status, and the size it reports.
fn run(control: SlotRef, ut: SlotRef) -> Result<(), (Status, u8)> {
    loop {
        if let Ok(r) = setup(control, ut, &mut cap::budget()) {
            return r.map_err(|e| (e.status, e.need_bits));
        }
    }
}

/// Device control over every requester ID, in a slot of the scratch CNode.
fn control(sc: &mut Scratch) -> SlotRef {
    let s = sc.take();
    let all = Cap::DeviceControl {
        first: 0,
        last: u32::MAX,
    };
    mdb::insert_root(&mut DirectSlots, s, all);
    s
}

fn none_made(t: &Tables) -> bool {
    t.sizes().iter().all(|&(r, _)| !made(r))
}

/// Checks that the SMMU translates, that the registers name the tables, and
/// that it finishes a batch of commands.
fn assert_on(tables: &Tables, caps: &Caps, f: Mmio) {
    assert_eq!(state(), SmmuState::Enabled);
    let cr0 = CR0_SMMUEN | CR0_EVENTQEN | CR0_CMDQEN | caps.cr0_atschk();
    assert_eq!(f.read32(regs::CR0ACK), cr0);
    assert_eq!(f.read32(regs::CR1), regs::CR1_VALUE);
    assert_eq!(
        regs::gerror_active(f.read32(regs::GERROR), f.read32(regs::GERRORN)),
        0
    );
    const ADDRESS: u64 = ((1 << 56) - 1) & !0xfff;
    for (at, role) in [
        (regs::STRTAB_BASE, Role::StreamTable),
        (regs::CMDQ_BASE, Role::CommandQueue),
        (regs::EVENTQ_BASE, Role::EventQueue),
    ] {
        assert_eq!(f.read64(at) & ADDRESS, table_pa(role), "{role:?}");
    }
    assert_eq!(
        f.read32(regs::STRTAB_BASE_CFG),
        u32::from(tables.stream_bits())
    );
    // More commands than the queue has entries, in batches, so its
    // positions wrap.
    for _ in 0..2 * COMMANDS.entries() / 3 {
        assert!(run_for_tests(&[
            Command::cfgi_ste(0),
            Command::tlbi_asid(0)
        ]));
    }
    // Every stream still aborts: no entry of the stream table is valid.
    let (_, bits) = tables.sizes()[0];
    let va = DirectMem.va(table_pa(Role::StreamTable)) as *const u64;
    for i in 0..(1usize << bits) / 8 {
        // SAFETY: a word of the stream table, RAM in the direct map.
        let w = unsafe { core::ptr::read_volatile(va.add(i)) };
        assert_eq!(w, 0, "word {i} of the stream table");
    }
}

crate::kernel_smp_test!(smmu_sequence, {
    let Some((tables, caps, f)) = driven() else {
        return;
    };
    assert_eq!(state(), SmmuState::Off);
    let mut sc = scratch(22);
    let c = control(&mut sc);
    let piece = step_refusals(&mut sc, c, &tables, f);
    step_failures(&mut sc, c, piece, &tables, f);
    step_setup(&mut sc, c, piece, &tables);
    assert_on(&tables, &caps, f);
    step_tables_kept(&mut sc, piece, &tables);
    assert_on(&tables, &caps, f);
    step_command_error(&mut sc, c, f);
    assert_on(&tables, &caps, f);
    sc.finish();
    device_tests::steps(f);
});

/// Refusals, which change nothing: the wrong kinds, device memory, and a
/// piece too small, with the size the tables need. Then a setup stopped at
/// a preemption point, which has made no table; and one made again after
/// the piece was used for something else, refused before it makes any.
/// Returns the SMMU's piece.
fn step_refusals(sc: &mut Scratch, c: SlotRef, t: &Tables, f: Mmio) -> SlotRef {
    let need = t.need_bits(|_| false);
    // QEMU: 2^16 streams' 4 MiB and two pages (K85).
    assert_eq!((t.stream_bits(), need), (16, 23));
    let small = sc.make(ObjectType::Untyped(need - 3));
    let (ec, _) = ec_obj(sc);
    let empty = sc.take();
    let refused = |status, bits| Err((status, bits));
    assert_eq!(run(empty, small), refused(Status::InvalidCapability, 0));
    assert_eq!(run(c, empty), refused(Status::InvalidCapability, 0));
    assert_eq!(run(ec, small), refused(Status::WrongKind, 0));
    assert_eq!(
        run(cboot::root_slot(cboot::IRQ_CONTROL), small),
        refused(Status::WrongKind, 0)
    );
    assert_eq!(run(c, ec), refused(Status::WrongKind, 0));
    assert_eq!(run(c, c), refused(Status::WrongKind, 0));
    let dev = free_piece(true, 12);
    assert_eq!(run(c, dev), refused(Status::InvalidArgument, 0));
    assert_eq!(run(c, small), refused(Status::InvalidArgument, need));
    syscall_tests::setup_refused(sc, small, need);
    // No device is made for a stream until the SMMU is set up.
    let r = device::make_device(c, 8, small, 15, empty, &mut cap::budget());
    assert_eq!(r, Ok(Err(Status::Unavailable)));
    assert_eq!(watermark(small), 0);
    // The SMMU's piece, dirtied: the first retype must zero it, since a
    // stream table that isn't zero lets devices through.
    let piece = free_piece(false, need);
    let probe = sc.make_from(piece, ObjectType::Untyped(need - 1));
    let Some((pa, size)) = cap::cap(probe).object() else {
        panic!("no probe");
    };
    // SAFETY: untyped memory only this test holds, RAM in the direct map.
    unsafe { core::ptr::write_bytes(DirectMem.va(pa) as *mut u8, 0xff, size as usize) };
    cap::delete(probe);
    assert!(watermark(piece) > 0 && !mdb::has_children(&DirectSlots, piece));
    assert!(
        setup(c, piece, &mut Budget::new(Always)).is_err(),
        "the setup of a dirtied piece didn't stop at its reset"
    );
    audit();
    assert_eq!(state(), SmmuState::Off);
    assert!(none_made(t));
    // Retypes before the restart take all of the piece but 2^(need - 1)
    // bytes: the stream table alone would fit above them.
    let Cap::Untyped { bits, .. } = cap::cap(piece) else {
        panic!("no piece");
    };
    let mut taken = [SlotRef(0); 24];
    for (at, b) in taken.iter_mut().zip((need - 1..bits).rev()) {
        *at = sc.make_from(piece, ObjectType::Untyped(b));
    }
    assert_eq!(run(c, piece), refused(Status::InvalidArgument, need));
    assert!(none_made(t), "a refused setup made a table");
    for s in taken.into_iter().filter(|s| s.0 != 0) {
        cap::delete(s);
    }
    assert_eq!(state(), SmmuState::Off);
    assert_off(f);
    piece
}

/// A setup whose n-th wait fails, for every n (K87): "unavailable", with
/// the SMMU off and every stream aborting, its tables kept, and every later
/// setup refused.
fn step_failures(sc: &mut Scratch, c: SlotRef, piece: SlotRef, t: &Tables, f: Mmio) {
    let logs = failures_logged();
    let mut waits = 0;
    loop {
        FAIL_AT.set(waits + 1);
        let r = run(c, piece);
        if FAIL_AT.armed() {
            // The setup has no such wait, so it succeeded.
            FAIL_AT.set(0);
            assert_eq!(r, Ok(()));
            break;
        }
        waits += 1;
        assert!(waits <= 16, "the setup never ends its waits");
        assert_eq!(r, Err((Status::Unavailable, 0)), "wait {waits}");
        assert_eq!(state(), SmmuState::Failed);
        assert_off(f);
        audit();
        assert_eq!(watermark(piece), t.total(), "wait {waits}");
        assert!(t.sizes().iter().all(|&(r, _)| made(r)));
        let small = sc.make(ObjectType::Untyped(12));
        assert_eq!(run(c, small), Err((Status::Unavailable, 0)));
        cap::delete(small);
        reset_for_tests();
        assert_eq!(state(), SmmuState::Off);
    }
    // CR0's four writes and the invalidations.
    assert_eq!(waits, 5);
    assert_eq!(failures_logged(), logs + waits);
    reset_for_tests();
    assert_off(f);
}

/// How many log records say that a setup failed.
fn failures_logged() -> u32 {
    let mut n = 0;
    crate::log::for_each(|r| {
        if r.tag == "smmu" && r.text.contains("failed at its setup") {
            n += 1;
        }
    });
    n
}

/// A setup that finds its tables made, so the piece it is given is used for
/// nothing; and the setups after it, refused "busy". The tables are the
/// piece's children, in slots no lookup reaches, which can't be copied.
fn step_setup(sc: &mut Scratch, c: SlotRef, piece: SlotRef, t: &Tables) {
    let small = sc.make(ObjectType::Untyped(12));
    assert_eq!(run(c, small), Ok(()));
    assert_eq!(watermark(small), 0);
    for ut in [small, piece] {
        assert_eq!(run(c, ut), Err((Status::Busy, 0)));
    }
    cap::delete(small);
    let to = sc.take();
    for (role, bits) in t.sizes() {
        let s = slot_for_tests(role);
        let Cap::SmmuTable {
            bits: b, role: r, ..
        } = cap::cap(s)
        else {
            panic!("the {role:?} isn't in its slot");
        };
        assert_eq!((b, r), (bits, role_of(role)));
        assert_eq!(cap::identify(s).0, Kind::Null);
        assert_eq!(cap::copy(s, to), Err(Error::NotDerivable));
    }
    assert_eq!(watermark(piece), t.total());
}

/// Revoking the piece deletes what else was made from it, keeps the SMMU's
/// tables, and never resets the memory under them (K85).
fn step_tables_kept(sc: &mut Scratch, piece: SlotRef, t: &Tables) {
    let ep = sc.make_from(piece, ObjectType::Endpoint);
    let cn = sc.make_from(piece, ObjectType::CNode(2));
    let mark = watermark(piece);
    cap::revoke(piece);
    audit();
    assert!(cap::cap(ep).is_null() && cap::cap(cn).is_null());
    assert_eq!(mdb::kept_children(&DirectSlots, piece), 3);
    assert!(t.sizes().iter().all(|&(r, _)| made(r)));
    assert_eq!(watermark(piece), mark);
    assert_eq!(cap::reset(piece), Err(Error::InUse));
    let again = sc.make_from(piece, ObjectType::Endpoint);
    let Some((at, _)) = cap::cap(again).object() else {
        panic!("no endpoint");
    };
    assert!(at >= table_pa(Role::StreamTable) + t.total());
    cap::delete(again);
}

/// A command the architecture doesn't have stops the queue, and the wait
/// finds it at once (IHI 0070 H.a, 7.1). A setup after it acknowledges the
/// error, and works.
fn step_command_error(sc: &mut Scratch, c: SlotRef, f: Mmio) {
    assert!(!run_for_tests(&[Command([0xff, 0])]));
    assert_eq!(state(), SmmuState::Failed);
    assert_off(f);
    let error = regs::gerror_active(f.read32(regs::GERROR), f.read32(regs::GERRORN));
    assert_eq!(error, regs::GERROR_CMDQ);
    reset_for_tests();
    let small = sc.make(ObjectType::Untyped(12));
    assert_eq!(run(c, small), Ok(()));
    cap::delete(small);
}
