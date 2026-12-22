// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Golden words for the stream table entry, the context descriptor, the
//! commands and the register values, each worked out by hand from the field
//! positions in Arm IHI 0070 H.a, chapters 4 to 6.

use aspis_ksmmu::caps::Caps;
use aspis_ksmmu::cd::Context;
use aspis_ksmmu::cmd::{Command, op};
use aspis_ksmmu::{regs, ste};

const CAPS: Caps = Caps {
    oas_bits: 44,
    sid_bits: 16,
    stall_configurable: false,
    ats: false,
    btm: false,
    range_invalidation: true,
};

#[test]
fn stream_entry_words() {
    // Word 0: V 1, Config 0b101 in 3:1, so 0b1011, and the pointer.
    // Word 1: S1CIR 01 in 3:2 is 0x4, S1COR 01 in 5:4 is 0x10, S1CSH 11 in
    // 7:6 is 0xc0; SHCFG 01 in 109:108, so 45:44 of the word.
    let e = ste::translate(0x4123_4540, &CAPS).unwrap();
    assert_eq!(e, [0x4123_454b, 0x0000_1000_0000_00d4, 0, 0, 0, 0, 0, 0]);
    // S1STALLD, bit 91, is bit 27 of word 1, where stalling is
    // configurable, and only there.
    let caps = Caps {
        stall_configurable: true,
        ..CAPS
    };
    let e = ste::translate(0x4123_4540, &caps).unwrap();
    assert_eq!(e, [0x4123_454b, 0x0000_1000_0800_00d4, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn stream_entry_refuses_a_bad_pointer() {
    for low in 1..64 {
        assert_eq!(
            ste::translate(0x4123_4540 + low, &CAPS).is_some(),
            low == 64
        );
    }
    assert!(ste::translate((1 << 48) - 64, &CAPS).is_some());
    assert!(ste::translate(1 << 48, &CAPS).is_none());
    assert!(ste::translate(1 << 63, &CAPS).is_none());
}

#[test]
fn a_live_entry_gives_its_descriptor_back() {
    let cd = 0x0000_8123_4567_89c0;
    let e = ste::translate(cd, &CAPS).unwrap();
    assert_eq!(ste::context(e[0]), Some(cd));
    // Entries that don't translate name none: zero, the silent abort, a
    // cleared V, and every other Config.
    assert_eq!(ste::ABORT0, 1);
    assert_eq!(ste::context(0), None);
    assert_eq!(ste::context(ste::ABORT0), None);
    assert_eq!(ste::context(e[0] & !1), None);
    for config in 0..8 {
        let w = e[0] & !0b1110 | config << 1;
        assert_eq!(ste::context(w).is_some(), config == 0b101, "{config}");
    }
}

#[test]
fn context_descriptor_words() {
    // Word 0's low half: T0SZ 16; TG0 0; IR0 01 in 9:8 and OR0 01 in 11:10
    // are 0x500; SH0 11 in 13:12 is 0x3000; EPD1 30 and V 31 are
    // 0xc000_0000. Its high half: IPS 0b100 (44 bits) in 34:32 is 0x4; AA64
    // 41 is 0x200; R 45, A 46 and ASET 47 are 0xe000; the ASID is on top.
    // TTB0 starts at bit 68, holding address bits from 4, so word 1 is the
    // address itself. MAIR0 and MAIR1 are bits 255:192, word 3.
    let cd = Context {
        table: 0x4567_8000,
        asid: 0x0108,
        mair: 0x0000_00ff_4404_bbaa,
        pa_bits: 44,
    };
    assert_eq!(
        cd.encode(),
        Some([
            0x0108_e204_c000_3510,
            0x4567_8000,
            0,
            0x0000_00ff_4404_bbaa,
            0,
            0,
            0,
            0
        ])
    );
}

#[test]
fn context_descriptor_address_sizes() {
    let cd = |table, pa_bits| {
        Context {
            table,
            asid: 0,
            mair: 0,
            pa_bits,
        }
        .encode()
    };
    // IPS, bits 34:32: 32, 36, 40, 42, 44 and 48 bits.
    for (code, bits) in [32, 36, 40, 42, 44, 48].into_iter().enumerate() {
        assert_eq!(cd(0x1000, bits).unwrap()[0] >> 32 & 7, code as u64);
        // The table must lie in that size.
        assert!(cd((1 << bits) - 0x1000, bits).is_some());
        assert!(cd(1 << bits, bits).is_none());
    }
    // Between two sizes the smaller is named, never a larger one.
    assert_eq!(cd(0x1000, 47).unwrap()[0] >> 32 & 7, 0b100);
    // Never more than the tables' 48 bits, whatever is asked, and nothing
    // below 32.
    assert_eq!(cd(0x1000, 56).unwrap()[0] >> 32 & 7, 0b101);
    assert!(cd(1 << 48, 56).is_none());
    assert!(cd(0x1000, 31).is_none());
    assert!(cd(0x1000, 0).is_none());
    assert!(cd(0x1000, u32::MAX).is_some());
    // The level 0 table is a page.
    assert!(cd(0x1800, 48).is_none());
}

#[test]
fn command_words() {
    // CMD_CFGI_STE: StreamID 63:32, SSec 10 clear, Leaf 64.
    assert_eq!(Command::cfgi_ste(0x0008).0, [0x0000_0008_0000_0003, 1]);
    assert_eq!(Command::cfgi_ste(u32::MAX).0, [0xffff_ffff_0000_0003, 1]);
    // CMD_CFGI_ALL: Range 68:64 is 31.
    assert_eq!(Command::cfgi_all().0, [0x04, 0x1f]);
    // CMD_TLBI_NH_ASID: ASID 63:48, VMID 47:32 zero.
    assert_eq!(Command::tlbi_asid(0xabcd).0, [0xabcd_0000_0000_0011, 0]);
    // CMD_TLBI_NH_VA: Address 127:76, Leaf 64; TTL, TG, NUM and SCALE zero,
    // so it names one page of any granule.
    assert_eq!(
        Command::tlbi_page(0x0108, 0x1234_5678_9abc).0,
        [0x0108_0000_0000_0012, 0x0000_1234_5678_9001]
    );
    assert_eq!(Command::tlbi_all().0, [0x30, 0]);
    // CMD_SYNC: CS 13:12 is 0b00, no signal.
    assert_eq!(Command::sync().0, [0x46, 0]);
    for (c, o) in [
        (Command::cfgi_ste(1), op::CFGI_STE),
        (Command::cfgi_all(), op::CFGI_ALL),
        (Command::tlbi_asid(1), op::TLBI_NH_ASID),
        (Command::tlbi_page(1, 0), op::TLBI_NH_VA),
        (Command::tlbi_all(), op::TLBI_NSNH_ALL),
        (Command::sync(), op::SYNC),
    ] {
        assert_eq!(c.op(), o);
    }
}

#[test]
fn register_values() {
    // TABLE_SH 11 in 11:10, TABLE_OC 01 in 9:8, TABLE_IC 01 in 7:6,
    // QUEUE_SH 11 in 5:4, QUEUE_OC 01 in 3:2, QUEUE_IC 01 in 1:0:
    // 0b1101_0111_0101.
    assert_eq!(regs::CR1_VALUE, 0xd75);
    // SMMUEN 0, EVENTQEN 2, CMDQEN 3, ATSCHK 4.
    assert_eq!(
        [
            regs::CR0_SMMUEN,
            regs::CR0_EVENTQEN,
            regs::CR0_CMDQEN,
            regs::CR0_ATSCHK
        ],
        [0x1, 0x4, 0x8, 0x10]
    );
    // STRTAB_BASE: RA 62, ADDR 55:6. STRTAB_BASE_CFG: LOG2SIZE 5:0.
    assert_eq!(
        regs::strtab_base(0x4040_0000, 16),
        Some(0x4000_0000_4040_0000)
    );
    assert_eq!(regs::strtab_base_cfg(16), 0x10);
    // Aligned to the table's 2^22 octets, not only to a page.
    assert_eq!(regs::strtab_base(0x4020_0000, 16), None);
    assert!(regs::strtab_base(0x4020_0000, 15).is_some());
    assert_eq!(regs::strtab_base(1 << 48, 6), None);
    assert_eq!(regs::strtab_base(0, 17), None);
    assert_eq!(regs::strtab_base(0, 255), None);
    // The event queue's positions are in page 1.
    assert_eq!([regs::EVENTQ_PROD, regs::EVENTQ_CONS], [0x1_00a8, 0x1_00ac]);
}

#[test]
fn global_bypass_aborts() {
    // QEMU's reset value: SHCFG 0b01 in 13:12, and no abort.
    let reset = 0x0000_1000;
    assert!(!regs::gbpa_aborts(reset));
    let w = regs::gbpa_abort(reset);
    assert_eq!(w, 0x8010_1000);
    // Not in force until the SMMU clears Update.
    assert!(!regs::gbpa_aborts(w));
    assert!(regs::gbpa_aborts(w & !regs::GBPA_UPDATE));
}

#[test]
fn global_errors_are_where_the_two_registers_differ() {
    assert_eq!(regs::gerror_active(0x101, 0x101), 0);
    assert_eq!(regs::gerror_active(0x104, 0x100), regs::GERROR_EVENTQ_ABORT);
    // Bit 1 and the high half are reserved.
    assert_eq!(regs::gerror_active(0xffff_0002, 0), 0);
    // Acknowledging makes the bits equal, whichever way they differ, and
    // leaves an active error that wasn't asked for.
    for (gerror, gerrorn) in [(0x5, 0x0), (0x0, 0x5), (0x4, 0x1)] {
        let n = regs::gerrorn_acknowledge(gerror, gerrorn, regs::GERROR_EVENTQ_ABORT);
        assert_eq!(regs::gerror_active(gerror, n), regs::GERROR_CMDQ);
    }
    // One that isn't active is never made so.
    assert_eq!(regs::gerrorn_acknowledge(0x4, 0x4, u32::MAX), 0x4);
}
