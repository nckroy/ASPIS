// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The device tree the loader gives the kernel: the cores, PSCI, the timer, the interrupt controller,
//! the serial port, the random number generator and the SD card, and nothing else.
//!
//! The firmware's own tree won't do yet. It has the devices under `/soc`, whose addresses a kernel must
//! translate through `ranges`, and ASPIS's stops the boot instead (`kernel/src/mm/devices.rs`). Its
//! device manager passes over them (`crates/devices/src/tree.rs`). Here they are children of `/`, at
//! the addresses the processor sees.

/// The tree doesn't fit the buffer, or its property names don't fit [`NAMES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

const GIC: u32 = 1; // the interrupt controller's phandle
const SPI: u32 = 0;
const PPI: u32 = 1;
const LEVEL_HIGH: u32 = 4;
/// A per-core interrupt's flags: level low, on all four cores.
const PPI_LOW: u32 = 0xf08;

/// The chip, as the root's `compatible` names it.
const CHIP: &[u8] = b"brcm,bcm2711\0";
/// The longest `compatible` of a root that is taken over.
pub const NAMES_MAX: usize = 64;

/// The board's names for the root's `compatible`, from the most specific to the chip's: those of the firmware's
/// tree, by which the kernel finds the board's row of timings (ADR 0051, rule 1). If they aren't a list of names
/// with the chip in it, or a longer one than [`NAMES_MAX`], the chip's alone.
pub fn board(firmware: Option<&[u8]>) -> &[u8] {
    let names = |b: &&[u8]| {
        b.len() <= NAMES_MAX
            && b.split_inclusive(|&o| o == 0).all(|n| {
                n.len() > 1
                    && n.ends_with(&[0])
                    && n[..n.len() - 1].iter().all(u8::is_ascii_graphic)
            })
            && b.split_inclusive(|&o| o == 0).any(|n| n == CHIP)
    };
    firmware.filter(names).unwrap_or(CHIP)
}

/// Writes the tree into `buf` and returns its length. `names` is [`board`]'s. It has the SD card's controller if there is a
/// `card`: the controller itself always says that there is one, and a driver that finds none would have
/// the node start again, where a machine without a disk goes on without storage. The values are those of the firmware's tree for
/// the Raspberry Pi 4 and 400 (`bcm2711-rpi-4-b.dtb`, `bcm2711-rpi-400.dtb`), with addresses
/// translated.
pub fn write(buf: &mut [u8], names: &[u8], card: bool) -> Result<usize, Full> {
    let mut t = Writer::new(buf);
    t.begin("");
    t.prop("compatible", names);
    t.strings("model", &["Raspberry Pi 4 family"]);
    t.cells("#address-cells", &[2]);
    t.cells("#size-cells", &[2]);
    t.cells("interrupt-parent", &[GIC]);

    t.begin("chosen");
    t.strings("stdout-path", &["/serial@fe201000"]);
    t.end();

    t.begin("cpus");
    t.cells("#address-cells", &[1]);
    t.cells("#size-cells", &[0]);
    for (i, name) in ["cpu@0", "cpu@1", "cpu@2", "cpu@3"].iter().enumerate() {
        t.begin(name);
        t.strings("device_type", &["cpu"]);
        t.strings("compatible", &["arm,cortex-a72"]);
        t.cells("reg", &[i as u32]);
        t.strings("enable-method", &["psci"]);
        t.end();
    }
    t.end();

    // Trusted Firmware-A's.
    t.begin("psci");
    t.strings("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
    t.strings("method", &["smc"]);
    t.end();

    // The secure physical, non-secure physical, virtual and hypervisor timers.
    t.begin("timer");
    t.strings("compatible", &["arm,armv8-timer"]);
    #[rustfmt::skip]
    t.cells("interrupts", &[
        PPI, 13, PPI_LOW,
        PPI, 14, PPI_LOW,
        PPI, 11, PPI_LOW,
        PPI, 10, PPI_LOW,
    ]);
    t.end();

    // Its distributor, CPU interface, and the two frames for virtual machines.
    t.begin("interrupt-controller@ff841000");
    t.strings("compatible", &["arm,gic-400"]);
    t.cells("#interrupt-cells", &[3]);
    t.prop("interrupt-controller", &[]);
    #[rustfmt::skip]
    t.cells("reg", &[
        0, 0xff84_1000, 0, 0x1000,
        0, 0xff84_2000, 0, 0x2000,
        0, 0xff84_4000, 0, 0x2000,
        0, 0xff84_6000, 0, 0x2000,
    ]);
    t.cells("interrupts", &[PPI, 9, 0xf04]);
    t.cells("phandle", &[GIC]);
    t.end();

    // The PL011 on GPIO 14 and 15.
    t.begin("serial@fe201000");
    t.strings("compatible", &["arm,pl011", "arm,primecell"]);
    t.cells("reg", &[0, 0xfe20_1000, 0, 0x200]);
    t.cells("interrupts", &[SPI, 121, LEVEL_HIGH]);
    t.strings("status", &["okay"]);
    t.end();

    t.begin("rng@fe104000");
    t.strings("compatible", &["brcm,bcm2711-rng200"]);
    t.cells("reg", &[0, 0xfe10_4000, 0, 0x28]);
    t.strings("status", &["okay"]);
    t.end();

    if card {
        t.begin("mmc@fe340000");
        t.strings("compatible", &["brcm,bcm2711-emmc2"]);
        t.cells("reg", &[0, 0xfe34_0000, 0, 0x100]);
        t.cells("interrupts", &[SPI, 126, LEVEL_HIGH]);
        t.strings("status", &["okay"]);
        t.end();
    }

    t.end();
    t.finish()
}

/// Room for the property names, each once.
const NAMES: usize = 256;
/// The header, then one empty entry of the memory reservations.
const HEADER: usize = 40;
const STRUCT_AT: usize = HEADER + 16;

/// Writes a flattened device tree, version 17 of the format (Devicetree Specification 0.4, chapter
/// 5). A write that doesn't fit is remembered, and [`Writer::finish`] reports it.
struct Writer<'a> {
    buf: &'a mut [u8],
    at: usize,
    names: [u8; NAMES],
    names_len: usize,
    full: bool,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        let full = buf.len() < STRUCT_AT;
        buf.fill(0);
        Self {
            buf,
            at: STRUCT_AT,
            names: [0; NAMES],
            names_len: 0,
            full,
        }
    }

    fn bytes(&mut self, b: &[u8]) {
        let end = self.at.saturating_add(b.len());
        match self.buf.get_mut(self.at..end) {
            Some(out) if !self.full => {
                out.copy_from_slice(b);
                self.at = end;
            }
            _ => self.full = true,
        }
    }

    fn word(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    /// Zeros up to the next multiple of 4.
    fn pad(&mut self) {
        self.bytes(&[0; 3][..self.at.next_multiple_of(4) - self.at]);
    }

    fn begin(&mut self, name: &str) {
        self.word(1);
        self.bytes(name.as_bytes());
        self.bytes(&[0]);
        self.pad();
    }

    fn end(&mut self) {
        self.word(2);
    }

    fn prop(&mut self, name: &str, value: &[u8]) {
        self.head(name, value.len());
        self.bytes(value);
        self.pad();
    }

    fn cells(&mut self, name: &str, value: &[u32]) {
        self.head(name, value.len() * 4);
        for v in value {
            self.word(*v);
        }
    }

    fn strings(&mut self, name: &str, value: &[&str]) {
        self.head(name, value.iter().map(|s| s.len() + 1).sum());
        for s in value {
            self.bytes(s.as_bytes());
            self.bytes(&[0]);
        }
        self.pad();
    }

    fn head(&mut self, name: &str, len: usize) {
        let name = self.name(name);
        self.word(3);
        self.word(len as u32);
        self.word(name as u32);
    }

    /// The offset of `name` among the names, where it is added if it isn't there.
    fn name(&mut self, name: &str) -> usize {
        let mut at = 0;
        for n in self.names[..self.names_len].split_inclusive(|&b| b == 0) {
            if n.strip_suffix(&[0]) == Some(name.as_bytes()) {
                return at;
            }
            at += n.len();
        }
        let end = at + name.len();
        // One more for the zero after it, which is there already.
        if end + 1 > NAMES {
            self.full = true;
            return 0;
        }
        self.names[at..end].copy_from_slice(name.as_bytes());
        self.names_len = end + 1;
        at
    }

    fn finish(mut self) -> Result<usize, Full> {
        self.word(9);
        let strings_at = self.at;
        let (names, len) = (self.names, self.names_len);
        self.bytes(&names[..len]);
        if self.full {
            return Err(Full);
        }
        let header = [
            0xd00d_feed,
            self.at as u32,
            STRUCT_AT as u32,
            strings_at as u32,
            HEADER as u32,
            17,
            16,
            0,
            len as u32,
            (strings_at - STRUCT_AT) as u32,
        ];
        for (out, v) in self.buf.as_chunks_mut::<4>().0.iter_mut().zip(header) {
            *out = v.to_be_bytes();
        }
        Ok(self.at)
    }
}
