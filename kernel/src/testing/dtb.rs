// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A flattened device tree built in place, for the in-QEMU tests that read
//! a tree other than the boot's (C13b): host bridges ([`crate::irq`]'s MSI
//! tests), the kernel's own devices (`mm::devices`) and the UART the kernel
//! drives (`uart::node`).

/// A flattened device tree, built in place: version 17, with an empty
/// memory reservation block.
pub struct Dtb {
    structs: [u8; 1536],
    s: usize,
    strings: [u8; 256],
    t: usize,
    out: [u8; 2048],
}

impl Dtb {
    pub fn new() -> Dtb {
        Dtb {
            structs: [0; 1536],
            s: 0,
            strings: [0; 256],
            t: 0,
            out: [0; 2048],
        }
    }

    pub fn word(&mut self, w: u32) {
        self.bytes(&w.to_be_bytes());
    }

    /// Appends `b` to the structure block, padded to 4 bytes.
    pub fn bytes(&mut self, b: &[u8]) {
        self.structs[self.s..self.s + b.len()].copy_from_slice(b);
        self.s = (self.s + b.len()).next_multiple_of(4);
    }

    /// FDT_BEGIN_NODE, with its name.
    pub fn begin(&mut self, name: &str) {
        self.word(1);
        self.structs[self.s..self.s + name.len()].copy_from_slice(name.as_bytes());
        // The name's terminating NUL is a zero the buffer already holds.
        self.s = (self.s + name.len() + 1).next_multiple_of(4);
    }

    /// FDT_END_NODE.
    pub fn end(&mut self) {
        self.word(2);
    }

    /// FDT_PROP, its name added to the strings block.
    pub fn prop(&mut self, name: &str, value: &[u8]) {
        let off = self.t;
        self.strings[off..off + name.len()].copy_from_slice(name.as_bytes());
        self.t += name.len() + 1;
        self.word(3);
        self.word(value.len() as u32);
        self.word(off as u32);
        self.bytes(value);
    }

    pub fn cells(&mut self, name: &str, cells: &[u32]) {
        let mut v = [0u8; 64];
        for (k, c) in cells.iter().enumerate() {
            v[4 * k..4 * k + 4].copy_from_slice(&c.to_be_bytes());
        }
        self.prop(name, &v[..4 * cells.len()]);
    }

    /// Ends the tree and lays the blob out: header, memory reservations,
    /// structure block, strings.
    pub fn finish(&mut self) -> &[u8] {
        self.word(9);
        let (rsv, st) = (40, 56);
        let strs = st + self.s;
        let total = strs + self.t;
        let header = [
            0xd00d_feed,
            total as u32,
            st as u32,
            strs as u32,
            rsv,
            17,
            16,
            0,
            self.t as u32,
            self.s as u32,
        ];
        for (k, w) in header.iter().enumerate() {
            self.out[4 * k..4 * k + 4].copy_from_slice(&w.to_be_bytes());
        }
        self.out[st..strs].copy_from_slice(&self.structs[..self.s]);
        self.out[strs..total].copy_from_slice(&self.strings[..self.t]);
        &self.out[..total]
    }
}
