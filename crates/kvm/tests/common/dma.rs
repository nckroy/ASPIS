// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The model's devices (C20a): each reaches memory through its device
//! object's tables and a TLB of its own, which only `dma_invalidate` for its
//! ASID and its stream's stop clear. A device may access whatever its
//! tables or its TLB let it at any moment, so the checks here look at all
//! of that after every step, rather than at what some access happened to
//! touch.

use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::{Budget, Never, Pending, Preempted};
use kmem::desc::Half;
use kmem::table::{Tables, Walk};
use kvm::dma::{self, Dev, MapArgs, Reach};
use kvm::index::Entry;
use kvm::{Obj, PAGE_SIZE, Status, object};

use super::Sys;

/// Where RAM lies on the model's PCI bus: a frame at `pa` is at
/// `pa + BUS_OFFSET`.
pub const BUS_OFFSET: u64 = 0x80_0000_0000;

/// The bus address of `len` octets at `pa`.
pub fn bus(pa: u64, len: u64) -> Option<u64> {
    pa.checked_add(len).map(|_| pa + BUS_OFFSET)
}

/// The access words of a device that reads, and of one that writes too.
pub const READ: u64 = 1;
pub const WRITE: u64 = 3;

impl Sys {
    /// A device of `2^bits` octets for `requester`, translated as `stream`
    /// or not, and its capability.
    pub fn dma_device(&self, bits: u8, requester: u32, stream: Option<u16>) -> (SlotRef, Dev) {
        assert!(dma::bits_fit(bits, stream.is_some()));
        let d = Dev(self.alloc(1 << bits, 1 << bits));
        dma::create(&mut self.clone(), d, bits, requester, stream);
        self.log(|l| {
            assert!(
                !l.dma_tlb.keys().any(|&(a, _)| Some(a) == stream),
                "a new device's stream still caches translations"
            );
            l.devices.push(d)
        });
        (self.root_cap(Cap::Device { ptr: d.0, bits }), d)
    }

    fn header(&self, d: Dev) -> dma::Header {
        dma::header(self, d).expect("a device object")
    }

    /// The frame the device's tables give for the I/O page of `io`, and
    /// whether it may be written.
    pub fn dma_entry(&self, d: Dev, io: u64) -> Option<(u64, bool)> {
        match Tables::new(self, d.root(), Half::User).walk(io) {
            Walk::Leaf { leaf, .. } => Some((leaf.pa, leaf.el0_write)),
            Walk::Invalid { .. } => None,
        }
    }

    /// The device accesses `io`: the frame it reaches, or `None` for a
    /// fault. A translation it caches is used before the tables, and one it
    /// walks is cached.
    pub fn dma_access(&self, d: Dev, io: u64, write: bool) -> Option<u64> {
        let h = self.header(d);
        let asid = h.stream.expect("only a translated device is modeled");
        if h.stopped {
            return None;
        }
        let page = io & !(PAGE_SIZE - 1);
        let cached = self.log(|l| l.dma_tlb.get(&(asid, page)).copied());
        let (pa, may_write) = cached.or_else(|| {
            let e = self.dma_entry(d, page)?;
            self.log(|l| l.dma_tlb.insert((asid, page), e));
            Some(e)
        })?;
        (may_write || !write).then_some(pa)
    }

    /// The device touches every page its tables map, so its TLB holds them
    /// all.
    pub fn dma_touch_all(&self, d: Dev) {
        let mut all = vec![];
        Tables::new(self, d.root(), Half::User).for_each_leaf(&mut |io, _| all.push(io));
        for io in all {
            self.dma_access(d, io, false);
        }
    }

    /// [`kvm::store::VmStore::dma_invalidate`]: the entries must be clear
    /// already, and the pages still pinned.
    pub fn invalidate_device(&self, asid: u16, addresses: &[u64]) {
        assert!(
            (1..=dma::UNBIND_PAGES as usize).contains(&addresses.len()),
            "{} addresses invalidated at once",
            addresses.len()
        );
        let d = self
            .log(|l| l.devices.clone())
            .into_iter()
            .find(|&d| {
                let h = self.header(d);
                h.stream == Some(asid) && !h.stopped
            })
            .expect("commands for a stream that no device has, or a stopped one");
        for &io in addresses {
            assert_eq!(self.dma_entry(d, io), None, "{io:#x} invalidated first");
            let (o, page) = self.dma_page(d, io).expect("an address of no mapping");
            assert!(
                self.pins(o, page) > 0,
                "{io:#x} is unpinned before its invalidation"
            );
        }
        self.log(|l| {
            l.dma_tlb
                .retain(|&(a, io), _| a != asid || !addresses.contains(&io))
        });
    }

    /// The object and page that the device's mapping of `io` names.
    fn dma_page(&self, d: Dev, io: u64) -> Option<(Obj, u64)> {
        (1..kcap::cap::DEVICE_SLOTS).find_map(|k| {
            let r = dma::read(self, d, k);
            match self.cap(d.slot(k)) {
                Cap::MemoryObject { ptr, .. } if r.io <= io && io < r.end() => {
                    Some((Obj(ptr), r.offset + (io - r.io) / PAGE_SIZE))
                }
                _ => None,
            }
        })
    }

    /// The pins of page `page` of `o`.
    pub fn pins(&self, o: Obj, page: u64) -> u8 {
        match kvm::index::lookup(self, &object::index_root(self, o), page) {
            Entry::Resident { pins, .. } => pins,
            _ => 0,
        }
    }

    /// The device's stream stops, as the kernel's zombify hook stops it.
    pub fn stop_device(&self, d: Dev) {
        let h = self.header(d);
        assert!(!h.stopped, "a device stopped twice");
        dma::set_stopped(&mut self.clone(), d);
        if let Some(asid) = h.stream {
            self.log(|l| l.dma_tlb.retain(|&(a, _), _| a != asid));
        }
    }

    /// The device object is finished: its slots are empty, and it is
    /// checked no more.
    pub fn finish_device(&self, d: Dev) {
        assert!(self.header(d).stopped, "a device finished while it runs");
        for k in 0..kcap::cap::DEVICE_SLOTS {
            assert!(kcap::slot::is_empty(self, d.slot(k)), "slot {k}");
        }
        self.log(|l| l.devices.retain(|&x| x != d));
    }

    /// Fails if a device that runs reaches the page at `pa`, which goes
    /// back to its job.
    pub fn no_device_reaches(&self, pa: u64) {
        self.log(|l| {
            assert!(
                l.dma_tlb.values().all(|&(f, _)| f != pa),
                "page {pa:#x} goes back while a device's TLB reaches it"
            )
        });
        for d in self.log(|l| l.devices.clone()) {
            let h = self.header(d);
            if h.stream.is_none() || h.stopped {
                continue;
            }
            Tables::new(self, d.root(), Half::User).for_each_leaf(&mut |io, l| {
                assert_ne!(l.pa, pa, "page {pa:#x} goes back, mapped at {io:#x}")
            });
        }
    }

    /// Checks every device ([`kvm::check::device`]): what its tables map is
    /// pinned and its mappings', and its TLB holds nothing they don't
    /// allow. Then that each object's pins are the devices', as no test
    /// here registers an IPC buffer too.
    pub fn check_devices(&self, objects: &[Obj]) {
        let devices = self.log(|l| l.devices.clone());
        for &d in &devices {
            kvm::check::device(self, d).unwrap_or_else(|e| panic!("device {:#x}: {e:?}", d.0));
        }
        for ((asid, io), c) in self.log(|l| l.dma_tlb.clone()) {
            let d = devices
                .iter()
                .copied()
                .find(|&d| {
                    let h = self.header(d);
                    h.stream == Some(asid) && !h.stopped
                })
                .expect("a stopped stream still caches translations");
            let now = self.dma_entry(d, io);
            assert_eq!(
                now,
                Some(c),
                "the device's TLB holds {io:#x}, a missing invalidation"
            );
        }
        for &o in objects {
            let Some(r) = object::read(self, o) else {
                continue;
            };
            let sum: u64 = devices.iter().map(|&d| dma::pins_on(self, d, o)).sum();
            assert_eq!(r.pinned, sum, "the pins of object {:#x}", o.0);
        }
    }

    /// One call of [`dma::map`] under `budget`.
    pub fn dma_map_once<P: Pending>(
        &self,
        d: Dev,
        mo: SlotRef,
        a: &MapArgs,
        budget: &mut Budget<P>,
    ) -> Result<Result<Reach, Status>, Preempted> {
        dma::map(&mut self.clone(), d, mo, a, &bus, budget)
    }

    /// Maps to the end: `pages` pages of `mo` from `offset`, at `io`.
    pub fn dma_map(
        &self,
        d: Dev,
        mo: SlotRef,
        io: u64,
        offset: u64,
        pages: u64,
        access: u64,
    ) -> Result<Reach, Status> {
        let a = MapArgs {
            io,
            offset,
            pages,
            access,
        };
        self.dma_map_once(d, mo, &a, &mut Budget::new(Never))
            .expect("no preemption")
    }

    /// Unmaps to the end.
    pub fn dma_unmap(&self, d: Dev, io: u64) -> Result<(), Status> {
        dma::unmap(&mut self.clone(), d, io, &mut Budget::new(Never)).expect("no preemption")
    }
}
