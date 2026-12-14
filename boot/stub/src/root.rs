// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's placement (kernel specification K80; ADR 0041,
//! rule 3; ADR 0037, rule 3).
//!
//! The initial image's entry named `root-server`, of kind executable, is
//! the root server. The stub checks the entry's own digest, which in a
//! test build, where the whole image's check is waived (ADR 0040, rule 2),
//! is the only check, and plans it with `aspis-elf` under the policy every
//! spawner applies (K79). It copies and relocates the plan's span into one
//! allocation of memory type "root server image" for
//! [`ROOT_SERVER_BASE`], with `aspis_elf::place`, and makes the record the
//! kernel builds the root server from with `bootinfo::root::record_for`,
//! which the host tests cover. It adds no `unsafe` code beyond the page
//! allocation it shares with the rest of the stub.
//!
//! With no such entry, the stub writes no record and the kernel starts no
//! root server. An entry it can't load stops the boot, in both build
//! flavors.

use core::fmt::Write as _;

use bootinfo::{ROOT_SERVER_BASE, RootServerImage, root::record_for};
use initfs::{Image, Kind, ROOT_SERVER_NAME};

use crate::{MT_ROOT_IMAGE, pages};

/// The placed root server: its record, and the span to clean to the
/// point of coherency before the hand-off.
pub struct Placed {
    pub record: RootServerImage,
    pub span: &'static mut [u8],
}

/// Finds, checks and places the root server (module docs). `Ok(None)`
/// means the image has none.
pub fn place(initfs: &[u8]) -> Result<Option<Placed>, &'static str> {
    let image = Image::parse(initfs).map_err(|e| {
        say!("aspis stub: initfs.img: {e}");
        "the initial image is malformed"
    })?;
    let Some(entry) = image.entry(ROOT_SERVER_NAME) else {
        say!("aspis stub: no root server in the initial image");
        return Ok(None);
    };
    // ADR 0037, rule 3: the name is reserved for an executable.
    if entry.kind != Kind::Executable {
        return Err("root-server isn't an executable");
    }
    // ADR 0037, rule 7: an entry is checked before it is used.
    if !entry.verify() {
        return Err("root-server's digest doesn't match");
    }
    let plan = aspis_elf::plan(entry.data).map_err(|e| {
        say!("aspis stub: root-server: {e}");
        "aspis-elf refuses root-server"
    })?;
    // One base for the relocations and the record, so the kernel maps the
    // image where its pointers point.
    let base = ROOT_SERVER_BASE;
    // The record's policy (no TLS, the stack bound, the program headers
    // read-only) depends on the plan alone, so it is checked before the
    // span is allocated: a refused root server is reported as itself, not
    // as a failed allocation. Physical address 0 stands in for the span's.
    record_for(&plan, 0, base).map_err(|e| {
        say!("aspis stub: root-server: {e}");
        "the kernel can't start root-server"
    })?;
    let span_len = usize::try_from(plan.span().len()).map_err(|_| "root-server is too large")?;
    let span = pages(MT_ROOT_IMAGE, span_len, 4096).map_err(|_| {
        say!("aspis stub: root-server: can't allocate {span_len} octets in one piece");
        "out of memory for root-server"
    })?;
    aspis_elf::place(&plan, entry.data, span, base).map_err(|e| {
        say!("aspis stub: root-server: {e}");
        "couldn't place and relocate root-server"
    })?;
    let record = record_for(&plan, span.as_ptr() as u64, base).map_err(|e| {
        say!("aspis stub: root-server: {e}");
        "the kernel can't start root-server"
    })?;
    say!(
        "aspis stub: root server, {} segments, entry +{:#x}",
        record.segments().len(),
        record.entry
    );
    Ok(Some(Placed { record, span }))
}
