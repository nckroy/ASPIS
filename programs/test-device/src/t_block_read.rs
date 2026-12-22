// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of the boot disk's driver, whose grant has the reading group
//! alone. It reads the disk's first sector. **It has no code that writes:**
//! nothing in a test writes to the boot disk, not even to see it refused.

use aspis_driver::{Process, say, stay};
use aspis_session::Binder;

use crate::disk::{Disk, until};

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut b = Binder::new(p.caller, p.named("block"));
    let groups = ["read".into()];
    let mut disk = until("the driver", || Disk::bind(&mut b, Some(&groups)));
    disk.open(p);
    if let Err(e) = disk.read(0, 1, 512) {
        panic!("the first sector: {e:?}");
    }
    let sector = disk.sector(512);
    // The EFI system partition, or a table with one in it: both end so, and
    // the sector before it in the buffer is still empty.
    assert_eq!(sector[510..], [0x55, 0xaa], "the boot disk's first sector");
    assert!(disk.sector(0).iter().all(|&o| o == 0));
    let named = match disk.serial() {
        Some(_) => "a serial number",
        None => "no serial number",
    };
    let sectors = disk.sectors;
    say!(
        p,
        "the boot disk has {sectors} sectors, {named}, and a boot sector"
    );
    stay()
}
