// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The EFI system partition image, with mtools (ADR 0035, rule 6).
//!
//! Two layouts:
//!
//! - **GRUB**, as ADR 0035 rule 6 lays it out: GRUB at
//!   `/EFI/BOOT/BOOTAA64.EFI`, its menu at `/aspis/grub.cfg`, and slot `a`
//!   at `/aspis/a/`. Slot `b` stays empty until updates exist (C79).
//! - **Direct**, for booting `aspis.efi` from the firmware without GRUB:
//!   `aspis.efi` as `/EFI/BOOT/BOOTAA64.EFI`, with `initfs.img` beside it,
//!   where the stub looks for it (ADR 0041, rule 6).
//!
//! The same files give the same octets only with [`Fixed`], which the disk
//! image takes (the `image` module). Without it, the volume's serial number
//! and the files' times are as mtools picks them.

use crate::{fail, run_cmd};
use std::{fs, path::Path, process::Command};

const SIZE: u64 = 64 << 20;

/// How the ESP boots `aspis.efi`.
#[derive(Clone, Default, Debug)]
pub struct Boot {
    /// From the firmware, without GRUB.
    pub direct: bool,
    /// The kernel's arguments, through GRUB.
    pub args: String,
    /// The video mode that GRUB sets, such as `1024x768`.
    pub resolution: Option<String>,
}

impl Boot {
    /// Refuses what only GRUB can do.
    pub fn check(&self) -> Result<(), String> {
        if self.direct && !self.args.is_empty() {
            return Err("--direct boots without GRUB, so it can't pass --args".into());
        }
        if self.direct && self.resolution.is_some() {
            return Err("--direct boots without GRUB, so it can't set --resolution".into());
        }
        Ok(())
    }
}

/// Checks `--resolution`'s value.
pub fn resolution(value: &str) -> Result<String, String> {
    let ok = value.split_once('x').is_some_and(|(w, h)| {
        w.parse::<u32>().is_ok_and(|w| w > 0) && h.parse::<u32>().is_ok_and(|h| h > 0)
    });
    if !ok {
        return Err(format!(
            "bad --resolution {value}; use <width>x<height>, such as 1024x768"
        ));
    }
    Ok(value.into())
}

/// What makes an ESP reproducible (ADR 0038, rule 1).
pub struct Fixed {
    /// Every file's time, in seconds since 1970.
    pub epoch: String,
    /// The ESP's first sector on its disk, which its boot sector says.
    pub first: u64,
}

/// The FAT volume's serial number, with [`Fixed`]: the ESP's GUID's first
/// field.
const SERIAL: &str = "3c643cf3";

/// An ESP being made.
struct Esp<'a> {
    img: &'a Path,
    fixed: Option<&'a Fixed>,
}

impl Esp<'_> {
    fn mtools(&self, tool: &str) -> Command {
        let mut c = Command::new(tool);
        c.env("MTOOLS_SKIP_CHECK", "1").arg("-i").arg(self.img);
        if let Some(f) = self.fixed {
            // mtools takes this for the time now, and writes local time.
            c.env("SOURCE_DATE_EPOCH", &f.epoch).env("TZ", "UTC0");
        }
        c
    }

    fn mkdirs(&self, dirs: &[&str]) {
        for d in dirs {
            run_cmd(self.mtools("mmd").arg(format!("::{d}")));
        }
    }

    fn copy(&self, from: &Path, to: &str) {
        run_cmd(self.mtools("mcopy").arg(from).arg(format!("::{to}")));
    }

    fn blank(&self) {
        let img = self.img;
        let _ = fs::remove_file(img);
        let f = fs::File::create(img).unwrap_or_else(|e| fail(format!("{}: {e}", img.display())));
        f.set_len(SIZE).unwrap();
        let mut c = self.mtools("mformat");
        c.args(["-F", "-v", "ASPIS"]);
        if let Some(f) = self.fixed {
            c.args(["-N", SERIAL, "-H", &f.first.to_string()]);
        }
        run_cmd(c.arg("::"));
    }
}

/// Writes the ESP that boots the images in `images`.
pub fn write(img: &Path, images: &Path, boot: &Boot, fixed: Option<&Fixed>) {
    boot.check().unwrap_or_else(|e| fail(e));
    let esp = Esp { img, fixed };
    if boot.direct {
        direct(&esp, images);
    } else {
        grub(&esp, images, &crate::grub(), boot);
    }
}

/// The ESP with GRUB and slot `a`, booting with `boot`'s arguments. With a
/// resolution, GRUB sets that video mode through gfxterm before it boots,
/// and the stub keeps it (ADR 0009: the resolution is whatever was set
/// before the kernel).
fn grub(esp: &Esp<'_>, images: &Path, grub: &Path, boot: &Boot) {
    esp.blank();
    esp.mkdirs(&["/EFI", "/EFI/BOOT", "/aspis", "/aspis/a", "/aspis/b"]);
    esp.copy(grub, "/EFI/BOOT/BOOTAA64.EFI");
    let cfg = images.join("grub.cfg");
    // gfxterm stays the terminal through the boot, or GRUB would put the
    // firmware's mode back. Its own lines then show only on the screen.
    let video = boot.resolution.as_ref().map_or(String::new(), |r| {
        format!("set gfxmode={r}\nset gfxpayload=keep\nterminal_output gfxterm\n")
    });
    let args = &boot.args;
    fs::write(
        &cfg,
        format!(
            "set timeout=0\nset default=0\n{video}\nmenuentry \"ASPIS\" {{\n    linux  /aspis/a/aspis.efi {args}\n    initrd /aspis/a/initfs.img\n}}\n"
        ),
    )
    .unwrap();
    esp.copy(&cfg, "/aspis/grub.cfg");
    esp.copy(&images.join("aspis.efi"), "/aspis/a/aspis.efi");
    esp.copy(&images.join("initfs.img"), "/aspis/a/initfs.img");
}

/// The ESP for booting `aspis.efi` straight from the firmware.
fn direct(esp: &Esp<'_>, images: &Path) {
    esp.blank();
    esp.mkdirs(&["/EFI", "/EFI/BOOT"]);
    esp.copy(&images.join("aspis.efi"), "/EFI/BOOT/BOOTAA64.EFI");
    esp.copy(&images.join("initfs.img"), "/EFI/BOOT/initfs.img");
}
