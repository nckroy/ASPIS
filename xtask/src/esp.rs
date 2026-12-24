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

/// Twice what the largest images of a boot take: those of the boot test's run
/// of production's own table are 67 MiB, and production's 58.
const SIZE: u64 = 128 << 20;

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

/// An ESP being made, or one on a disk.
struct Esp<'a> {
    img: &'a Path,
    /// Where it begins in that file, in octets.
    at: u64,
    fixed: Option<&'a Fixed>,
}

impl Esp<'_> {
    fn mtools(&self, tool: &str) -> Command {
        let mut c = Command::new(tool);
        let mut img = self.img.as_os_str().to_owned();
        if self.at > 0 {
            img.push(format!("@@{}", self.at));
        }
        c.env("MTOOLS_SKIP_CHECK", "1").arg("-i").arg(img);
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

    /// Copies a file, in place of one that is there.
    fn copy(&self, from: &Path, to: &str) {
        run_cmd(
            self.mtools("mcopy")
                .arg("-o")
                .arg(from)
                .arg(format!("::{to}")),
        );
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
    let esp = Esp { img, at: 0, fixed };
    if boot.direct {
        direct(&esp, images);
    } else {
        grub(&esp, images, &crate::grub(), boot);
    }
}

/// Gives the ESP that begins at octet `at` of `disk` another menu, which
/// boots what is there with `boot`'s arguments. It writes nothing outside the
/// ESP.
pub fn rewrite_menu(disk: &Path, at: u64, boot: &Boot) {
    let cfg = disk.with_extension("grub.cfg");
    fs::write(&cfg, menu(boot)).unwrap_or_else(|e| fail(format!("{}: {e}", cfg.display())));
    let esp = Esp {
        img: disk,
        at,
        fixed: None,
    };
    esp.copy(&cfg, MENU);
}

/// Reads the file `name` of slot `a` from the ESP that begins at octet `at` of
/// `disk`.
pub fn read(disk: &Path, at: u64, name: &str) -> Result<Vec<u8>, String> {
    let esp = Esp {
        img: disk,
        at,
        fixed: None,
    };
    let file = format!("::/aspis/a/{name}");
    let out = esp.mtools("mtype").arg(file).output();
    let out = out.map_err(|e| format!("mtype: {e}"))?;
    match out.status.success() {
        true => Ok(out.stdout),
        false => Err(format!("{}: no {name} in its ESP", disk.display())),
    }
}

/// Where GRUB finds its menu.
const MENU: &str = "/aspis/grub.cfg";

/// The menu that boots slot `a` with `boot`'s arguments. With a resolution,
/// GRUB sets that video mode through gfxterm before it boots, and the stub
/// keeps it (ADR 0009: the resolution is whatever was set before the kernel).
fn menu(boot: &Boot) -> String {
    // gfxterm stays the terminal through the boot, or GRUB would put the
    // firmware's mode back. Its own lines then show only on the screen.
    let video = boot.resolution.as_ref().map_or(String::new(), |r| {
        format!("set gfxmode={r}\nset gfxpayload=keep\nterminal_output gfxterm\n")
    });
    let args = &boot.args;
    format!(
        "set timeout=0\nset default=0\n{video}\nmenuentry \"ASPIS\" {{\n    linux  /aspis/a/aspis.efi {args}\n    initrd /aspis/a/initfs.img\n}}\n"
    )
}

/// The ESP with GRUB and slot `a`, booting with `boot`'s arguments.
fn grub(esp: &Esp<'_>, images: &Path, grub: &Path, boot: &Boot) {
    esp.blank();
    esp.mkdirs(&["/EFI", "/EFI/BOOT", "/aspis", "/aspis/a", "/aspis/b"]);
    esp.copy(grub, "/EFI/BOOT/BOOTAA64.EFI");
    let cfg = images.join("grub.cfg");
    fs::write(&cfg, menu(boot)).unwrap();
    esp.copy(&cfg, MENU);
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

/// An ESP with its menu and nothing else, for tests that boot nothing.
#[cfg(test)]
pub fn only_menu(img: &Path, boot: &Boot, fixed: &Fixed) {
    let esp = Esp {
        img,
        at: 0,
        fixed: Some(fixed),
    };
    esp.blank();
    esp.mkdirs(&["/aspis"]);
    let cfg = img.with_extension("cfg");
    fs::write(&cfg, menu(boot)).unwrap();
    esp.copy(&cfg, MENU);
}

/// Puts a file of slot `a` into the ESP `img`, which has none, for a test.
#[cfg(test)]
pub fn put(img: &Path, name: &str, octets: &[u8]) {
    let esp = Esp {
        img,
        at: 0,
        fixed: None,
    };
    let file = img.with_extension("file");
    fs::write(&file, octets).unwrap();
    esp.mkdirs(&["/aspis/a"]);
    esp.copy(&file, &format!("/aspis/a/{name}"));
}

/// The menu of the ESP at octet `at` of `disk`.
#[cfg(test)]
pub fn read_menu(disk: &Path, at: u64) -> String {
    let esp = Esp {
        img: disk,
        at,
        fixed: None,
    };
    let out = esp.mtools("mtype").arg(format!("::{MENU}")).output();
    let out = out.unwrap();
    assert!(out.status.success(), "mtype: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}
