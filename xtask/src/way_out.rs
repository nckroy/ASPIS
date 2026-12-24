// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No boot here asks a server on the internet for the time (C34c).
//!
//! `network-time` asks public time servers as soon as its node has a network,
//! and QEMU's user network leads to whatever this machine reaches: it even
//! hands name questions to this machine's own resolver. So [`check`] refuses
//! that network to any image that has the program, a production build's or a
//! test's. It looks at what boots, not at a list of runs, so a new run can't
//! forget it, and a kernel argument that turns the program off changes nothing.
//!
//! The one way past it is `cargo xtask run --ask-real-servers`, with a
//! production image. **It is for the project owner alone:** no test, script or
//! workflow gives it.

use std::fs;
use std::path::Path;

use crate::Flavor;
use crate::image;
use crate::qemu::{Network, Options};

/// The entry of the initial image that asks public time servers.
pub const ASKS: &str = "network-time";

/// Fails if a run of `o`, with `extra` arguments for QEMU, would give an image
/// that asks public time servers a way out. `images` are what it boots, unless
/// it boots a disk that exists.
pub fn check(o: &Options, images: &Path, extra: &str) -> Result<(), String> {
    let given = o.qemu.iter().map(String::as_str);
    let more = given.chain(extra.split_whitespace()).find(|a| is_card(a));
    if o.network != Network::User && more.is_none() {
        return Ok(());
    }
    let initfs = match &o.disk {
        Some(disk) => image::read(disk, "initfs.img")?,
        None => {
            let file = images.join("initfs.img");
            fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?
        }
    };
    if !asks(&initfs)? || (o.ask_real_servers && o.flavor == Flavor::Production) {
        return Ok(());
    }
    Err(match more {
        Some(arg) => format!("this image has {ASKS}, so QEMU gets no {arg} from outside its run"),
        None => format!(
            "this image has {ASKS}, which would ask public time servers over QEMU's user network. \
             Use --network nobody, peer or none"
        ),
    })
}

/// Whether an argument of QEMU's makes a network.
fn is_card(arg: &str) -> bool {
    let name = arg.trim_start_matches('-');
    arg.starts_with('-') && matches!(name, "netdev" | "nic" | "net")
}

/// Whether an initial image has the program. One that can't be read may have
/// it.
fn asks(initfs: &[u8]) -> Result<bool, String> {
    let image = initfs::Image::parse(initfs).map_err(|e| format!("initfs.img: {e}"))?;
    Ok(image.entry(ASKS).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A directory with an initial image that has one program.
    struct Images(PathBuf);

    impl Images {
        fn with(name: &str) -> Images {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = format!("aspis-way-out-{}-{n}", std::process::id());
            let dir = std::env::temp_dir().join(dir);
            fs::create_dir_all(&dir).unwrap();
            let mut b = initfs::Builder::new(initfs::DEFAULT_ALIGNMENT);
            b.manifest(b"none".to_vec());
            b.add(name, initfs::Kind::Executable, b"program".to_vec())
                .unwrap();
            fs::write(dir.join("initfs.img"), b.build().unwrap()).unwrap();
            Images(dir)
        }
    }

    impl Drop for Images {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_image_that_asks_has_no_way_out() {
        let (asks, other) = (Images::with(ASKS), Images::with("ip-server"));
        for flavor in [Flavor::Production, Flavor::Test] {
            for args in ["", "root.network-time.servers=none"] {
                let on = |network| Options {
                    network,
                    flavor,
                    args: args.into(),
                    ..Options::default()
                };
                let why = check(&on(Network::User), &asks.0, "").unwrap_err();
                assert!(why.contains("would ask public time servers"), "{why}");
                assert_eq!(check(&on(Network::User), &other.0, ""), Ok(()));
                for network in [Network::Nobody, Network::Peer, Network::None] {
                    assert_eq!(check(&on(network), &asks.0, "-d int"), Ok(()));
                    // A network by the back door.
                    for extra in ["-netdev user,id=x", "-nic user", "--net user"] {
                        assert!(check(&on(network), &asks.0, extra).is_err());
                        let mut o = on(network);
                        o.qemu = extra.split(' ').map(String::from).collect();
                        assert!(check(&o, &asks.0, "").is_err());
                        assert_eq!(check(&o, &other.0, ""), Ok(()));
                    }
                }
            }
        }
    }

    /// The images on a disk count, and not those beside it.
    #[test]
    fn a_disk_is_looked_at() {
        let (asks, other) = (Images::with(ASKS), Images::with("names"));
        let esp = asks.0.join("only.img");
        let fixed = crate::esp::Fixed {
            epoch: "0".into(),
            first: 2048,
        };
        crate::esp::only_menu(&esp, &crate::esp::Boot::default(), &fixed);
        let initfs = fs::read(asks.0.join("initfs.img")).unwrap();
        crate::esp::put(&esp, "initfs.img", &initfs);
        let disk = asks.0.join("disk.img");
        image::for_test(&disk, &fs::read(&esp).unwrap(), 8);
        let mut o = Options {
            network: Network::User,
            disk: Some(disk),
            ..Options::default()
        };
        assert!(check(&o, &other.0, "").is_err());
        o.network = Network::Nobody;
        assert_eq!(check(&o, &other.0, ""), Ok(()));
    }

    /// Only the option of `cargo xtask run` opens the way, for a production
    /// image, and it isn't there unless somebody types it.
    #[test]
    fn a_person_may_ask() {
        let asks = Images::with(ASKS);
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        assert_eq!(parse("").unwrap().network, Network::Nobody);
        assert!(!Options::default().ask_real_servers);
        let refused = |s: &str| check(&parse(s).unwrap(), &asks.0, "").is_err();
        assert!(refused("--network user"));
        assert!(!refused("--network user --ask-real-servers"));
        assert!(refused("--network user --ask-real-servers --test-build"));
        assert!(!refused("--network nobody"));
    }

    /// Nothing in the repository that runs by itself gives the option.
    #[test]
    fn nobody_else_gives_the_option() {
        let root = crate::root();
        let out = std::process::Command::new("git")
            .args(["ls-files", "-z", ".github", "tools", "programs", "crates"])
            .args(["xtask/src/boot_test.rs", "xtask/src/main.rs", ".cargo"])
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(out.status.success());
        let files = String::from_utf8(out.stdout).unwrap();
        // The tool with an option of the same name, which asks from this
        // machine.
        let may = |f: &str| f.starts_with("tools/time-servers/");
        for file in files.split('\0').filter(|f| !f.is_empty() && !may(f)) {
            let Ok(text) = fs::read(root.join(file)) else {
                continue;
            };
            let text = String::from_utf8_lossy(&text);
            let mut code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
            assert!(
                !code.any(|l| l.contains("--ask-real-servers")),
                "{file} gives --ask-real-servers"
            );
        }
    }
}
