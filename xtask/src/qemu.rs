// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Running ASPIS on QEMU `virt` with EDK2 (ADR 0007, rule 1; ADR 0036).

use crate::accel::{self, Accel};
use crate::dm_screens::Shown;
use crate::lines::{self, ANSWERED, Phrase, Room, Script, Send};
use crate::link_peer::outside::{Outside, Servers};
use crate::link_peer::{self, Check, Peer};
use crate::{
    Flavor, build_dir, esp, fail, font_disk, font_text, gdb, image, ppm::Ppm, side_by_side,
    source_date_epoch, way_out,
};
use aspis_crypto::hash::Sha3_256;
use aspis_virtio_gpu::modes::{Mode, TABLE};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::FileExt,
        net::{UnixDatagram, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// The properties every virtio PCIe device takes, so that its DMA goes
/// through the SMMUv3 (ADR 0036, rule 2).
pub const VIRTIO: &str = "disable-legacy=on,iommu_platform=on";

/// The serial number of the scratch disk, by which its test knows it before
/// it writes (`programs/test-device/src/t_block.rs`). The disk is a new file
/// of zeros in the run's directory. QEMU knows the function as
/// [`SCRATCH_ID`], and for the commands of a script about its blocks the disk
/// as `scratch/virtio-backend`.
pub const SCRATCH_SERIAL: &str = "ASPIS-SCRATCH-1";
pub const SCRATCH_ID: &str = "scratch";
const SCRATCH_SIZE: u64 = 16 << 20;

/// The most octets of a disk's serial number: virtio's.
const MAX_SERIAL: usize = 20;

/// A picture of the screen that a run must give, once it has seen
/// `expect`, and what must be true of it.
#[derive(Clone, Debug)]
pub struct Picture {
    /// Where the picture is kept, as a PPM.
    pub path: PathBuf,
    /// Whose screen it is: a device's `id`, or QEMU's first screen, which is the
    /// first display device's.
    pub device: Option<&'static str>,
    /// Says what is wrong with it.
    pub check: fn(&Ppm) -> Result<(), String>,
}

/// How often a picture is taken, and how far apart, before what is wrong
/// with it counts: QEMU copies the guest's framebuffer into its own screen
/// when it is asked for one, but only once the firmware has set it up.
const PICTURE_TRIES: u32 = 20;
const PICTURE_WAIT: Duration = Duration::from_millis(250);

/// A place on a disk, whose first write ends a run ([`Options::cut`]). It
/// doesn't matter how fast the machine is.
#[derive(Clone, Copy, Debug)]
pub struct Cut {
    /// Where it is in the image, in octets. It is zeros before.
    pub at: u64,
    /// What is written there, for the log.
    pub what: &'static str,
}

impl Cut {
    /// How much is looked at.
    const LEN: usize = 4096;
    /// How long to wait until the next look: less than the guest needs from one
    /// flush to the next.
    const PAUSE: Duration = Duration::from_millis(1);

    /// Whether something is there, by now.
    fn is_written(self, disk: &fs::File) -> bool {
        let mut octets = [0; Self::LEN];
        let read = disk.read_exact_at(&mut octets, self.at);
        read.is_ok() && octets.iter().any(|o| *o != 0)
    }

    /// Looks for as long as the loop of a run pauses. `true` once something is
    /// there.
    fn comes(self, disk: &fs::File, within: Duration) -> bool {
        let from = Instant::now();
        while from.elapsed() < within {
            if self.is_written(disk) {
                return true;
            }
            thread::sleep(Self::PAUSE);
        }
        false
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    /// The machine's network card, if it has one, and what it is plugged into.
    pub network: Network,
    /// Judges what the link peer saw, for a run with [`Network::Peer`].
    pub peer: Option<Check>,
    /// The time servers behind that peer's router, if the run has any.
    pub servers: Option<Servers>,
    pub flavor: Flavor,
    pub direct: bool,
    pub config: String,
    /// Whether `--config` named it, for [`Self::accelerate`].
    pub config_given: bool,
    /// What `--accel` asks for.
    pub accel: Option<Accel>,
    /// Whether the machine is the hypervisor's ([`accel::MACHINE`]), whatever
    /// `config` says. Without a word it is what [`accel::begin`] decided for the
    /// boot that is being made.
    pub hvf: bool,
    pub args: String,
    pub expect: Option<String>,
    /// Lines the UART must show before `expect`: a run that sees `expect`
    /// without each of them fails.
    pub require: Vec<String>,
    /// Texts that may come before `expect` or after it. The run goes on until
    /// it has seen them all.
    pub also: Vec<String>,
    /// Pairs of texts that the UART must both show before `expect`, the
    /// first of each before the second.
    pub order: Vec<(String, String)>,
    /// Fail at once if the UART shows any of these texts.
    pub reject: Vec<String>,
    /// What to send to the UART, or to QEMU, and when. A run that sees `expect` before
    /// all of it was sent fails.
    pub script: Script,
    /// How long to go on once `expect` came, for a run that must show that
    /// nothing follows (`reject`).
    pub linger: Duration,
    /// Boot the images in this directory, not the flavor's: a copy the
    /// caller changed, such as `cargo xtask test`'s corrupt root server.
    pub images: Option<PathBuf>,
    pub screenshot: Option<PathBuf>,
    /// A run without this picture, or with a wrong one, fails, and says
    /// why. A `screenshot` is for people: a run goes on without it.
    pub picture: Option<Picture>,
    /// Give up after this many seconds; `None` waits as long as QEMU runs,
    /// which a `--gdb` run without `--timeout` does (ADR 0061, rule 1).
    pub timeout: Option<u64>,
    /// Whether whoever runs this gave the limit.
    pub timeout_given: bool,
    /// Cores, memory, and whether the firmware runs at EL2 (ADR 0036, rule 4).
    pub smp: u32,
    pub memory: String,
    pub virtualization: bool,
    /// Whether the machine has an SMMUv3 (ADR 0036, rule 2). Without one a
    /// device uses bus addresses (ADR 0075, rule 4): `--no-iommu`, for the
    /// kernel's and the drivers' paths on such a machine.
    pub iommu: bool,
    /// Whether the firmware has a screen to set up: QEMU's `ramfb`. Without
    /// one there is no boot framebuffer (C24).
    pub framebuffer: bool,
    /// Whether the machine has a virtio GPU too, [`GPU_ID`], for ASPIS's own
    /// driver (C48). Without a window QEMU writes each command that it gets into
    /// [`GPU_TRACE`].
    pub gpu: bool,
    /// The size that the GPU's screen has before ASPIS's driver sets one, so what the
    /// firmware draws on there. Without it that is QEMU's 1280x800.
    pub gpus_size: Option<String>,
    /// Whether a person's machine ([`Self::is_persons`]) is one without it, for who
    /// compares the two.
    pub no_gpu: bool,
    /// A video mode for GRUB to set, such as `1024x768`. QEMU's ramfb
    /// under EDK2 offers 640x480, 800x600 (the default) and 1024x768.
    pub resolution: Option<String>,
    /// Show the screen in a window, not only through `--screenshot`.
    pub window: bool,
    /// Whether the window shows each pixel as a hard square when it is larger than
    /// the screen, as it is on a Mac with a fine display ([`window_display`]).
    pub no_smooth: bool,
    /// Whether the machine has keyboards and a tablet ([`keyboards`]). A
    /// window has them in any case.
    pub keyboards: bool,
    /// Boot the test image that shows each key that arrives
    /// (`boot_test::show_keys`), for a person at the window.
    pub show_keys: bool,
    /// Boot the test image whose window manager is a stand-in with a picture of
    /// its own (`boot_test::show_screen`), for a person at the window.
    pub show_screen: bool,
    /// Boot the test image with dm, a shell and what its commands ask
    /// (`boot_test::show_dm`), for a person at the window.
    pub dm: bool,
    /// Boot a trial realm on whose screen a person logs in
    /// (`login_window::show`), for a person at the window.
    pub login: bool,
    /// How large dm's letters are, in pixels, in either of the two. Without it they
    /// are as large as dm makes them.
    pub letters: Option<i32>,
    /// Erase that realm first, and found another.
    pub new_realm: bool,
    /// Boot a whole disk image, with a partition table and an empty store
    /// partition of so many MiB (the `image` module), not the ESP alone.
    pub gpt: Option<u64>,
    /// Boot this disk image, which exists, with these arguments: the images
    /// are those in its ESP, and `images` only has the kernel for a
    /// debugger. What the guest writes to it stays (C22).
    pub disk: Option<PathBuf>,
    /// Whether the disk is a USB stick, which the firmware boots from and for
    /// which ASPIS has no driver: a machine without a disk, for the node (C22).
    pub usb: bool,
    /// The boot disk's serial number, in place of the one made from the path of
    /// its file ([`serial_of`]): empty for a disk that has none. By it the key
    /// service knows whether its volume is on another disk than before (ADR
    /// 0087).
    pub disk_serial: Option<String>,
    /// Have QEMU log every write to that disk, and every flush, in this new
    /// file, in their order: what a loss of power leaves is made from it (the
    /// `power` module). QEMU's block driver `blklogwrites` does it.
    pub write_log: Option<PathBuf>,
    /// A new file for every line of the UART, each after the length that the
    /// file of `write_log` had once the line was seen. So all that is in the log
    /// from there on came after the line.
    pub marks: Option<PathBuf>,
    /// Start QEMU stopped, with its gdbstub listening on this port of
    /// 127.0.0.1, and write the debuggers' attach files (ADR 0061, rule 1;
    /// the `gdb` module).
    pub gdb: Option<u16>,
    /// Write the UART's lines to this file, not to our output (C71: the
    /// kernel-call fuzzer keeps each boot's log beside its findings).
    pub log: Option<PathBuf>,
    /// The run directory's name under `build/`, in place of the boot's own
    /// (`side_by_side::here`), or for a boot of `run` in place of the one made
    /// from the images and the machine: so two runs at once of one
    /// configuration don't share an ESP image or a QMP socket.
    pub work: Option<String>,
    /// What the machine's hardware clock says at the start, in seconds from
    /// the build's date (`source_date_epoch`). It runs on from there. Without
    /// one it says the host's time.
    pub rtc: Option<i64>,
    /// More arguments for QEMU, for one run's devices.
    pub qemu: Vec<String>,
    /// Whether the machine has a second disk, for tests to write to: see
    /// [`SCRATCH_SERIAL`].
    pub scratch: bool,
    /// Whether QEMU must still run once `expect` came and `linger` is over:
    /// for a kernel that must halt, and not end the run (C73).
    pub stays: bool,
    /// Whether a reset ends QEMU, with status 0, as a power-off does (C72).
    pub no_reboot: bool,
    /// The expected text counts only once this one has come before it: a
    /// machine that starts again says all of it twice.
    pub expect_after: Option<String>,
    /// From when this text first comes, the run may take that much longer,
    /// beside [`Self::timeout`].
    pub limit_from: Option<(String, Duration)>,
    /// Kill QEMU once something is written at this place of [`Self::disk`], as a
    /// power cut would. The run ends with status 0 then.
    pub cut: Option<Cut>,
    /// Once `expect` came and all else was looked at, the power key is pressed,
    /// and the node must turn itself off: the kernel's last line says so, and
    /// these texts come before it (C72). Empty for a run that ends with
    /// `expect`.
    pub ends_by_key: &'static [&'static str],
    /// Whoever runs this types: QEMU gets our own input, and what the UART
    /// shows is passed on as it comes, not a line at a time.
    pub ask_passphrase: bool,
    /// A second virtio disk, which is there already.
    pub second: Option<Second>,
    /// With `login`: another font disk than the trial realm's own.
    pub font_disk: Option<PathBuf>,
    /// Whoever started this writes to the UART, by [`Qemu::send`].
    pub is_talked_to: bool,
    /// More texts that this run waits for, which its caller looks for once it
    /// has ended. A program's bad end that one of them has is no fault
    /// (`lines::crashed`).
    pub named: Vec<String>,
    /// Lets a production image with `network-time` have the user network, over
    /// which it asks public time servers. Only the project owner does so, by
    /// hand (the `way_out` module).
    pub ask_real_servers: bool,
}

/// A virtio disk beside the node's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Second {
    pub file: PathBuf,
    /// By which the node knows it.
    pub serial: String,
    /// The node may write to it.
    pub writes: bool,
}

impl Second {
    fn arguments(&self) -> Result<[String; 4], String> {
        let number = serial(self.serial.clone())?;
        // QEMU runs in another directory.
        let file = std::path::absolute(&self.file).unwrap_or_else(|_| self.file.clone());
        // QEMU takes a comma for the next setting, unless there are two.
        let file = file.display().to_string().replace(',', ",,");
        let readonly = if self.writes { "off" } else { "on" };
        Ok([
            "-drive".into(),
            format!("if=none,id=second,format=raw,readonly={readonly},file={file}"),
            "-device".into(),
            format!("virtio-blk-pci,{VIRTIO},drive=second,serial={number}"),
        ])
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            network: Network::Nobody,
            peer: None,
            servers: None,
            flavor: Flavor::Production,
            direct: false,
            config: "a72-v2".into(),
            config_given: false,
            accel: None,
            hvf: accel::now(),
            args: String::new(),
            expect: None,
            require: Vec::new(),
            also: Vec::new(),
            order: Vec::new(),
            reject: Vec::new(),
            script: Script::default(),
            // The console finishes drawing before a screenshot.
            linger: Duration::from_millis(500),
            images: None,
            screenshot: None,
            picture: None,
            timeout: Some(120),
            timeout_given: false,
            smp: 4,
            memory: "1G".into(),
            virtualization: false,
            iommu: true,
            framebuffer: true,
            gpu: false,
            gpus_size: None,
            no_gpu: false,
            resolution: None,
            window: false,
            no_smooth: false,
            keyboards: false,
            show_keys: false,
            show_screen: false,
            dm: false,
            login: false,
            letters: None,
            new_realm: false,
            gpt: None,
            disk: None,
            usb: false,
            disk_serial: None,
            write_log: None,
            marks: None,
            gdb: None,
            log: None,
            work: None,
            rtc: None,
            qemu: Vec::new(),
            scratch: false,
            stays: false,
            no_reboot: false,
            expect_after: None,
            limit_from: None,
            cut: None,
            ends_by_key: &[],
            ask_passphrase: false,
            second: None,
            font_disk: None,
            is_talked_to: false,
            named: Vec::new(),
            ask_real_servers: false,
        }
    }
}

impl Options {
    pub fn parse(args: &[String]) -> Self {
        Self::try_parse(args).unwrap_or_else(|e| fail(e))
    }

    /// [`Options::parse`], returning its refusal instead of exiting, so
    /// the host tests can check each one.
    pub fn try_parse(args: &[String]) -> Result<Self, String> {
        let mut o = Self::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = || it.next().cloned().ok_or(format!("{a} needs a value"));
            match a.as_str() {
                "--test-build" => o.flavor = Flavor::Test,
                "--direct" => o.direct = true,
                "--config" => {
                    o.config = value()?;
                    o.config_given = true;
                }
                "--accel" => o.accel = Some(Accel::parse(&value()?)?),
                "--args" => o.args = value()?,
                "--expect" => o.expect = Some(value()?),
                "--require" => o.require.push(value()?),
                "--reject" => o.reject.push(value()?),
                "--images" => o.images = Some(PathBuf::from(value()?)),
                "--screenshot" => o.screenshot = Some(PathBuf::from(value()?)),
                "--smp" => o.smp = value()?.parse().map_err(|_| "bad --smp")?,
                "--memory" => o.memory = value()?,
                "--virtualization" => o.virtualization = true,
                "--no-iommu" => o.iommu = false,
                "--network" => {
                    let name = value()?;
                    o.network = match name.as_str() {
                        "nobody" => Network::Nobody,
                        "user" => Network::User,
                        "none" => Network::None,
                        "peer" => Network::Peer,
                        _ => {
                            return Err(format!(
                                "bad --network {name}; use nobody, user, none or peer"
                            ));
                        }
                    };
                }
                "--ask-real-servers" => o.ask_real_servers = true,
                "--scratch" => o.scratch = true,
                "--resolution" => {
                    o.resolution = Some(esp::resolution(&value()?)?);
                }
                "--window" => o.window = true,
                "--no-smooth" => o.no_smooth = true,
                "--show-keys" => o.show_keys = true,
                "--show-screen" => o.show_screen = true,
                "--no-gpu" => o.no_gpu = true,
                "--dm" => o.dm = true,
                "--login" => o.login = true,
                "--new-realm" => o.new_realm = true,
                "--font-disk" => o.font_disk = Some(PathBuf::from(value()?)),
                "--letters" => o.letters = Some(letters(&value()?)?),
                "--ask-passphrase" => o.ask_passphrase = true,
                // `--store-size` implies `--gpt`, whichever comes first.
                "--gpt" => {
                    o.gpt.get_or_insert(image::DEFAULT_STORE_MIB);
                }
                "--store-size" => o.gpt = Some(image::store_size(&value()?)?),
                "--disk" => o.disk = Some(PathBuf::from(value()?)),
                "--disk-serial" => o.disk_serial = Some(serial(value()?)?),
                "--timeout" => {
                    o.timeout = Some(value()?.parse().map_err(|_| "bad --timeout")?);
                    o.timeout_given = true;
                }
                // `--gdb-port` implies `--gdb`, whichever comes first.
                "--gdb" => {
                    o.gdb.get_or_insert(gdb::DEFAULT_PORT);
                }
                "--gdb-port" => {
                    let p = value()?;
                    o.gdb = Some(
                        p.parse::<u16>()
                            .ok()
                            .filter(|&p| p != 0)
                            .ok_or(format!("bad --gdb-port {p}; use a port from 1 to 65535"))?,
                    );
                }
                other => return Err(format!("unknown option {other}")),
            }
        }
        if o.disk.is_some() {
            for (given, name) in [
                (o.gpt.is_some(), "--gpt or --store-size"),
                (o.direct, "--direct"),
                (o.images.is_some(), "--images"),
            ] {
                if given {
                    return Err(format!(
                        "--disk boots what is on the disk, so it can't take {name}"
                    ));
                }
            }
        }
        for (shows, what, run) in [
            (o.show_keys, "--show-keys", "show-keys"),
            (o.show_screen, "--show-screen", "screen-typing"),
            (o.dm, "--dm", "dm"),
            (o.login, "--login", "login-window"),
        ] {
            if !shows {
                continue;
            }
            if !o.window {
                return Err(format!(
                    "{what} is for a person at the window, so it needs --window; without one \
                     there is the boot test's run, `cargo xtask boot-test {run}`"
                ));
            }
            for (given, name) in [
                (o.disk.is_some(), "--disk"),
                (o.images.is_some(), "--images"),
                (o.show_keys && o.show_screen, "--show-screen"),
                (o.dm && what != "--dm", "--dm"),
                (o.login && what != "--login", "--login"),
                (
                    o.login && o.gpt.is_some(),
                    "--gpt or --store-size: its disk is the realm's",
                ),
                (
                    o.login && o.disk_serial.is_some(),
                    "--disk-serial: the node would take that for another machine",
                ),
                ((o.dm || o.login) && o.smp < 4, "--smp with fewer than 4"),
            ] {
                if given {
                    return Err(format!(
                        "{what} boots an image of its own, so it can't take {name}"
                    ));
                }
            }
            // The first logs what is typed, the second has a stand-in for the
            // window manager, in the third nobody logs in, and the fourth has a
            // realm with keys that everybody has. So all are test builds.
            o.flavor = Flavor::Test;
        }
        if o.no_gpu && !o.is_persons() {
            return Err(
                "--no-gpu is for --login, --dm and --show-screen: no other run's machine has a GPU"
                    .into(),
            );
        }
        if o.is_persons()
            && let Some(size) = &o.resolution
        {
            screens_size(size, o.no_gpu)?;
        }
        if o.no_smooth && !o.window {
            return Err("--no-smooth is about the window, so it needs --window".into());
        }
        if o.new_realm && !o.login {
            return Err(
                "--new-realm erases the trial realm of --login, so it needs --window --login"
                    .into(),
            );
        }
        if o.font_disk.is_some() && !o.login {
            return Err(
                "--font-disk is for --login: no other run has a font disk, so it needs --window \
                 --login"
                    .into(),
            );
        }
        if let Some(size) = o.letters {
            if !(o.dm || o.login) {
                return Err(
                    "--letters is for --dm and --login: no other run has dm, whose letters it means"
                        .into(),
                );
            }
            let more = format!("{}{size} {}", font_text::SIZE, o.args);
            o.args = more.trim_end().into();
        }
        if o.dm {
            // The names are kept in the node's store.
            o.gpt.get_or_insert(image::DEFAULT_STORE_MIB);
        }
        if o.gdb.is_some() {
            // A run that waits for a person has no unattended checks, and
            // no deadline unless one is asked for: the default 120 seconds
            // would end a debugging session (`gdb`'s module docs).
            for (given, name) in [
                (o.expect.is_some(), "--expect"),
                (!o.require.is_empty(), "--require"),
                (!o.reject.is_empty(), "--reject"),
                (o.screenshot.is_some(), "--screenshot"),
            ] {
                if given {
                    return Err(format!(
                        "--gdb waits for a debugger, so it can't take {name}, which is for unattended runs"
                    ));
                }
            }
            if !o.timeout_given {
                o.timeout = None;
            }
        }
        Ok(o)
    }

    /// Whether a person sits at this run's screen: one of the images that take keys
    /// and clicks, on the machine that `boot_test::persons_machine` makes.
    fn is_persons(&self) -> bool {
        self.show_screen || self.dm || self.login
    }

    /// Decides between emulation and the hypervisor, for `cargo xtask run`,
    /// and says so where it matters. It ends this program if the hypervisor was
    /// asked for and can't be used, so nothing is built for nothing.
    pub fn accelerate(&mut self) {
        self.hvf = accel::decide(&accel::Asked {
            accel: self.accel,
            window: self.window,
            config: self.config_given,
            virtualization: self.virtualization,
            gdb: self.gdb.is_some(),
            extra: &extra(),
        });
    }

    /// What the machine is called, for a run's directory and its log.
    pub fn machine_name(&self) -> &str {
        match self.hvf {
            true => accel::MACHINE,
            false => &self.config,
        }
    }

    /// Whether the kernel runs its own tests in this run, and so says how they
    /// ended: a test build does, unless it boots a node or only turns the
    /// machine off.
    fn tests_the_kernel(&self) -> bool {
        let other = |w: &str| w.starts_with("test.boot") || w.starts_with("test.power");
        self.flavor == Flavor::Test && !self.args.split_whitespace().any(other)
    }

    /// The status of a run that QEMU ended by itself with `status`, after the
    /// UART showed `seen` ([`accel::status`]). A test build that panics says how
    /// it ended, unless the machine started again.
    pub fn ended(&self, status: i32, seen: &str) -> Result<i32, String> {
        let panicked = seen.rfind("KERNEL PANIC: ");
        let again = seen.rfind("boot: stub ");
        let ends_in_panic = self.flavor == Flavor::Test && panicked.is_some() && panicked > again;
        let must_say = self.tests_the_kernel() || ends_in_panic;
        accel::status(self.hvf, must_say, status, seen)
    }
}

/// More arguments for QEMU, from whoever runs xtask.
fn extra() -> String {
    std::env::var("ASPIS_QEMU_EXTRA").unwrap_or_default()
}

/// The size of a person's screen, on the GPU, if none is asked for. The project owner
/// asked for it.
pub const PERSONS_SIZE: &str = "1280x1024";

/// The size of the firmware's screen on a person's machine: the largest that QEMU's
/// `ramfb` has.
pub const FIRMWARES_SIZE: &str = "1024x768";

/// Every size that the GPU's driver has.
pub fn gpus_sizes() -> String {
    let all: Vec<String> = TABLE.iter().map(Mode::to_string).collect();
    all.join(", ")
}

/// The sizes that dm's letters may have. A test holds them to `aspis_dm::look::SIZES`.
const LETTERS: std::ops::RangeInclusive<i32> = 12..=40;

/// The size of dm's letters that somebody asked for.
fn letters(value: &str) -> Result<i32, String> {
    let size = value.parse().ok().filter(|size| LETTERS.contains(size));
    size.ok_or(format!(
        "bad --letters {value}; use a size in pixels from {} to {}",
        LETTERS.start(),
        LETTERS.end()
    ))
}

/// Whether a person's screen can have this size, with the GPU or without it.
fn screens_size(size: &str, no_gpu: bool) -> Result<(), String> {
    if no_gpu {
        return match size == FIRMWARES_SIZE {
            true => Ok(()),
            false => Err(format!(
                "without the GPU the screen has {FIRMWARES_SIZE} and no other size, not {size}"
            )),
        };
    }
    if Mode::named(size).is_some() {
        return Ok(());
    }
    Err(format!(
        "the GPU's driver has no size {size}; it has {}",
        gpus_sizes()
    ))
}

/// Where the report of a kernel panic is, for a person at a window. With the GPU
/// the window shows that one, and the kernel draws on the other screen. The GPU
/// shows the same if its driver ran before the panic.
fn reports_place(o: &Options, seen: &str) -> Option<&'static str> {
    if !o.window || !seen.contains(PANIC) {
        return None;
    }
    Some(match (o.gpu, cfg!(target_os = "macos")) {
        (true, true) => {
            "the kernel's report is above, and in the window. If it isn't there, the GPU had no \
             driver yet: press Control-Option-2 for the window's second console"
        }
        (true, false) => {
            "the kernel's report is above, and in the window. If it isn't there, the GPU had no \
             driver yet: press Control-Alt-2 for the window's second console"
        }
        (false, _) => "the kernel's report is above, and in the window",
    })
}

/// The date `ahead` seconds after the build's, in seconds since 1970.
pub fn from_build(ahead: i64) -> i64 {
    let build = source_date_epoch();
    match build.parse::<i64>() {
        Ok(build) => build + ahead,
        Err(_) => fail(format!("the build's date is no number: {build}")),
    }
}

/// A date in UTC, as QEMU's `-rtc base=` takes it: `2026-12-23T04:05:06`.
pub fn rtc_base(seconds: i64) -> String {
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let leap = |y: i64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let (mut year, mut day) = (1970, days);
    // A clock before 1970 isn't a test's to have.
    while day >= 365 + i64::from(leap(year)) {
        day -= 365 + i64::from(leap(year));
        year += 1;
    }
    let february = 28 + i64::from(leap(year));
    let mut month = 1;
    for length in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        if day < length {
            break;
        }
        day -= length;
        month += 1;
    }
    let (hour, minute, second) = (rest / 3_600, rest / 60 % 60, rest % 60);
    format!(
        "{year:04}-{month:02}-{:02}T{hour:02}:{minute:02}:{second:02}",
        day + 1
    )
}

/// A serial number that a disk of QEMU's can have.
fn serial(text: String) -> Result<String, String> {
    let goes = |c: char| c.is_ascii_alphanumeric() || c == '-';
    match text.len() <= MAX_SERIAL && text.chars().all(goes) {
        true => Ok(text),
        false => Err(format!(
            "bad --disk-serial {text}; use at most {MAX_SERIAL} letters, digits and hyphens"
        )),
    }
}

/// The serial number of the disk in this file: 16 hexadecimal digits of a hash
/// of the file's full path, whichever link leads there. So a disk has the same
/// one at each boot, another disk another one, and a copy is another disk.
pub fn serial_of(disk: &Path) -> io::Result<String> {
    Ok(serial_at(&fs::canonicalize(disk)?))
}

/// What [`serial_of`] says once there is a disk at `disk`, whose directory is
/// there already: a disk that is made under another name gets the number of
/// the name that it will have.
pub fn serial_to_be(disk: &Path) -> io::Result<String> {
    let name = disk.file_name().ok_or(io::ErrorKind::InvalidFilename)?;
    let dir = match disk.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    Ok(serial_at(&fs::canonicalize(dir)?.join(name)))
}

fn serial_at(full: &Path) -> String {
    let mut hash = Sha3_256::new();
    hash.update(b"aspis: the serial number of a disk\0");
    hash.update(full.as_os_str().as_encoded_bytes());
    let first = hash.finalize().into_iter().take(8);
    first.map(|octet| format!("{octet:02x}")).collect()
}

/// The boot disk's device, for `-device`, when it isn't a USB stick.
fn boot_device(o: &Options, disk: &Path) -> String {
    let given = o.disk_serial.clone().map(serial);
    let serial = given
        .unwrap_or_else(|| serial_of(disk).map_err(|e| format!("{}: {e}", disk.display())))
        .unwrap_or_else(|e| fail(e));
    let serial = match serial.as_str() {
        "" => String::new(),
        serial => format!(",serial={serial}"),
    };
    format!("virtio-blk-pci,{VIRTIO},drive=esp,bootindex=0{serial}")
}

/// What a machine's network card is plugged into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// A cable that leads nowhere: the link is up, and nobody answers. It is
    /// what a run gets that names no other.
    Nobody,
    /// QEMU's user network. The guest reaches the host's loopback addresses
    /// through it, by 10.0.2.2 and `fec0::2`, and whatever the host reaches. No
    /// image that asks public time servers gets it (the `way_out` module).
    User,
    /// The machine has no card.
    None,
    /// A cable to the link peer's routers and nodes (the `link_peer` module).
    Peer,
}

impl Network {
    fn arguments(self) -> Vec<String> {
        let backend = match self {
            // A hub with one port. QEMU warns that it leads nowhere.
            Network::Nobody => "hubport,id=net0,hubid=0".into(),
            Network::User => "user,id=net0".into(),
            Network::None => return Vec::new(),
            Network::Peer => format!(
                "dgram,id=net0,local.type=unix,local.path={},remote.type=unix,remote.path={}",
                link_peer::QEMU_SOCKET,
                link_peer::PEER_SOCKET
            ),
        };
        vec![
            "-netdev".into(),
            backend,
            "-device".into(),
            format!("virtio-net-pci,{VIRTIO},netdev=net0,romfile="),
        ]
    }
}

/// A configuration is a CPU and a GIC version: `a72-v2` and `max-v3` run
/// on every change (ADR 0036, rule 3), and `a72-v3` and `max-v2` join them
/// nightly (rule 4).
fn machine(config: &str) -> (&'static str, &'static str) {
    let (cpu, gic) = config.split_once("-v").unwrap_or(("", ""));
    let cpu = match cpu {
        "a72" => "cortex-a72",
        "max" => "max",
        _ => fail(format!(
            "unknown configuration {config}; use a72-v2, a72-v3, max-v2 or max-v3"
        )),
    };
    let gic = match gic {
        "2" => "2",
        "3" => "3",
        _ => fail(format!("unknown GIC version in {config}")),
    };
    (cpu, gic)
}

/// The device that the boot disk is.
fn boot_disk(o: &Options, disk: &Path) -> Vec<String> {
    let devices = match o.usb {
        true => vec![
            "qemu-xhci,id=usb".into(),
            "usb-storage,bus=usb.0,drive=esp,bootindex=0".into(),
        ],
        false => vec![boot_device(o, disk)],
    };
    let each = devices.into_iter();
    each.flat_map(|d| ["-device".into(), d]).collect()
}

/// The keyboards and the pointer of a machine that somebody types at, in a
/// window or by QEMU's monitor (C86).
///
/// - **The firmware reads the USB keyboard alone,** for the disk's passphrase:
///   it has no driver for virtio's. ASPIS has none for USB.
/// - **The USB keyboard comes first.** QEMU gives a key to one keyboard, the
///   first in its list, which begins in this order. A virtio keyboard goes to
///   the front when its driver starts, and to the back when it is reset.
/// - With a tablet a window needn't capture the host's pointer.
fn keyboards() -> impl Iterator<Item = String> {
    let devices = [
        "qemu-xhci,id=keys".into(),
        "usb-kbd,bus=keys.0".into(),
        format!("virtio-keyboard-pci,{VIRTIO},id={KEYBOARD_ID}"),
        format!("virtio-tablet-pci,{VIRTIO},id={TABLET_ID}"),
    ];
    devices.into_iter().flat_map(|d| ["-device".into(), d])
}

/// The machine's screens. With two of them the first is the one that a window
/// shows, and that a picture is of which names none.
fn displays(o: &Options) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    if o.gpu {
        let size = o.gpus_size.as_deref().and_then(|size| size.split_once('x'));
        let size = size.map(|(width, height)| format!(",xres={width},yres={height}"));
        all.extend([
            "-device".into(),
            format!(
                "virtio-gpu-pci,{VIRTIO},id={GPU_ID}{}",
                size.unwrap_or_default()
            ),
        ]);
        // A person's run has no end, and its trace would fill the disk.
        if !o.window {
            for events in ["virtio_gpu_cmd_*", "virtio_gpu_update_cursor"] {
                all.extend(["-trace".into(), events.into()]);
            }
            all.extend(["-D".into(), GPU_TRACE.into()]);
        }
    }
    if o.framebuffer {
        // A second screen has a name, for a picture of it.
        let name = if o.gpu {
            format!(",id={FIRMWARES_ID}")
        } else {
            String::new()
        };
        all.extend(["-device".into(), format!("ramfb{name}")]);
    }
    all
}

/// What QEMU knows the firmware's screen as, beside a GPU's.
pub const FIRMWARES_ID: &str = "firmware";

/// What QEMU knows the virtio GPU as.
pub const GPU_ID: &str = "gpu";
/// The file of its trace, in the run's directory.
pub const GPU_TRACE: &str = "gpu-trace.txt";

/// What QEMU knows the virtio keyboard and the tablet as.
pub const KEYBOARD_ID: &str = "keyboard";
pub const TABLET_ID: &str = "tablet";

const IS_MAC: bool = cfg!(target_os = "macos");

/// QEMU's `-display` for a window.
///
/// - `default` takes no options. Cocoa and GTK both scale the screen to the window.
/// - With `full-grab`, keys that macOS would keep, such as Control or Option with F1
///   to F12, reach the machine while QEMU has captured the mouse. It needs the
///   Accessibility permission, and without it QEMU only warns.
/// - With [`SMOOTHS`] the enlarged picture is softer, and not made of squares.
fn window_display(is_mac: bool, smooth: bool) -> &'static str {
    match (is_mac, smooth) {
        (true, true) => "cocoa,zoom-to-fit=on,full-grab=on,zoom-interpolation=on",
        (true, false) => "cocoa,zoom-to-fit=on,full-grab=on",
        (false, _) => "gtk,zoom-to-fit=on",
    }
}

/// An option of QEMU's Cocoa display that `-display help` doesn't name. An older
/// QEMU doesn't have it, and ends at once if it is given.
const SMOOTHS: &str = "zoom-interpolation";

/// Whether this QEMU has that option. **No window opens:** QEMU is given a value
/// that the option can't have, for a machine that doesn't exist, and says what is
/// wrong with the first of the two before it does anything.
fn smooths() -> bool {
    let asked = Command::new("qemu-system-aarch64")
        .args(["-machine", "none-such", "-display"])
        .arg(format!("cocoa,{SMOOTHS}=ask"))
        .stdin(Stdio::null())
        .output();
    asked.is_ok_and(|o| has_switch(&String::from_utf8_lossy(&o.stderr), SMOOTHS))
}

/// Whether QEMU's answer to a wrong value says that the option is one, which is on
/// or off. One that it doesn't know "is unexpected".
fn has_switch(says: &str, name: &str) -> bool {
    says.contains(&format!("'{name}' expects 'on' or 'off'"))
}

/// QEMU's bundled EDK2 firmware (ADR 0036, rule 1).
fn firmware_dir() -> PathBuf {
    let qemu = Command::new("sh")
        .args(["-c", "command -v qemu-system-aarch64"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .unwrap_or_else(|| fail("qemu-system-aarch64 not found"));
    let real = fs::canonicalize(&qemu).unwrap_or(qemu);
    let share = real.parent().unwrap().parent().unwrap().join("share/qemu");
    if !share.join("edk2-aarch64-code.fd").exists() {
        fail(format!("no edk2-aarch64-code.fd in {}", share.display()));
    }
    share
}

/// That firmware's variables, before it wrote any. QEMU 11.1 has one file for
/// Arm's processors of 32 and of 64 bits, and 11.2 has one for each.
fn no_variables(share: &Path) -> PathBuf {
    ["edk2-arm-vars.fd", "edk2-aarch64-vars.fd"]
        .into_iter()
        .map(|name| share.join(name))
        .find(|p| p.exists())
        .unwrap_or_else(|| fail(format!("no edk2-aarch64-vars.fd in {}", share.display())))
}

/// The `-drive` of a disk whose writes go into a new log too
/// ([`Options::write_log`]). Fails if this QEMU can't do that.
fn logged(disk: &Path, log: &Path) -> String {
    let known = Command::new("qemu-system-aarch64")
        .args(["-machine", "none", "-drive", "format=help"])
        .output()
        .unwrap_or_else(|e| fail(format!("qemu-system-aarch64: {e}")));
    if !has_format(&String::from_utf8_lossy(&known.stdout), WRITE_LOG) {
        fail(format!(
            "this QEMU has no block driver {WRITE_LOG}, which logs what a loss of power is made from"
        ));
    }
    // QEMU wants a file, and runs in another directory.
    fs::File::create(log).unwrap_or_else(|e| fail(format!("{}: {e}", log.display())));
    let log = std::path::absolute(log).unwrap_or_else(|_| log.into());
    format!(
        "if=none,id=esp,driver={WRITE_LOG},log-sector-size={},\
         file.driver=raw,file.file.driver=file,file.file.filename={},\
         log.driver=file,log.filename={}",
        aspis_gpt::SECTOR_SIZE,
        disk.display(),
        log.display()
    )
}

/// QEMU's block driver that logs writes.
const WRITE_LOG: &str = "blklogwrites";

/// Whether QEMU's answer to `format=help` names this block driver.
fn has_format(help: &str, name: &str) -> bool {
    help.split_whitespace().any(|word| word == name)
}

/// What the reader thread passes on.
enum Piece {
    /// A whole line, with its end.
    Line(String),
    /// What there is so far of the next one, in place of what was sent of it
    /// before.
    Rest(String),
    /// A whole line of the link peer's, with its end. What there is of the
    /// UART's next one stays as it is.
    Peer(String),
}

/// The most of an unfinished line that is passed on, in octets: its end, where
/// a prompt is.
const REST: usize = 256;

/// Copies the UART to our output, or to `log`, and passes it on, until it
/// ends. Whole lines go on as they always did. With `at_once`, our output gets
/// each octet as it comes, for somebody who reads a prompt there.
fn copy(from: impl Read, mut log: Option<fs::File>, at_once: bool, to: &mpsc::Sender<Piece>) {
    let mut from = BufReader::new(from);
    let mut line = Vec::new();
    // The receiver may have gone: the log goes on to the end.
    let mut whole = |line: &[u8]| {
        let line = String::from_utf8_lossy(line).into_owned();
        if let Some(f) = log.as_mut() {
            let _ = f.write_all(line.as_bytes());
        } else if !at_once {
            print!("{line}");
            let _ = std::io::stdout().flush();
        }
        let _ = to.send(Piece::Line(line));
    };
    loop {
        let n = match from.fill_buf() {
            Ok(got) if !got.is_empty() => {
                if at_once {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(got).and_then(|()| out.flush());
                }
                line.extend_from_slice(got);
                got.len()
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            _ => break,
        };
        from.consume(n);
        let mut done = 0;
        while let Some(end) = line[done..].iter().position(|o| *o == b'\n') {
            whole(&line[done..=done + end]);
            done += end + 1;
        }
        line.drain(..done);
        if !line.is_empty() {
            let last = &line[line.len().saturating_sub(REST)..];
            let _ = to.send(Piece::Rest(String::from_utf8_lossy(last).into_owned()));
        }
    }
    if !line.is_empty() {
        whole(&line);
    }
}

/// How long a node may take to turn itself off once its power key was pressed:
/// far longer than a shutdown takes, and longer than one that waits for each
/// server's whole time (`aspis.boot.manifest`'s phases, 95 s).
const KEY_LIMIT: Duration = Duration::from_secs(120);

/// A QEMU that [`start`] launched. Dropping it kills QEMU, so no exit
/// path of a caller leaves one running.
pub struct Qemu {
    child: Child,
    /// What the UART shows, as the reader thread copies it to our output, and
    /// between that the link peer's lines.
    pieces: mpsc::Receiver<Piece>,
    /// What there is of a line that has no end yet: a prompt, or part of a
    /// line that is still coming.
    rest: String,
    reader: Option<thread::JoinHandle<()>>,
    /// The UART's input, for a run with a script. It is closed otherwise.
    input: Option<ChildStdin>,
    /// How our own terminal was, if QEMU has it: it may be killed before it
    /// puts that back.
    terminal: Option<String>,
    /// What the network card is plugged into, for [`Network::Peer`].
    peer: Option<Peer>,
    /// How much of [`GPU_TRACE`] was looked through ([`Send::Traced`]).
    traced: usize,
    /// The run directory: the ESP image, the firmware's variables, the
    /// QMP socket and, for `--gdb`, the attach files.
    pub work: PathBuf,
}

impl Qemu {
    /// QEMU's exit status, once it has exited.
    pub fn exited(&mut self) -> Option<i32> {
        self.child
            .try_wait()
            .unwrap()
            .map(|code| code.code().unwrap_or(-1))
    }

    /// Sends text to the UART. QEMU may be gone already, which the caller
    /// sees next.
    pub fn send(&mut self, text: &str) {
        if let Some(input) = &mut self.input {
            let _ = input
                .write_all(text.as_bytes())
                .and_then(|()| input.flush());
        }
    }

    /// Has QEMU do `command`, one of QMP's: its name, and after a space its
    /// arguments, if it has some ([`Send::Qemu`]). Unlike [`Qemu::ask`], it
    /// doesn't stop the guest.
    pub fn tell(&self, command: &str) -> Result<(), String> {
        self.tell_all([command.into()].into_iter(), Duration::ZERO)
            .map(|_| ())
    }

    /// [`Qemu::tell`] for one command after the other, with a pause after each.
    fn tell_all(
        &self,
        commands: impl Iterator<Item = String>,
        pause: Duration,
    ) -> Result<Option<Instant>, String> {
        let mut last_down = None;
        let (mut s, mut r) = qmp_connect(&self.work.join("qmp.sock"))?;
        // Writing the machine's memory to a file takes a while.
        s.set_read_timeout(Some(Duration::from_secs(120)))
            .map_err(|e| e.to_string())?;
        for (n, c) in ["qmp_capabilities".into()]
            .into_iter()
            .chain(commands)
            .enumerate()
        {
            if n > 1 {
                thread::sleep(pause);
            }
            let (name, arguments) = c.split_once(' ').unwrap_or((&c, "{}"));
            if crate::keys::is_down(&c) {
                last_down = Some(Instant::now());
            }
            writeln!(s, "{{\"execute\": \"{name}\", \"arguments\": {arguments}}}")
                .map_err(|e| e.to_string())?;
            match qmp_return(&mut r) {
                // QEMU may be gone before it has answered.
                Err(_) if name == "quit" => {}
                answer => _ = answer?,
            }
        }
        Ok(last_down)
    }

    /// Hands `what` a way to have QEMU do one command after the other over one
    /// connection, so that none waits for a new one.
    fn with_qemu<T>(
        &self,
        what: impl FnOnce(&mut dyn FnMut(&str) -> Result<(), String>) -> Result<T, String>,
    ) -> Result<T, String> {
        let (mut s, mut r) = qmp_connect(&self.work.join("qmp.sock"))?;
        let mut tell = |command: &str| {
            let (name, arguments) = command.split_once(' ').unwrap_or((command, "{}"));
            writeln!(s, "{{\"execute\": \"{name}\", \"arguments\": {arguments}}}")
                .map_err(|e| e.to_string())?;
            qmp_return(&mut r).map(drop)
        };
        tell("qmp_capabilities")?;
        what(&mut tell)
    }

    /// Asks QEMU `command` until its answer has `for_text`, for some seconds:
    /// what the guest does about a key takes a moment.
    fn answers(&self, for_text: &str, command: &str) -> Result<(), String> {
        const WITHIN: Duration = Duration::from_secs(20);
        let (mut s, mut r) = qmp_connect(&self.work.join("qmp.sock"))?;
        s.set_read_timeout(Some(WITHIN))
            .map_err(|e| e.to_string())?;
        let mut ask = |command: &str| {
            let (name, arguments) = command.split_once(' ').unwrap_or((command, "{}"));
            writeln!(s, "{{\"execute\": \"{name}\", \"arguments\": {arguments}}}")
                .map_err(|e| e.to_string())?;
            qmp_return(&mut r)
        };
        ask("qmp_capabilities")?;
        let began = Instant::now();
        loop {
            let answer = ask(command)?;
            if answer.contains(for_text) {
                return Ok(());
            }
            if began.elapsed() > WITHIN {
                return Err(format!("no {for_text} in {answer}"));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until the trace of the virtio GPU has `text`, after the one that was found
    /// last, for some seconds.
    fn traced(&mut self, text: &str) -> Result<(), String> {
        const WITHIN: Duration = Duration::from_secs(60);
        let path = self.work.join(GPU_TRACE);
        let began = Instant::now();
        loop {
            let trace = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            // It is written as it is read.
            let trace = String::from_utf8_lossy(&trace);
            if let Some(end) = lines::traced(&trace, self.traced, text) {
                self.traced = end;
                return Ok(());
            }
            if self.exited().is_some() || began.elapsed() > WITHIN {
                return Err(format!("no \"{text}\" in {GPU_TRACE}"));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Presses the power key, and waits for the node to turn itself off.
    /// Returns QEMU's exit status, or 124 if it still runs after [`KEY_LIMIT`].
    fn press_key(&mut self) -> i32 {
        eprintln!("xtask: presses the power key");
        if let Err(e) = self.tell("system_powerdown") {
            eprintln!("xtask: the key can't be pressed: {e}");
            return 1;
        }
        let deadline = Instant::now() + KEY_LIMIT;
        while Instant::now() < deadline {
            if let Some(code) = self.exited() {
                return code;
            }
            thread::sleep(Duration::from_millis(50));
        }
        eprintln!(
            "xtask: the node still runs {} s after the power key",
            KEY_LIMIT.as_secs()
        );
        missed()
    }

    /// Appends the UART lines that arrived since the last call.
    pub fn take_lines(&mut self, seen: &mut String) {
        while let Ok(piece) = self.pieces.try_recv() {
            match piece {
                Piece::Line(line) => {
                    self.rest.clear();
                    seen.push_str(&line);
                }
                Piece::Rest(rest) => self.rest = rest,
                Piece::Peer(line) => seen.push_str(&line),
            }
        }
    }

    /// The line that has no end yet, such as a prompt.
    pub fn rest(&self) -> &str {
        &self.rest
    }

    /// Waits for the reader to copy QEMU's last lines, once QEMU is gone,
    /// and appends them.
    pub fn finish(&mut self, seen: &mut String) {
        self.kill();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        self.take_lines(seen);
    }

    /// Stops every core over QMP, then asks the monitor each of
    /// `commands`, such as `info registers -a` for each core's registers,
    /// and returns its answers: for a guest that has gone silent, such as a
    /// kernel that spins with its lock held.
    pub fn ask(&self, commands: &[String]) -> Result<Vec<String>, String> {
        let (mut s, mut r) = qmp_connect(&self.work.join("qmp.sock"))?;
        let mut send = |msg: &str| -> Result<String, String> {
            s.write_all(msg.as_bytes()).map_err(|e| e.to_string())?;
            s.write_all(b"\n").map_err(|e| e.to_string())?;
            qmp_return(&mut r)
        };
        send(r#"{"execute":"qmp_capabilities"}"#)?;
        send(r#"{"execute":"stop"}"#)?;
        commands
            .iter()
            .map(|c| {
                let c = c.replace('\\', "\\\\").replace('"', "\\\"");
                send(&format!(
                    r#"{{"execute":"human-monitor-command","arguments":{{"command-line":"{c}"}}}}"#
                ))
            })
            .collect()
    }

    /// Kills QEMU, if it still runs, and reaps it.
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Waits until QEMU has finished starting, which is when its QMP
    /// monitor greets a client: QEMU serves the monitor from its main loop,
    /// which runs only after every device and the gdbstub's socket are set
    /// up. So a debugger started after this finds the gdbstub listening,
    /// with no probe of the gdbstub's own socket, whose first client QEMU
    /// takes as the debugger. Fails if QEMU exits first or `deadline`
    /// passes.
    pub fn wait_ready(&mut self, deadline: Instant) -> Result<(), String> {
        let sock = self.work.join("qmp.sock");
        loop {
            if let Some(code) = self.exited() {
                return Err(format!("QEMU exited with status {code} while starting"));
            }
            if qmp_connect(&sock).is_ok() {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err("QEMU didn't finish starting in time".into());
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Qemu {
    fn drop(&mut self) {
        self.kill();
        if let Some(was) = &self.terminal {
            let _ = Command::new("stty").arg(was).status();
        }
        // The reader ends at the end of QEMU's output.
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }
}

/// How our own input is set, in `stty`'s words, if it is a terminal.
fn terminal() -> Option<String> {
    let mut stty = Command::new("stty");
    let out = stty.arg("-g").stdin(Stdio::inherit()).output().ok()?;
    let is = String::from_utf8(out.stdout).ok()?;
    out.status.success().then(|| is.trim().to_string())
}

/// QEMU's `-boot`, by which the firmware waits for nobody (ADR 0036, rule 2).
///
/// EDK2 waits 5 s for the key that opens its setup, in every boot and after
/// every reset, unless QEMU's `fw_cfg` gives it another time, which it takes
/// only with `menu=on`. The order of the devices is `bootindex`'s, and GRUB's
/// menu has a time of its own (the `esp` module). QEMU takes the last of two
/// values, so `ASPIS_QEMU_EXTRA="-boot splash-time=5000"` brings the wait back.
const FIRMWARE_WAITS: &str = "menu=on,splash-time=0";

/// Prepares the run directory and starts QEMU, copying the UART to our
/// output. With `o.gdb`, QEMU starts stopped, before the firmware's first
/// instruction, with its gdbstub on that port of 127.0.0.1 alone, never
/// QEMU's `-s`, which listens on every interface: the gdbstub has no
/// authentication, and a client runs any code it likes in the guest. xtask
/// checks the port first, writes the attach files into the run directory
/// and prints how to use them (ADR 0061, rule 1; the `gdb` module).
pub fn start(o: &Options) -> Qemu {
    let images = o.images.clone().unwrap_or_else(|| o.flavor.out());
    side_by_side::has_built(o.flavor);
    let extra = extra();
    way_out::check(o, &images, &extra).unwrap_or_else(|e| fail(e));
    // A run with the gdbstub has a directory of its own port's, so a second
    // run at once with `--gdb-port` keeps its own ESP image, variables,
    // QMP socket and attach files.
    let work = build_dir().join(
        o.work
            .clone()
            .or_else(side_by_side::here)
            .unwrap_or_else(|| {
                format!(
                    "run-{}-{}-{}c-{}{}{}{}",
                    images.file_name().map_or_else(
                        || o.flavor.name().into(),
                        |n| n.to_string_lossy().into_owned()
                    ),
                    o.machine_name(),
                    o.smp,
                    o.memory,
                    if o.virtualization { "-el2" } else { "" },
                    if o.iommu { "" } else { "-noiommu" },
                    o.gdb.map_or_else(String::new, |p| format!("-gdb{p}"))
                )
            }),
    );
    fs::create_dir_all(&work).unwrap();
    let boot = esp::Boot {
        direct: o.direct,
        args: o.args.clone(),
        resolution: o.resolution.clone(),
    };
    // The disk: the ESP alone, or a whole image with its partition table, a
    // new one or one that is there.
    let disk = if let Some(disk) = &o.disk {
        image::rewrite_esp(disk, &boot).unwrap_or_else(|e| fail(e));
        // QEMU runs in another directory.
        std::path::absolute(disk).unwrap_or_else(|_| disk.clone())
    } else if let Some(store) = o.gpt {
        let disk = work.join("disk.img");
        image::write(&disk, &images, &boot, store);
        disk
    } else {
        let disk = work.join("esp.img");
        esp::write(&disk, &images, &boot, None);
        disk
    };
    let fw = firmware_dir();
    let vars = work.join("vars.fd");
    fs::copy(no_variables(&fw), &vars).unwrap();
    let qmp = work.join("qmp.sock");
    let _ = fs::remove_file(&qmp);

    let (cpu, gic) = match o.hvf {
        true => accel::CPU_AND_GIC,
        false => machine(&o.config),
    };
    let mut cmd = Command::new("qemu-system-aarch64");
    // QEMU takes no second one beside a machine's own `accel=`.
    if o.hvf && accel::accelerator(&extra).is_none() {
        cmd.args(["-accel", "hvf"]);
    }
    cmd.args([
        "-machine",
        &format!(
            "virt,gic-version={gic}{},acpi=off,virtualization={}",
            if o.iommu { ",iommu=smmuv3" } else { "" },
            if o.virtualization { "on" } else { "off" }
        ),
    ])
    .args(["-cpu", cpu])
    .args(["-smp", &o.smp.to_string(), "-m", &o.memory])
    .args(["-boot", FIRMWARE_WAITS])
    .arg("-drive")
    .arg(format!(
        "if=pflash,format=raw,unit=0,readonly=on,file={}",
        fw.join("edk2-aarch64-code.fd").display()
    ))
    .arg("-drive")
    .arg(format!(
        "if=pflash,format=raw,unit=1,file={}",
        vars.display()
    ))
    .arg("-drive")
    .arg(match &o.write_log {
        Some(log) => logged(&disk, log),
        None => format!("if=none,id=esp,format=raw,file={}", disk.display()),
    })
    // Each virtio device sits behind the SMMUv3 (ADR 0036, rule 2): without
    // `iommu_platform=on` QEMU's devices bypass it. QEMU refuses that on a
    // device with the legacy interface, which these have on the root bus
    // unless `disable-legacy=on` takes it away. On a machine without an
    // IOMMU the property only offers `VIRTIO_F_ACCESS_PLATFORM`, and the
    // device uses bus addresses.
    .args(boot_disk(o, &disk))
    .args(displays(o))
    .arg("-device")
    .arg(format!("virtio-rng-pci,{VIRTIO}"))
    .args(o.network.arguments())
    .args(o.rtc.into_iter().flat_map(|ahead| {
        let base = rtc_base(from_build(ahead));
        ["-rtc".into(), format!("base={base}")]
    }))
    .args([
        "-nodefaults",
        "-display",
        match o.window {
            true => window_display(IS_MAC, IS_MAC && !o.no_smooth && smooths()),
            false => "none",
        },
    ])
    .args([
        "-chardev",
        // A person ends the run with Ctrl-C, which a script never sends.
        if o.ask_passphrase {
            "stdio,id=uart,signal=on"
        } else {
            "stdio,id=uart,signal=off"
        },
        "-serial",
        "chardev:uart",
    ])
    // QEMU runs in the run directory, and the socket's path is relative to
    // it: a UNIX socket's path is limited to 104 octets on macOS, and a
    // checkout's own path can be longer than that.
    .arg("-qmp")
    .arg("unix:qmp.sock,server=on,wait=off")
    .current_dir(&work);
    if o.flavor == Flavor::Test {
        cmd.args(["-semihosting-config", "enable=on,target=native"]);
    }
    // The watchdog (ADR 0036, rule 2), which only its driver's client starts.
    // The `virt` machine gives it the rate of the CPU's counter, whatever its
    // own property says.
    cmd.args(["-device", "sbsa-gwdt"]);
    if o.window || o.keyboards {
        cmd.args(keyboards());
    }
    cmd.args(&o.qemu);
    // After the others, so that it is the second disk.
    if o.scratch {
        let file = work.join("scratch.img");
        fs::File::create(&file)
            .and_then(|f| f.set_len(SCRATCH_SIZE))
            .unwrap_or_else(|e| fail(format!("{}: {e}", file.display())));
        cmd.arg("-drive")
            .arg(format!(
                "if=none,id=scratch-file,format=raw,file={}",
                file.display()
            ))
            .arg("-device")
            .arg(format!(
                "virtio-blk-pci,{VIRTIO},drive=scratch-file,serial={SCRATCH_SERIAL},id={SCRATCH_ID}"
            ));
    }
    if let Some(second) = &o.second {
        cmd.args(second.arguments().unwrap_or_else(|e| fail(e)));
    }
    if o.no_reboot {
        cmd.arg("-no-reboot");
    }
    // Extra QEMU arguments for debugging, such as `-d int -D <file>`.
    cmd.args(extra.split_whitespace());
    if let Some(port) = o.gdb {
        gdb::check_port(port).unwrap_or_else(|e| fail(e));
        // The kernel's ELF beside the images booted, or the flavor's: the
        // same build the stub embeds (`cargo xtask run` builds first).
        let elf = [images.join("kernel.elf"), o.flavor.out().join("kernel.elf")]
            .into_iter()
            .find(|p| p.exists())
            .unwrap_or_else(|| fail("no kernel.elf to give the debugger"));
        let elf = std::path::absolute(&elf).unwrap_or(elf);
        let work = std::path::absolute(&work).unwrap_or_else(|_| work.clone());
        let lldb = gdb::attach_lldb(&elf, port).unwrap_or_else(|e| fail(e));
        let gdb_file = gdb::attach_gdb(&elf, port).unwrap_or_else(|e| fail(e));
        fs::write(work.join(gdb::LLDB_FILE), lldb).unwrap();
        fs::write(work.join(gdb::GDB_FILE), gdb_file).unwrap();
        eprint!("{}", gdb::instructions(&work, port));
        cmd.arg("-gdb")
            .arg(format!("tcp:{}:{port}", gdb::HOST))
            .arg("-S");
    }
    cmd.stdin(match o.script.is_empty() {
        _ if o.ask_passphrase => Stdio::inherit(),
        true if o.is_talked_to => Stdio::piped(),
        true => Stdio::null(),
        false => Stdio::piped(),
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    let terminal = o.ask_passphrase.then(terminal).flatten();
    // The peer's socket is there first, for whatever QEMU sends.
    let socket = (o.network == Network::Peer).then(|| {
        let s = within(&work, || link_peer::bind(Path::new("")));
        s.unwrap_or_else(|e| fail(format!("the link peer's socket: {e}")))
    });
    let outside = o.servers.map(|s| {
        if o.network != Network::Peer {
            fail("time servers are behind the link peer's router");
        }
        Outside::start(s).unwrap_or_else(|e| fail(e))
    });
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| fail(format!("qemu-system-aarch64: {e}")));
    let (tx, pieces) = mpsc::channel();
    let peer = socket.map(|s| {
        plug_in(&work, s, outside, &mut child, tx.clone()).unwrap_or_else(|e| {
            let _ = child.kill();
            fail(format!("the link peer: {e}"))
        })
    });

    // Copy the UART to our output, or to the log file, and pass each line
    // on.
    let stdout = child.stdout.take().unwrap();
    let input = child.stdin.take();
    let log = o
        .log
        .as_ref()
        .map(|p| fs::File::create(p).unwrap_or_else(|e| fail(format!("{}: {e}", p.display()))));
    let at_once = o.ask_passphrase;
    let reader = thread::spawn(move || copy(stdout, log, at_once, &tx));
    Qemu {
        child,
        pieces,
        rest: String::new(),
        reader: Some(reader),
        input,
        terminal,
        peer,
        traced: 0,
        work,
    }
}

/// Connects the link peer's socket to QEMU's, once QEMU has made that, and
/// starts the peer, whose lines go to `lines`.
fn plug_in(
    work: &Path,
    socket: UnixDatagram,
    outside: Option<Outside>,
    child: &mut Child,
    lines: mpsc::Sender<Piece>,
) -> Result<Peer, String> {
    let theirs = Path::new(link_peer::QEMU_SOCKET);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !work.join(theirs).exists() {
        if let Ok(Some(code)) = child.try_wait() {
            return Err(format!("QEMU ended while starting: {code}"));
        }
        if Instant::now() > deadline {
            return Err("QEMU made no socket in time".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    within(work, || socket.connect(theirs)).map_err(|e| e.to_string())?;
    let say = move |line| {
        // The run may be over.
        let _ = lines.send(Piece::Peer(line));
    };
    Peer::start(socket, outside, say).map_err(|e| e.to_string())
}

/// Does `f` in the directory `dir`: a socket's path can then be its name
/// alone. macOS allows 104 octets, and a checkout's path may be longer.
fn within<T>(dir: &Path, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let back = std::env::current_dir()?;
    std::env::set_current_dir(dir)?;
    let done = f();
    std::env::set_current_dir(back)?;
    done
}

/// Whether a run of this process missed a time limit, and whether one failed for
/// anything else.
static MISSED: AtomicBool = AtomicBool::new(false);
static FAILED: AtomicBool = AtomicBool::new(false);

/// Whether a missed limit is all that failed in this process, for whoever may
/// make the boot again (`side_by_side`).
pub fn only_missed_a_limit() -> bool {
    MISSED.load(Ordering::Relaxed) && !FAILED.load(Ordering::Relaxed)
}

/// Says that something failed that no slow machine explains.
pub fn failed_for_good() {
    FAILED.store(true, Ordering::Relaxed);
}

/// How the kernel's panic report begins.
const PANIC: &str = "KERNEL PANIC";

/// Whether a run that ended with `status`, and showed `seen`, did nothing wrong
/// that can be seen but to miss a time limit. Such a one may be made again, so
/// **what shows a fault in the log counts as one,** although it is the limit that
/// ended the run: a line that must not come, a panic of the kernel's that the run
/// doesn't wait for, and a program that ended badly, whose next line then never
/// came.
fn was_only_slow(o: &Options, status: i32, seen: &str) -> bool {
    let waits = || o.expect.iter().chain(&o.require);
    let may_panic = waits().any(|l| l.contains(PANIC));
    let order = o.order.iter().flat_map(|(a, b)| [a, b]);
    let named: Vec<String> = waits()
        .chain(&o.also)
        .chain(order)
        .chain(&o.named)
        .cloned()
        .collect();
    if status != 124
        || lines::any_of(seen, &o.reject).is_some()
        || !may_panic && seen.contains(PANIC)
    {
        return false;
    }
    match lines::crashed(seen, &named) {
        Some(line) => {
            eprintln!("xtask: more than a limit was missed: \"{line}\"");
            false
        }
        None => true,
    }
}

/// Remembers it, and gives the status of such a run.
pub fn missed() -> i32 {
    MISSED.store(true, Ordering::Relaxed);
    124
}

/// Boots and returns an exit status: that of the guest for a run without
/// `--expect` ([`Options::ended`]), or 0 once the expected text appears.
pub fn run(o: &Options) -> i32 {
    run_capturing(o).0
}

/// How long QEMU may go on after a test build said how it ended. Early in its
/// start a kernel knows no way yet to turn the machine off, and halts.
const ENDS_WITHIN: Duration = Duration::from_secs(3);

/// [`run`], which also returns what the UART showed up to the end of the
/// run: `cargo xtask test` symbolizes the forced panic's report from it.
pub fn run_capturing(o: &Options) -> (i32, String) {
    let mut q = start(o);
    let qmp = q.work.join("qmp.sock");
    let started = Instant::now();
    let deadline = o.timeout.map(|t| started + Duration::from_secs(t));
    let mut seen = String::new();
    let mut script = o.script.clone();
    let mut room = Room::default();
    let mut from: Option<Instant> = None;
    let mut over: Option<Instant> = None;
    let mut pictured = false;
    let mut by_itself = false;
    let mut typed: Option<Instant> = None;
    let mut keyed: Option<Instant> = None;
    let mut pressed: Option<Instant> = None;
    let (mut looked, mut pictures) = (None::<Instant>, 0);
    let mut last_shown: Last<Shown> = Last::default();
    let cut_disk = o.cut.map(|_| {
        let disk = o.disk.as_deref().map(fs::File::open);
        match disk {
            Some(Ok(disk)) => disk,
            Some(Err(e)) => fail(format!("the disk to cut off: {e}")),
            None => fail("a run that is cut off has no disk of its own"),
        }
    });
    let mut marks = o.marks.as_ref().map(|path| {
        let file = fs::File::create(path);
        file.unwrap_or_else(|e| fail(format!("{}: {e}", path.display())))
    });
    let mut place_said = false;
    let mut status = loop {
        if let Some(code) = q.exited() {
            if o.picture.is_some() {
                eprintln!("xtask: QEMU ended with status {code} before its picture was taken");
            }
            by_itself = true;
            break code;
        }
        let before = seen.len();
        q.take_lines(&mut seen);
        if o.hvf && accel::said_exit(&seen).is_some() {
            let at = *over.get_or_insert_with(Instant::now);
            if at.elapsed() > ENDS_WITHIN {
                q.kill();
                eprintln!("xtask: the kernel ended, and couldn't turn the machine off");
                by_itself = true;
                break 0;
            }
        }
        if !place_said && let Some(place) = reports_place(o, &seen) {
            place_said = true;
            eprintln!("xtask: {place}");
        }
        let mut refused = None;
        if let (Some(marks), Some(log)) = (&mut marks, &o.write_log) {
            let octets = fs::metadata(log).map_or(0, |m| m.len());
            for line in seen.get(before..).unwrap_or_default().lines() {
                let done = writeln!(marks, "{octets} {line}");
                refused = refused.or(done.err().map(|e| format!("the lines' file: {e}")));
            }
        }
        // On the hypervisor a node is faster than its log.
        while !o.hvf || room.is_there(&seen, started.elapsed()) {
            let Some(send) = script.due(&seen, &q.rest, started.elapsed()) else {
                break;
            };
            if let Some(typed) = typed.take() {
                let s = typed.elapsed().as_secs_f32();
                eprintln!("xtask: {s:.1} s after the passphrase");
            }
            if let Some(keyed) = keyed.take() {
                let ms = keyed.elapsed().as_millis();
                eprintln!("xtask: {ms} ms after the last key");
            }
            match send {
                Send::Line(line) => {
                    eprintln!("xtask: sending \"{}\"", line.trim_end());
                    q.send(&line);
                    pressed = Some(Instant::now());
                }
                // Its text is in no log, not even in this one.
                Send::Phrase(Phrase(phrase)) => {
                    eprintln!("xtask: sending the passphrase");
                    q.send(&phrase);
                    typed = Some(Instant::now());
                }
                Send::Qemu(command) => {
                    eprintln!("xtask: has QEMU do {command}");
                    if let Err(e) = q.tell(&command) {
                        refused = Some(format!("QEMU refused a command: {e}"));
                    }
                }
                Send::Keys(keys) => {
                    eprintln!("xtask: types {keys}");
                    match q.tell_all(keys.commands(), keys.pause) {
                        // A key does what it is for when it goes down, and is let go
                        // as much later as the pause is long.
                        Ok(down) => pressed = down.or(pressed),
                        Err(e) => refused = Some(format!("QEMU refused a key: {e}")),
                    }
                    keyed = Some(Instant::now());
                }
                Send::Asks { for_text, command } => match q.answers(&for_text, &command) {
                    Ok(()) => {
                        let line = format!("{ANSWERED}{for_text}\n");
                        eprint!("xtask: {line}");
                        seen.push_str(&line);
                    }
                    Err(e) => refused = Some(format!("QEMU's answer to {command}: {e}")),
                },
                Send::Traced(text) => match q.traced(&text) {
                    Ok(()) => eprintln!("xtask: the GPU was told \"{text}\""),
                    Err(e) => refused = Some(e),
                },
                Send::Fonts(asks) => {
                    eprintln!("xtask: has the font disk {}", asks.join(" "));
                    let disk = o.second.as_ref().ok_or("the run has no font disk".into());
                    let done = disk.and_then(|disk| {
                        let asks = font_text::makes(&asks, &q.work)?;
                        font_disk::asked(&asks, &disk.file)
                    });
                    match done {
                        Ok(said) => said.lines().for_each(|line| eprintln!("xtask: {line}")),
                        Err(e) => refused = Some(format!("the font disk: {e}")),
                    }
                }
                Send::Took(took) => {
                    let path = q.work.join("took.ppm");
                    let measured = q.with_qemu(|tell| took.measure(&path, tell));
                    match measured {
                        Ok(line) => {
                            eprintln!("xtask: {line}");
                            seen.push_str(&line);
                            seen.push('\n');
                        }
                        Err(e) => refused = Some(format!("a measurement: {e}")),
                    }
                }
                Send::Peer(scene) => {
                    eprintln!("xtask: asks the link peer for {scene}");
                    let asked = q.peer.as_ref().map(|p| p.scene(&scene));
                    if let Err(e) = asked.unwrap_or(Err("this run has no link peer".into())) {
                        refused = Some(e);
                    }
                }
                Send::Disk(file) => {
                    eprintln!("xtask: copies the disk to {file}");
                    let copied = match &o.disk {
                        Some(disk) => fs::copy(disk, q.work.join(file)).map_err(|e| e.to_string()),
                        None => Err("the run has no disk of its own".into()),
                    };
                    refused = refused.or(copied.err());
                }
            }
        }
        if let Some((want, soon)) = script.looks_for()
            && (soon || looked.is_none_or(|at| at.elapsed() > LOOK_AGAIN))
        {
            match on_the_screen(&qmp, &q.work.join(format!("shown-{pictures}.ppm")), &o.args) {
                Ok((shown, at)) => {
                    // What the step waits for may be there before the rest of
                    // the same change is.
                    let still = last_shown.has(|last| last.picture == shown.picture);
                    if (still || soon) && lines::is_on(|text| shown.shows(text), want) {
                        if soon {
                            let from = pressed.unwrap_or(started);
                            let ms = at.saturating_duration_since(from).as_millis();
                            let line = format!("{}{ms} ms: {want}\n", lines::AFTER);
                            eprint!("xtask: {line}");
                            seen.push_str(&line);
                        }
                        let line = format!("{}{want}\n", lines::SHOWN);
                        eprint!("xtask: {line}");
                        seen.push_str(&line);
                        pictures += 1;
                        looked = None;
                        last_shown = Last::default();
                        continue;
                    }
                    last_shown.keep(shown);
                }
                Err(e) => refused = Some(format!("a picture of the screen: {e}")),
            }
            looked = Some(Instant::now());
        }
        if let Some(e) = refused {
            q.kill();
            eprintln!("xtask: a step of the script failed: {e}");
            break 1;
        }
        if let Some(late) = script.overdue(started.elapsed()) {
            eprintln!("xtask: waited too long for \"{late}\" to answer");
            if script.looks_for().is_some() {
                eprintln!("xtask: the last picture has these lines:");
                for l in last_shown.newest().iter().flat_map(|s| &s.lines) {
                    eprintln!("xtask: {:>4},{:<4} {}", l.at.0, l.at.1, l.text);
                }
            }
            q.kill();
            break missed();
        }
        if let Some(r) = lines::any_of(&seen, &o.reject) {
            q.kill();
            eprintln!("xtask: saw \"{r}\", which fails the run");
            break 1;
        }
        if let Some(e) = &o.expect
            && lines::comes_after(&seen, e, o.expect_after.as_deref())
            && o.also.iter().all(|a| seen.contains(a.as_str()))
        {
            let unsent = script.waits_for().map(|w| format!("no \"{w}\" to answer"));
            let missing = lines::missing(&seen, &o.require, &o.order).or(unsent);
            if let Some(missing) = missing {
                q.kill();
                eprintln!("xtask: saw \"{e}\" before all that must come first: {missing}");
                break 1;
            }
            thread::sleep(o.linger);
            if o.stays
                && let Some(code) = q.exited()
            {
                eprintln!("xtask: QEMU ended with status {code} after \"{e}\"");
                break if code == 0 { 1 } else { code };
            }
            if let Some(shot) = &o.screenshot {
                match screendump(&qmp, shot, None, "png") {
                    Ok(()) => eprintln!("xtask: screenshot in {}", shot.display()),
                    Err(err) => eprintln!("xtask: screenshot failed: {err}"),
                }
            }
            let picture = o.picture.as_ref().map_or(Ok(()), |p| take(&qmp, p));
            if let Err(why) = picture {
                q.kill();
                eprintln!("xtask: saw \"{e}\", but the picture is wrong: {why}");
                break 1;
            }
            eprintln!("xtask: saw \"{e}\"");
            pictured = true;
            if !o.ends_by_key.is_empty() {
                break q.press_key();
            }
            q.kill();
            break 0;
        }
        if let Some((text, within)) = &o.limit_from
            && seen.contains(text.as_str())
        {
            let from = *from.get_or_insert_with(Instant::now);
            if from.elapsed() > *within {
                q.kill();
                let s = within.as_secs();
                eprintln!("xtask: timed out {s} s after \"{text}\"");
                break missed();
            }
        }
        if let Some(deadline) = deadline
            && Instant::now() > deadline
        {
            q.kill();
            eprintln!("xtask: timed out after {} s", o.timeout.unwrap_or_default());
            for a in o.also.iter().filter(|a| !seen.contains(a.as_str())) {
                eprintln!("xtask: no \"{a}\"");
            }
            break missed();
        }
        const PAUSE: Duration = Duration::from_millis(50);
        // How long an answer to a key takes is measured.
        const SOON: Duration = Duration::from_millis(2);
        match (o.cut, &cut_disk) {
            (Some(cut), Some(disk)) => {
                if cut.comes(disk, PAUSE) {
                    q.kill();
                    eprintln!("xtask: killed QEMU once {} was written", cut.what);
                    break 0;
                }
            }
            _ => thread::sleep(if keyed.is_some() { SOON } else { PAUSE }),
        }
    };
    // Reap QEMU and join the reader first, which ends at the end of
    // QEMU's output, so every line the UART showed is in the channel
    // before the last drain. A reader behind QEMU, such as one held up
    // by a slow terminal during `--keep-core`'s dump, loses nothing.
    q.kill();
    if let Some(r) = q.reader.take() {
        let _ = r.join();
    }
    q.take_lines(&mut seen);
    let peer = q.peer.take();
    drop(q);
    if let Some(peer) = peer {
        let tally = peer.end().ok_or("its thread panicked".to_string());
        let judged = tally.and_then(|t| {
            eprintln!("xtask: {}", t.said());
            o.peer.map_or(Ok(()), |check| check(&t))
        });
        if let Err(why) = judged
            && status == 0
        {
            eprintln!("xtask: the link peer: {why}");
            status = 1;
        }
    }
    if by_itself {
        status = o.ended(status, &seen).unwrap_or_else(|why| {
            eprintln!("xtask: {why}");
            1
        });
    }
    // What came while it lingered counts too.
    if status == 0
        && let Some(r) = lines::any_of(&seen, &o.reject)
    {
        eprintln!("xtask: saw \"{r}\" at the end, which fails the run");
        status = 1;
    }
    if status != 0 && !was_only_slow(o, status, &seen) {
        failed_for_good();
    }
    // The kernel's last lines may have come after the status.
    if status == 0
        && !o.ends_by_key.is_empty()
        && let Err(why) = lines::off_by_key(&seen, o.ends_by_key)
    {
        eprintln!("xtask: after the power key: {why}");
        status = 1;
    }
    // QEMU may have ended by itself, whatever it returned.
    if o.picture.is_some() && !pictured {
        eprintln!("xtask: the run ended with no picture that is right");
        if status == 0 {
            status = 1;
        }
    }
    if let Some(from) = from {
        let s = from.elapsed().as_secs_f32();
        eprintln!("xtask: {s:.1} s from the request to the end");
    }
    if o.expect.is_none() {
        eprintln!("xtask: the run ended with status {status}");
    }
    (status, seen)
}

/// Connects to QEMU's QMP socket and reads its greeting. It connects by
/// the socket's name from its directory, as QEMU made it, so a long
/// checkout path never reaches macOS's 104-octet limit on a socket's path.
fn qmp_connect(sock: &Path) -> Result<(UnixStream, BufReader<UnixStream>), String> {
    let s = within(sock.parent().unwrap(), || {
        UnixStream::connect(sock.file_name().unwrap())
    });
    let s = s.map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
    qmp_greeting(&mut r)?;
    Ok((s, r))
}

/// Reads QMP's greeting. An event may come before it, such as the guest's
/// shutdown when that happens just as we connect.
fn qmp_greeting(r: &mut impl BufRead) -> Result<(), String> {
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("QMP closed".into());
        }
        if line.contains("\"QMP\"") {
            return Ok(());
        }
        if !line.contains("\"event\"") {
            return Err(format!("not a QMP greeting: {}", line.trim()));
        }
    }
}

/// Reads QMP's answer to a command, past any events, and returns what it
/// returned: for `human-monitor-command`, the monitor's text, unescaped.
fn qmp_return(r: &mut BufReader<UnixStream>) -> Result<String, String> {
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("QMP closed".into());
        }
        if line.contains("\"error\"") {
            return Err(line.trim().to_string());
        }
        if let Some(at) = line.find("\"return\"") {
            let v = line[at + 8..].trim_start_matches([':', ' ']).trim_end();
            let v = v.strip_suffix('}').unwrap_or(v).trim_end();
            let text = v.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
            return Ok(text.map_or_else(|| v.to_string(), unescape));
        }
    }
}

/// A JSON string's text, for the escapes QEMU's monitor writes.
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = it.by_ref().take(4).collect();
                if let Some(c) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    out.push(c);
                }
            }
            Some(c) => out.push(c),
            None => {}
        }
    }
    out
}

/// Takes the picture `p` until it is right, or [`PICTURE_TRIES`] times. The
/// error is the last try's.
fn take(qmp: &Path, p: &Picture) -> Result<(), String> {
    let once = || {
        // An old file is no picture of this run.
        let _ = fs::remove_file(&p.path);
        screendump(qmp, &p.path, p.device, "ppm")?;
        let file = fs::read(&p.path).map_err(|e| format!("{}: {e}", p.path.display()))?;
        (p.check)(&Ppm::parse(&file)?)
    };
    let mut last = Ok(());
    for i in 0..PICTURE_TRIES {
        if i > 0 {
            thread::sleep(PICTURE_WAIT);
        }
        last = once();
        if last.is_ok() {
            eprintln!("xtask: the picture in {} is right", p.path.display());
            break;
        }
    }
    last.map_err(|e| format!("{e} ({PICTURE_TRIES} tries, {})", p.path.display()))
}

/// The least time between two pictures of a step that waits for the screen
/// ([`lines::SCREEN`]).
const LOOK_AGAIN: Duration = Duration::from_millis(150);

/// The last two pictures of a step that waits for the screen. **A screen is still if it
/// looks like either of them:** a text cursor that blinks may be there in every second
/// picture, when a look takes half as long as it does to blink.
struct Last<T>([Option<T>; 2]);

impl<T> Default for Last<T> {
    fn default() -> Last<T> {
        Last([None, None])
    }
}

impl<T> Last<T> {
    fn has(&self, same: impl Fn(&T) -> bool) -> bool {
        self.0.iter().flatten().any(same)
    }

    fn keep(&mut self, shown: T) {
        self.0.swap(0, 1);
        self.0[0] = Some(shown);
    }

    fn newest(&self) -> Option<&T> {
        self.0[0].as_ref()
    }
}

/// What the screen shows now, in a picture that stays in `path`, and when that was. The
/// kernel arguments say which letters dm has.
fn on_the_screen(qmp: &Path, path: &Path, args: &str) -> Result<(Shown, Instant), String> {
    screendump(qmp, path, None, "ppm")?;
    let at = Instant::now();
    Ok((Shown::read(path, args)?, at))
}

/// Saves the screen of this device, or the first one, through QMP, as `format`:
/// QEMU's `png` or `ppm`.
pub fn screendump(
    sock: &Path,
    out: &Path,
    device: Option<&str>,
    format: &str,
) -> Result<(), String> {
    let device = device.map_or(String::new(), |id| format!(",\"device\":\"{id}\""));
    if let Some(dir) = out.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let (mut s, mut r) = qmp_connect(sock)?;
    let mut line = String::new();
    let out = fs::canonicalize(out.parent().unwrap())
        .map_err(|e| e.to_string())?
        .join(out.file_name().unwrap());
    let path = out
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    for msg in [
        "{\"execute\":\"qmp_capabilities\"}".to_string(),
        format!(
            "{{\"execute\":\"screendump\",\"arguments\":{{\"filename\":\"{path}\",\"format\":\"{format}\"{device}}}}}"
        ),
    ] {
        s.write_all(msg.as_bytes()).map_err(|e| e.to_string())?;
        s.write_all(b"\n").map_err(|e| e.to_string())?;
        loop {
            line.clear();
            if r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                return Err("QMP closed".into());
            }
            if line.contains("\"return\"") {
                break;
            }
            if line.contains("\"error\"") {
                return Err(line.trim().to_string());
            }
        }
    }
    let mut check = [0u8; 4];
    fs::File::open(&out)
        .and_then(|mut f| f.read_exact(&mut check))
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cursor in every second picture stops no step, and a screen that is new each
    /// time isn't still.
    #[test]
    fn a_screen_with_a_cursor_that_blinks_is_still() {
        let stills = |pictures: &[u32]| {
            let mut last = Last::default();
            let mut still = Vec::new();
            for &picture in pictures {
                still.push(last.has(|&l| l == picture));
                last.keep(picture);
            }
            (still, last.newest().copied())
        };
        assert_eq!(stills(&[7, 7]), (vec![false, true], Some(7)));
        assert_eq!(stills(&[7, 8, 7]), (vec![false, false, true], Some(7)));
        assert_eq!(stills(&[7, 8, 9, 7]), (vec![false; 4], Some(7)));
        assert_eq!(stills(&[]), (vec![], None));
    }

    #[test]
    fn a_greeting_may_come_after_an_event() {
        let event = r#"{"timestamp": {"seconds": 1}, "event": "SHUTDOWN"}"#;
        let greeting = r#"{"QMP": {"version": {}, "capabilities": []}}"#;
        let reads = |text: &str| qmp_greeting(&mut text.as_bytes());
        assert_eq!(reads(&format!("{greeting}\n")), Ok(()));
        assert_eq!(reads(&format!("{event}\n{event}\n{greeting}\n")), Ok(()));
        assert_eq!(reads(&format!("{event}\n")), Err("QMP closed".into()));
        assert!(
            reads("{\"return\": {}}\n")
                .unwrap_err()
                .contains("greeting")
        );
    }

    /// A run that missed a limit may be made again only if that is all that its
    /// log shows.
    #[test]
    fn what_was_only_slow() {
        let ready = "user:1: ready monitor run 1\r\n";
        let crash = "user:1: client-b panicked: programs/test-entry/src/client_b.rs:20: a race\r\n";
        let panic = "KERNEL PANIC: a race (kernel/src/main.rs:1)\r\n";
        let o = Options {
            expect: Some("boot complete".into()),
            reject: vec!["late ".into()],
            ..Options::default()
        };
        let slow =
            |o: &Options, status, more: &str| was_only_slow(o, status, &format!("{ready}{more}"));
        assert!(slow(&o, 124, ""));
        // Another status, a line that must not come, and what shows a fault.
        for status in [0, 1, 101, -1] {
            assert!(!slow(&o, status, ""), "{status}");
        }
        for bad in ["late client-b\r\n", panic, crash] {
            assert!(!slow(&o, 124, bad), "{bad}");
        }
        // A run that waits for the panic, or for the program's end.
        let waits = |expect: &str, named: &str| Options {
            expect: Some(expect.into()),
            named: vec![named.into()],
            ..Options::default()
        };
        assert!(slow(&waits("KERNEL PANIC", ""), 124, panic));
        assert!(slow(&waits("done", "client-b panicked: "), 124, crash));
        assert!(!slow(&waits("done", "client-a panicked: "), 124, crash));
    }

    /// One fault in a boot of several runs is enough, before the limit or after.
    /// No other test of this program starts a run.
    #[test]
    fn a_fault_beside_a_missed_limit_counts() {
        assert!(!only_missed_a_limit());
        assert_eq!(missed(), 124);
        assert!(only_missed_a_limit());
        failed_for_good();
        assert!(!only_missed_a_limit());
        missed();
        assert!(!only_missed_a_limit());
    }

    /// The dates are `date -u -r <seconds>`'s.
    #[test]
    fn a_clocks_date_for_qemu() {
        for (seconds, base) in [
            (0, "1970-01-01T00:00:00"),
            (951_827_696, "2000-02-29T12:34:56"),
            (1_798_761_599, "2026-12-31T23:59:59"),
            (1_798_761_600, "2027-01-01T00:00:00"),
            (1_835_395_200, "2028-02-29T00:00:00"),
            (1_835_481_600, "2028-03-01T00:00:00"),
            (4_107_542_400, "2100-03-01T00:00:00"),
        ] {
            assert_eq!(rtc_base(seconds), base);
        }
        assert_eq!(from_build(-5) + 5, from_build(0));
    }

    /// A disk that exists boots what is on it, so nothing that makes a new
    /// one, or says what to put there, goes with it.
    #[test]
    fn a_disk_that_exists_is_booted_as_it_is() {
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        let o = parse("--disk a.img --args x=1 --test-build").unwrap();
        assert_eq!(o.disk.as_deref(), Some(Path::new("a.img")));
        assert_eq!((o.args.as_str(), o.gpt), ("x=1", None));
        for more in [
            "--gpt",
            "--store-size 8",
            "--direct",
            "--images build/other",
        ] {
            for args in [
                format!("--disk a.img {more}"),
                format!("{more} --disk a.img"),
            ] {
                let e = parse(&args).unwrap_err();
                assert!(e.contains("--disk boots what is on the disk"), "{e}");
            }
        }
        assert!(parse("--disk").is_err());
    }

    /// A disk has the same serial number at each boot, whatever leads to it.
    /// Another disk has another one, and a run can say which.
    #[test]
    fn a_disk_has_a_serial_number() {
        let dir = std::env::temp_dir().join(format!("aspis-serial-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [one, two, link] = ["one.img", "two.img", "link.img"].map(|name| dir.join(name));
        fs::write(&one, b"a").unwrap();
        fs::write(&two, b"a").unwrap();
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&one, &link).unwrap();
        let first = serial_of(&one).unwrap();
        assert!(first.len() == 16 && first.bytes().all(|c| c.is_ascii_hexdigit()));
        fs::write(&one, b"written to").unwrap();
        assert_eq!(serial_of(&one).unwrap(), first);
        assert_eq!(serial_of(&link).unwrap(), first);
        assert_ne!(serial_of(&two).unwrap(), first);
        // Of a disk that isn't there yet, whichever way leads to it.
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let later = dir.join("later.img");
        let said = serial_to_be(&later).unwrap();
        assert_eq!(serial_to_be(&link.join("later.img")).unwrap(), said);
        fs::write(&later, b"a").unwrap();
        assert_eq!(serial_of(&later).unwrap(), said);
        assert!(serial_to_be(&dir.join("none").join("later.img")).is_err());
        assert!(serial_to_be(Path::new("/")).is_err());

        let device = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            Options::try_parse(&args).map(|o| boot_device(&o, &one))
        };
        let plain = format!("virtio-blk-pci,{VIRTIO},drive=esp,bootindex=0");
        assert_eq!(device(&[]), Ok(format!("{plain},serial={first}")));
        let given = device(&["--disk-serial", "DISK-2"]);
        assert_eq!(given, Ok(format!("{plain},serial=DISK-2")));
        assert_eq!(device(&["--disk-serial", ""]), Ok(plain));
        for bad in ["123456789012345678901", "a,b=c", "a b", "\u{e9}"] {
            assert!(device(&["--disk-serial", bad]).is_err(), "{bad}");
        }
        fs::remove_dir_all(&dir).unwrap();
        assert!(serial_of(&one).is_err());
    }

    /// The window's picture is a soft one if QEMU can do that, on a Mac alone, and
    /// whoever wants to see each pixel says so. No test opens a window.
    #[test]
    fn a_windows_picture_is_smooth() {
        let soft = window_display(true, true);
        assert_eq!(
            soft,
            format!("{},{SMOOTHS}=on", window_display(true, false))
        );
        for smooth in [true, false] {
            assert!(!window_display(false, smooth).contains(SMOOTHS));
            assert!(window_display(true, smooth).starts_with("cocoa,zoom-to-fit=on"));
        }
        // What QEMU 11.1.3 says about the option, and about one that it lacks.
        let says =
            |what: &str| format!("qemu-system-aarch64: -display cocoa,{SMOOTHS}=ask: {what}\n");
        let has = says("Parameter 'zoom-interpolation' expects 'on' or 'off'");
        assert!(has_switch(&has, SMOOTHS));
        let lacks = says("Parameter 'zoom-interpolation' is unexpected");
        assert!(!has_switch(&lacks, SMOOTHS));
        assert!(!has_switch("", SMOOTHS));

        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        assert!(!parse("--window").unwrap().no_smooth);
        assert!(parse("--window --login --no-smooth").unwrap().no_smooth);
        assert!(parse("--no-smooth").unwrap_err().contains("needs --window"));
    }

    /// The image that shows keys is a test build's, for somebody at a window.
    #[test]
    fn keys_are_shown_in_a_window_alone() {
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        let o = parse("--window --show-keys").unwrap();
        assert!(o.show_keys && o.window && o.flavor == Flavor::Test);
        assert!(!parse("--window").unwrap().show_keys);
        for (args, why) in [
            ("--show-keys", "needs --window"),
            ("--show-keys --window --disk a.img", "can't take --disk"),
            ("--images a --window --show-keys", "can't take --images"),
        ] {
            let e = parse(args).unwrap_err();
            assert!(e.contains(why), "{args}: {e}");
        }
    }

    /// So is the one with the picture.
    #[test]
    fn the_screen_is_shown_in_a_window_alone() {
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        let o = parse("--show-screen --window").unwrap();
        assert!(o.show_screen && !o.show_keys && o.window && o.flavor == Flavor::Test);
        assert!(!parse("--window").unwrap().show_screen);
        for (args, why) in [
            ("--show-screen", "needs --window"),
            ("--show-screen", "boot-test screen-typing`"),
            ("--show-screen --window --disk a.img", "can't take --disk"),
            ("--images a --window --show-screen", "can't take --images"),
            (
                "--show-keys --window --show-screen",
                "can't take --show-screen",
            ),
        ] {
            let e = parse(args).unwrap_err();
            assert!(e.contains(why), "{args}: {e}");
        }
    }

    /// The sizes of a person's screen are those of the GPU's driver, or the
    /// firmware's alone without the GPU, and no other run knows `--no-gpu`.
    #[test]
    fn a_persons_screens_sizes() {
        for shown in ["--show-screen", "--dm", "--login"] {
            the_screens_sizes(&format!("{shown} --window"));
        }
        assert!(Mode::named(PERSONS_SIZE).is_some() && Mode::named(FIRMWARES_SIZE).is_some());
    }

    fn the_screens_sizes(shown: &str) {
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        for size in gpus_sizes().split(", ") {
            let o = parse(&format!("{shown} --resolution {size}")).unwrap();
            assert_eq!(o.resolution.as_deref(), Some(size));
        }
        assert!(parse(&format!("{shown} --no-gpu --resolution 1024x768")).is_ok());
        for (args, why) in [
            (
                format!("{shown} --resolution 800x600"),
                "it has 1920x1200, ",
            ),
            (
                format!("{shown} --no-gpu --resolution 1920x1080"),
                "no other size",
            ),
            ("--no-gpu --window".into(), "for --login, --dm and --show-"),
            ("--no-gpu --window --show-keys".into(), "for --login, --dm"),
        ] {
            let e = parse(&args).unwrap_err();
            assert!(e.contains(why), "{args}: {e}");
        }
        // Another run's is GRUB's to judge.
        assert!(parse("--window --resolution 800x600").is_ok());
    }

    /// The GPU comes before the firmware's screen, or a window shows that one, and
    /// a window's run writes no trace. A plain window has the firmware's alone.
    #[test]
    fn the_gpu_is_the_first_screen() {
        let o = |gpu, window| Options {
            gpu,
            window,
            ..Options::default()
        };
        let all = displays(&o(true, true));
        let at = |all: &[String], name: &str| all.iter().position(|a| a.starts_with(name));
        assert!(at(&all, "virtio-gpu-pci") < at(&all, "ramfb"));
        assert!(at(&all, "virtio-gpu-pci").is_some());
        assert_eq!(at(&all, "-trace"), None);
        assert!(at(&displays(&o(true, false)), "-trace").is_some());
        assert_eq!(displays(&o(false, true)), ["-device", "ramfb"]);
        // The firmware's part of the start has the person's size too.
        let sized = displays(&Options {
            gpus_size: Some(PERSONS_SIZE.into()),
            ..o(true, true)
        });
        assert!(sized[1].ends_with(",xres=1280,yres=1024"), "{sized:?}");
        assert!(!all[1].contains("res="), "{all:?}");
    }

    /// A person hears where a panic's report is, and nobody else does.
    #[test]
    fn where_the_report_is() {
        let o = |gpu, window| Options {
            gpu,
            window,
            ..Options::default()
        };
        let seen = "log\nKERNEL PANIC on core 1\n";
        let place = reports_place(&o(true, true), seen).unwrap();
        assert!(place.contains("second console"), "{place}");
        let place = reports_place(&o(false, true), seen).unwrap();
        assert!(place.ends_with("in the window"), "{place}");
        assert_eq!(reports_place(&o(true, false), seen), None);
        assert_eq!(reports_place(&o(true, true), "log\n"), None);
    }

    /// And the one with dm, which has a disk with a store of its own. So the
    /// stub asks for a passphrase, and xtask types the tests' one by itself.
    #[test]
    fn dm_is_shown_in_a_window_alone() {
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        let o = parse("--window --dm").unwrap();
        assert!(o.dm && o.window && o.flavor == Flavor::Test && !o.ask_passphrase);
        assert_eq!(o.gpt, Some(image::DEFAULT_STORE_MIB));
        assert_eq!(
            parse("--dm --window --store-size 16").unwrap().gpt,
            Some(16)
        );
        let without = parse("--window").unwrap();
        assert!(!without.dm && without.gpt.is_none());
        for (args, why) in [
            ("--dm", "needs --window"),
            ("--dm", "boot-test dm`"),
            ("--dm --window --disk a.img", "can't take --disk"),
            ("--images a --window --dm", "can't take --images"),
            ("--dm --window --show-screen", "can't take --dm"),
            ("--show-keys --window --dm", "can't take --dm"),
            (
                "--dm --window --smp 2",
                "can't take --smp with fewer than 4",
            ),
        ] {
            let e = parse(args).unwrap_err();
            assert!(e.contains(why), "{args}: {e}");
        }
    }

    /// A size that dm takes, for the two that have dm. The kernel's argument is the one
    /// that dm's program reads.
    #[test]
    fn dms_letters_have_a_size() {
        assert_eq!(LETTERS, aspis_dm::look::SIZES);
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        for run in ["--dm", "--login"] {
            let o = parse(&format!("--window {run} --letters 20 --args x=1")).unwrap();
            assert_eq!(o.args, "root.dm.letters=20 x=1");
            assert_eq!(parse(&format!("--window {run}")).unwrap().args, "");
        }
        for (args, why) in [
            ("--letters 20 --window", "for --dm and --login"),
            ("--letters 11 --dm --window", "from 12 to 40"),
            ("--letters 41 --dm --window", "from 12 to 40"),
            ("--letters large --dm --window", "from 12 to 40"),
            ("--dm --window --letters", "--letters"),
        ] {
            let e = parse(args).unwrap_err();
            assert!(e.contains(why), "{args}: {e}");
        }
        let program = include_str!("../../programs/dm/src/work.rs");
        assert!(program.contains("p.text(\"letters\")"));
    }

    /// And the one on which a person logs in, whose disk is its own.
    #[test]
    fn people_log_in_at_a_window_alone() {
        let parse = |s: &str| {
            let args: Vec<String> = s.split_whitespace().map(String::from).collect();
            Options::try_parse(&args)
        };
        let o = parse("--window --login").unwrap();
        assert!(o.login && o.window && !o.new_realm && !o.ask_passphrase);
        assert_eq!((o.flavor, o.gpt, o.disk), (Flavor::Test, None, None));
        assert!(parse("--login --new-realm --window").unwrap().new_realm);
        let o = parse("--window --login --font-disk a.img").unwrap();
        assert_eq!(o.font_disk, Some("a.img".into()));
        // Whoever wants to type the disk's passphrase too may.
        let o = parse("--window --login --ask-passphrase").unwrap();
        assert!(o.login && o.ask_passphrase);
        for (args, why) in [
            ("--login", "needs --window"),
            ("--login", "boot-test login-window`"),
            ("--login --window --disk a.img", "can't take --disk"),
            ("--images a --window --login", "can't take --images"),
            ("--dm --window --login", "can't take --login"),
            ("--login --window --show-keys", "can't take --login"),
            ("--login --window --gpt", "can't take --gpt"),
            ("--login --window --store-size 16", "can't take --gpt"),
            ("--login --window --disk-serial A-1", "another machine"),
            ("--login --window --smp 2", "with fewer than 4"),
            ("--window --new-realm", "needs --window --login"),
            ("--window --dm --font-disk a.img", "needs --window --login"),
            ("--window --login --font-disk", "needs a value"),
            ("--window --dm --new-realm", "needs --window --login"),
        ] {
            let e = parse(args).unwrap_err();
            assert!(e.contains(why), "{args}: {e}");
        }
    }

    /// The firmware's keyboard comes before ASPIS's, or QEMU gives the keys of
    /// the disk's passphrase to one that nobody reads.
    #[test]
    fn the_firmwares_keyboard_is_the_first() {
        let all: Vec<String> = keyboards().collect();
        let at = |name: &str| all.iter().position(|a| a.starts_with(name)).unwrap();
        assert!(at("qemu-xhci") < at("usb-kbd"));
        assert!(at("usb-kbd") < at("virtio-keyboard-pci"));
        assert!(
            all.iter()
                .filter(|a| a.starts_with("virtio-"))
                .all(|a| a.contains(VIRTIO))
        );
    }

    #[test]
    fn a_block_driver_is_there_by_its_whole_name() {
        let help = "Supported formats: blkdebug blklogwrites blkverify\nSupported formats \
                    (read-only): bochs\n";
        assert!(has_format(help, WRITE_LOG));
        assert!(!has_format(
            "Supported formats: blkdebug xblklogwrites\n",
            WRITE_LOG
        ));
        assert!(!has_format("", WRITE_LOG));
    }
}
