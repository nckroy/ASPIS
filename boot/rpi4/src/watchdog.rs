// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The board's watchdog, which the firmware leaves running if `config.txt` asks for it
//! (`kernel_watchdog_timeout`), so that a loader that hangs is reset. Nothing in the kernel or in the
//! initial image pets it, so whoever goes on from the loader has to have it off.

/// The register that says what a run-out watchdog does (RSTC), as Trusted Firmware-A has it
/// (`plat/rpi/common/rpi3_pm.c`): that is in bits 4 and 5, and a write needs a password.
pub trait Control {
    fn read(&self) -> u32;
    fn write(&self, value: u32);
}

const RESETS: u32 = 3 << 4;
const PASSWORD: u32 = 0x5a << 24;

/// Has the watchdog do nothing when it runs out.
pub fn off(control: &impl Control) {
    control.write(PASSWORD | control.read() & 0xff_ffff & !RESETS);
}

/// Goes on to the kernel by `enter`, with the watchdog off. **The loader has no other way there,** whatever
/// it found on the card and whether or not it asked for a passphrase: a test looks for one.
pub fn off_and<T>(control: &impl Control, enter: impl FnOnce() -> T) -> T {
    off(control);
    enter()
}
