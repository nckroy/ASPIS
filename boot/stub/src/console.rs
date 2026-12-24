// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The firmware's console, as the prompt uses it (`aspis_unlock::Console`):
//! the keyboard and the serial line for the keys, and the screen and the
//! serial line for the text.

use aspis_seal::prompt::{ConsoleError, Key};
use uefi::proto::console::text::Key as Pressed;
use uefi::{CStr16, boot, system, table};

/// How many keys that were pressed before the prompt are thrown away at the
/// most, so that a key that is stuck, or a serial line that floods, can't
/// hold the prompt up for good.
const MOST_DROPPED: usize = 1024;

/// The console. There is one, and none after boot services.
pub struct Console {
    can_type: bool,
}

impl Console {
    /// The console. Some firmware gives a null pointer to type on, without a
    /// keyboard and a serial line, and `uefi` would panic on it.
    pub fn new() -> Self {
        let can_type = table::system_table_raw().is_some_and(|table| {
            // SAFETY: the system table is there for as long as the stub runs.
            !unsafe { table.as_ref() }.stdin.is_null()
        });
        Self { can_type }
    }
}

/// The next key, if one was pressed.
fn pressed() -> Result<Option<Key>, ConsoleError> {
    let key = system::with_stdin(|stdin| stdin.read_key()).map_err(|_| ConsoleError)?;
    Ok(key.map(|key| match key {
        // The firmware gives this for a key without a character.
        Pressed::Printable(c) if u16::from(c) == 0 => Key::Other,
        Pressed::Printable(c) => Key::Char(c.into()),
        Pressed::Special(_) => Key::Other,
    }))
}

impl aspis_unlock::Console for Console {
    fn can_type(&self) -> bool {
        self.can_type
    }

    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        // Some drivers forget their keys at a reset, and some don't.
        let _ = system::with_stdin(|stdin| stdin.reset(false));
        for _ in 0..MOST_DROPPED {
            if pressed()?.is_none() {
                break;
            }
        }
        Ok(())
    }

    fn key(&mut self) -> Result<Key, ConsoleError> {
        loop {
            if let Some(key) = pressed()? {
                return Ok(key);
            }
            let event = system::with_stdin(|stdin| stdin.wait_for_key_event());
            let event = event.map_err(|_| ConsoleError)?;
            boot::wait_for_event(&[event]).map_err(|_| ConsoleError)?;
        }
    }

    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        // Each piece with the zero at its end that the firmware wants.
        let mut piece = [0u16; 65];
        let mut left = text.chars();
        loop {
            let mut len = 0;
            for (to, c) in piece[..64].iter_mut().zip(left.by_ref()) {
                *to = u16::try_from(u32::from(c)).unwrap_or(u16::from(b'?'));
                len += 1;
            }
            if len == 0 {
                return Ok(());
            }
            piece[len] = 0;
            let text = CStr16::from_u16_with_nul(&piece[..=len]).map_err(|_| ConsoleError)?;
            system::with_stdout(|stdout| stdout.output_string(text)).map_err(|_| ConsoleError)?;
        }
    }
}
