// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! A passphrase that the machine keeps, so that a node starts without a person
//! (ADR 0110, rule 5). The boot finds it in the settings of the board's own
//! bootloader and hands it on in the page for the disk's key, behind what the
//! storage server uses. The unlock service tries it, and clears it once the page is
//! as it stays.
//!
//! | Octets from [`AT`] | What |
//! |---|---|
//! | 0-7 | `ASPISKPT` |
//! | 8 | The length |
//! | 9-15 | Zeros |
//! | 16 on | The passphrase, and zeros |

use zeroize::Zeroize;

/// The least and the most characters of a passphrase (`crate::phrase`, which this
/// has to do without).
const LEAST: usize = 15;
const MOST: usize = 128;
#[cfg(feature = "passphrase")]
const _: () = assert!(LEAST == crate::phrase::LEAST && MOST == crate::phrase::MOST);

/// Where it is in the page.
pub const AT: usize = 2_048;
pub const LEN: usize = HEAD + MOST;
const HEAD: usize = 16;
const MAGIC: [u8; 8] = *b"ASPISKPT";
/// What the line of the settings begins with.
pub const NAME: &[u8] = b"ASPIS_PASSPHRASE=";

fn is_phrase(phrase: &[u8]) -> bool {
    (LEAST..=MOST).contains(&phrase.len()) && phrase.iter().all(|c| matches!(c, b' '..=b'~'))
}

/// The passphrase in a text of settings, one to a line: the last there is.
/// `None` if there is none that could be one.
pub fn find(settings: &[u8]) -> Option<&[u8]> {
    let mut lines = settings.split(|&c| c == b'\n').rev();
    let line = lines.find_map(|line| line.strip_prefix(NAME))?;
    let phrase = line.strip_suffix(b"\r").unwrap_or(line);
    is_phrase(phrase).then_some(phrase)
}

/// Puts a passphrase into its place, which is of zeros.
pub fn put(place: &mut [u8; LEN], phrase: &[u8]) {
    if !is_phrase(phrase) {
        return;
    }
    let (head, rest) = place.split_at_mut(HEAD);
    for (to, from) in rest.iter_mut().zip(phrase) {
        *to = *from;
    }
    head[8] = phrase.len() as u8;
    head[..8].copy_from_slice(&MAGIC);
}

/// A passphrase out of its place. It clears itself when it goes.
pub struct Kept {
    octets: [u8; LEN],
}

/// It prints no passphrase.
impl core::fmt::Debug for Kept {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Kept(..)")
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.octets.zeroize();
    }
}

impl Kept {
    /// What `read` puts into the place it gets, if that is a passphrase.
    pub fn read(read: impl FnOnce(&mut [u8; LEN])) -> Option<Kept> {
        let mut kept = Kept { octets: [0; LEN] };
        read(&mut kept.octets);
        let good = kept.octets[..8] == MAGIC && is_phrase(kept.phrase());
        good.then_some(kept)
    }

    pub fn phrase(&self) -> &[u8] {
        let len = usize::from(self.octets[8]).min(MOST);
        &self.octets[HEAD..HEAD + len]
    }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    const PHRASE: &[u8] = b"bench otter violin candle";

    fn settings(line: &str) -> Vec<u8> {
        std::format!("[all]\nBOOT_UART=1\n{line}\nSIGNED_BOOT=1\n").into_bytes()
    }

    #[test]
    fn it_is_found_among_the_settings() {
        for line in [
            "ASPIS_PASSPHRASE=bench otter violin candle",
            "ASPIS_PASSPHRASE=bench otter violin candle\r",
            "ASPIS_PASSPHRASE=another one, before it\nASPIS_PASSPHRASE=bench otter violin candle",
        ] {
            assert_eq!(find(&settings(line)), Some(PHRASE), "{line}");
        }
        for line in [
            "",
            "ASPIS_PASSPHRASE=",
            "ASPIS_PASSPHRASE=too short",
            "ASPIS_PASSPHRASE=no tab\tis printable",
            " ASPIS_PASSPHRASE=bench otter violin candle",
            "#ASPIS_PASSPHRASE=bench otter violin candle",
        ] {
            assert_eq!(find(&settings(line)), None, "{line}");
        }
        assert_eq!(find(&[]), None);
        let long = [NAME, &[b'x'; MOST + 1]].concat();
        assert_eq!(find(&long), None);
        assert_eq!(find(&long[..long.len() - 1]).map(<[u8]>::len), Some(MOST));
    }

    #[test]
    fn it_goes_through_its_place() {
        for phrase in [PHRASE, &[b'~'; MOST], &[b' '; LEAST]] {
            let mut place = [0; LEN];
            put(&mut place, phrase);
            let kept = Kept::read(|to| *to = place).expect("a passphrase");
            assert_eq!(kept.phrase(), phrase);
        }
        let mut place = [0; LEN];
        put(&mut place, b"too short");
        assert_eq!(place, [0; LEN]);
        assert!(Kept::read(|_| {}).is_none());
        // Whatever is there, nothing is read that isn't.
        put(&mut place, PHRASE);
        for (at, octet) in [(0, b'a'), (8, 0), (8, 255), (8, 26), (20, 0x1b)] {
            let mut wrong = place;
            wrong[at] = octet;
            assert!(Kept::read(|to| *to = wrong).is_none(), "{at} {octet}");
        }
    }
}
