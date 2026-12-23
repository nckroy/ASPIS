// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A recovery key as a person types it: 64 hexadecimal digits, among which
//! spaces and hyphens don't count. **This isn't the realm's form of it yet.**
//! The program that will show a recovery key to its owner decides that form,
//! and this one then follows it.

use aspis_keys::RecoveryKey;
use aspis_seal::Phrase;
use zeroize::Zeroizing;

/// What to say of a line that isn't one. It doesn't repeat any of it.
pub const FORM: &str = "a recovery key has 64 hexadecimal digits, with spaces or hyphens between \
                        them if you like, in 128 characters at most";

/// Reads a typed line. A [`Phrase`] holds up to 128 characters, so there is
/// room for a space or a hyphen between any two digits.
pub fn read(line: &Phrase) -> Option<RecoveryKey> {
    let mut octets = Zeroizing::new([0; 32]);
    let mut digits = 0;
    let line = line.as_bytes()?;
    for c in line.iter().filter(|c| !matches!(c, b' ' | b'-')) {
        let digit = char::from(*c).to_digit(16)? as u8;
        let to = octets.get_mut(digits / 2)?;
        *to = *to << 4 | digit;
        digits += 1;
    }
    (digits == 64).then(|| RecoveryKey::new(&octets)).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(text: &str) -> Option<[u8; 32]> {
        let mut line = Phrase::new();
        assert!(text.chars().all(|c| line.push(c)));
        read(&line).map(|key| *key.octets())
    }

    #[test]
    fn a_typed_recovery_key() {
        let want: [u8; 32] = core::array::from_fn(|i| (i * 7 + 0x1b) as u8);
        let digits: String = want.iter().map(|o| format!("{o:02x}")).collect();
        let every = |n: usize, by: &str| {
            let digits: Vec<char> = digits.chars().collect();
            let groups: Vec<String> = digits.chunks(n).map(String::from_iter).collect();
            groups.join(by)
        };
        for good in [
            digits.clone(),
            digits.to_uppercase(),
            every(4, " "),
            every(8, "-"),
            every(1, " "),
            format!("  {}-", every(16, " - ")),
        ] {
            assert_eq!(of(&good), Some(want), "{good}");
        }
        for wrong in [
            digits[..63].to_string(),
            format!("{digits}0"),
            format!("{digits}00"),
            digits.replacen('b', "g", 1),
            digits.replacen('b', "_b", 1),
            format!("0x{}", &digits[2..]),
            // More characters than a line holds.
            format!("{digits}{}", " ".repeat(65)),
            String::new(),
            "-".repeat(64),
            // No key is zeros.
            "0".repeat(64),
        ] {
            assert_eq!(of(&wrong), None, "{wrong}");
        }
    }
}
