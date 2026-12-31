// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The font files in `assets/fonts` (ADR 0034). The kernel's console takes
//! pictures of letters from them (`atlases` in `main.rs`). An image whose
//! programs read fonts gets the files themselves, as data entries.

use std::fs;
use std::path::Path;

use crate::{fail, root};

/// The fonts that an image can have: the name in the image, and the file. The
/// boot manifest's tables have the same names
/// (`tools/boot-manifest/src/entries/fonts.rs`).
const FONTS: [(&str, &str); 4] = [
    ("noto-sans-mono-regular.ttf", "NotoSansMono-Regular.ttf"),
    ("noto-sans-mono-bold.ttf", "NotoSansMono-Bold.ttf"),
    ("noto-sans-math-regular.ttf", "NotoSansMath-Regular.ttf"),
    (
        "noto-sans-symbols-regular.ttf",
        "NotoSansSymbols-Regular.ttf",
    ),
];

/// A data entry of an initial image: its name and its octets.
pub type Data = (&'static str, Vec<u8>);

/// The fonts as data entries, each checked against `fonts.lock`.
pub fn data() -> Vec<Data> {
    let mut files = verified(&root().join("assets/fonts")).unwrap_or_else(|e| fail(e));
    FONTS
        .iter()
        .map(|(name, file)| {
            let at = files.iter().position(|(f, _)| f == file);
            let at = at.unwrap_or_else(|| fail(format!("fonts.lock lists no {file}")));
            (*name, files.swap_remove(at).1)
        })
        .collect()
}

/// Reads every font file that `fonts.lock` lists, and checks it against its
/// SHA-512, before the build uses it (ADR 0034, rule 1).
pub fn verified(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let lock =
        fs::read_to_string(dir.join("fonts.lock")).map_err(|e| format!("fonts.lock: {e}"))?;
    let value = |line: &str, key: &str| {
        line.strip_prefix(key)
            .and_then(|r| r.trim_start().strip_prefix('='))
            .map(|r| r.trim().trim_matches('"').to_string())
    };
    let mut file: Option<String> = None;
    let mut checked = Vec::new();
    for line in lock.lines().map(str::trim) {
        if line == "[[font]]" {
            file = None;
        } else if let Some(f) = value(line, "file") {
            file = Some(f);
        } else if let Some(want) = value(line, "sha512") {
            let name = file.take().ok_or("fonts.lock: a sha512 before its file")?;
            let bytes = fs::read(dir.join(&name)).map_err(|e| format!("{name}: {e}"))?;
            let got: String = initfs::image_digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if got != want {
                return Err(format!("{name} doesn't match its SHA-512 in fonts.lock"));
            }
            checked.push((name, bytes));
        }
    }
    match checked.is_empty() {
        true => Err("fonts.lock lists no fonts".into()),
        false => Ok(checked),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The files go into an image as they are in the repository, under names
    /// that an image takes.
    #[test]
    fn the_fonts_are_the_files() {
        let all = data();
        assert_eq!(all.len(), FONTS.len());
        for ((name, octets), (_, file)) in all.iter().zip(FONTS) {
            assert!(initfs::is_valid_name(name), "{name}");
            let there = fs::read(root().join("assets/fonts").join(file)).unwrap();
            assert!(*octets == there, "{file}");
            assert_eq!(octets[..4], [0, 1, 0, 0], "{file} has TrueType outlines");
        }
    }

    #[test]
    fn a_changed_font_is_refused() {
        let dir = std::env::temp_dir().join(format!("aspis-fonts-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let of = |lock: &str| {
            fs::write(dir.join("fonts.lock"), lock).unwrap();
            verified(&dir).map(|all| all.len())
        };
        fs::write(dir.join("a.ttf"), b"a font").unwrap();
        let sum: String = initfs::image_digest(b"a font")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let lock = format!("[[font]]\nfile = \"a.ttf\"\nsha512 = \"{sum}\"\n");
        assert_eq!(of(&lock), Ok(1));
        assert!(of("").is_err());
        assert!(of(&format!("sha512 = \"{sum}\"\n")).is_err());
        assert!(of(&lock.replace("a.ttf", "b.ttf")).is_err());
        fs::write(dir.join("a.ttf"), b"another").unwrap();
        assert!(of(&lock).unwrap_err().contains("doesn't match"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
