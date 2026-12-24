// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether a node's stored names came through its restarts (C23b; ADR 0078,
//! rule 11).
//!
//! The client `kept` of the boot test makes a fixed row of changes, and says
//! `made N` once change N has its answer. Each of its runs reads what is
//! there, and says `found N`: that is the tree after change N
//! (`programs/test-entry/src/names/kept.rs`). So every number that is found is
//! the last one made, or one more: that change was made, and its answer or its
//! line was lost with the run.

/// The lines, up to the number.
const FOUND: &str = "kept: found ";
const MADE: &str = "kept: made ";
/// What the client says when it stops making changes, which has no number of a
/// change in it.
const ALL: &str = "all of its ";

/// How far the client's changes have come, over all boots of a disk.
#[derive(Clone, Debug, Default)]
pub struct Kept {
    /// The last change that is known to be made.
    last: Option<u32>,
    /// What the first run of the last boot found.
    found: Option<u32>,
}

impl Kept {
    /// Reads what the disk's next boot showed.
    pub fn boot(&mut self, seen: &str) -> Result<(), String> {
        let (mut runs, mut made) = (0, 0);
        self.found = None;
        // QEMU may be killed in the middle of a line, and of a number.
        let whole = seen.split_inclusive('\n').filter(|l| l.ends_with('\n'));
        for line in whole.map(str::trim_end) {
            if let Some(n) = number(line, FOUND)? {
                let right = match self.last {
                    None => n == 0,
                    Some(last) => n == last || n == last + 1,
                };
                if !right {
                    let last = self.last.map_or("none".into(), |n| n.to_string());
                    return Err(format!(
                        "\"{line}\", and the last change with an answer was {last}"
                    ));
                }
                runs += 1;
                self.last = Some(n);
                self.found = self.found.or(self.last);
            } else if let Some(n) = number(line, MADE)? {
                // It makes them in order, so this holds unless a line is lost.
                if self.last.is_none_or(|last| n != last + 1) {
                    return Err(format!("\"{line}\" after change {:?}", self.last));
                }
                made += 1;
                self.last = Some(n);
            }
        }
        eprintln!(
            "xtask: kept: {runs} runs, {made} changes, the last {:?}",
            self.last
        );
        match runs {
            0 => Err(format!("no \"{FOUND}\"")),
            _ => Ok(()),
        }
    }
}

impl Kept {
    /// What a disk is held to that lost its power one flush of a change before
    /// the one that this boot found: that change may be on it or not, and every
    /// one before it is. A change that isn't had no answer by then, since an
    /// answer comes after the last flush.
    pub fn before_the_last(&self) -> Kept {
        Kept {
            last: self.found.map(|n| n.saturating_sub(1)),
            found: None,
        }
    }
}

/// The number in a line that has `what`.
fn number(line: &str, what: &str) -> Result<Option<u32>, String> {
    match line.split_once(what) {
        Some((_, rest)) if !rest.starts_with(ALL) => {
            let n = rest.parse();
            n.map(Some).map_err(|e| format!("\"{line}\": {e}"))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The boots of a disk, each as the numbers of its lines: what was found,
    /// and what was made after that.
    fn judge(boots: &[&[(u32, &[u32])]]) -> Result<(), String> {
        let mut kept = Kept::default();
        for runs in boots {
            let mut seen = String::from("[    1.2] names: start: read 3 directories\r\n");
            for (found, made) in *runs {
                seen += &format!("[    2.0] {FOUND}{found}\r\n");
                for n in *made {
                    seen += &format!("[    2.1] {MADE}{n}\r\n");
                }
            }
            seen += "kept: made all of its 45\r\n";
            kept.boot(&seen)?;
        }
        Ok(())
    }

    #[test]
    fn what_was_answered_is_there() {
        // With one more, whose answer was lost.
        assert_eq!(
            judge(&[&[(0, &[1, 2]), (2, &[3]), (4, &[])], &[(4, &[5])]]),
            Ok(())
        );
        assert_eq!(judge(&[&[(0, &[])], &[(1, &[])]]), Ok(()));
        for bad in [
            // One is lost: in a restart, and in a reboot.
            &[&[(0, &[1, 2][..]), (1, &[][..])][..]][..],
            &[&[(0, &[1, 2])], &[(1, &[])]],
            // All are.
            &[&[(0, &[1, 2])], &[(0, &[])]],
            // Two more than were answered, since one is made at a time.
            &[&[(0, &[1, 2])], &[(4, &[])]],
            // The first boot of a disk that isn't empty.
            &[&[(3, &[])]],
            // A line is missing.
            &[&[(0, &[1, 3])]],
            // The client never came.
            &[&[(0, &[])], &[]],
        ] {
            assert!(judge(bad).is_err(), "{bad:?}");
        }
    }

    /// A line that the end of QEMU cut off says nothing. The next boot may find
    /// its change, as any whose line was lost.
    #[test]
    fn a_line_that_was_cut_is_none() {
        let whole = format!("{FOUND}0\r\n{MADE}1\r\n{MADE}2\r\n");
        for cut in [
            format!("{MADE}"),
            format!("{MADE}1"),
            format!("{MADE}3"),
            format!("{MADE}3\r"),
            format!("{FOUND}"),
        ] {
            for (found, right) in [(1, false), (2, true), (3, true), (4, false)] {
                let mut kept = Kept::default();
                kept.boot(&format!("{whole}{cut}"))
                    .expect("its whole lines");
                let next = kept.boot(&format!("{FOUND}{found}\r\n"));
                assert_eq!(next.is_ok(), right, "{cut:?}, {found}");
            }
        }
    }

    /// A disk from before the last flush may lack the change that the boot
    /// before found, and no other.
    #[test]
    fn an_earlier_disk_lacks_one_change_at_most() {
        let mut kept = Kept::default();
        let boot = |of: &mut Kept, found: u32, made: u32| {
            of.boot(&format!("{FOUND}{found}\r\n{MADE}{made}\r\n"))
        };
        boot(&mut kept, 0, 1).unwrap();
        // What it made after that isn't on the other disk.
        boot(&mut kept, 2, 3).unwrap();
        for (found, right) in [(0, false), (1, true), (2, true), (3, false)] {
            let mut other = kept.before_the_last();
            assert_eq!(boot(&mut other, found, found + 1).is_ok(), right, "{found}");
        }
    }

    /// The lines are the client's.
    #[test]
    fn the_client_says_these() {
        let text = include_str!("../../programs/test-entry/src/names/kept.rs");
        for (what, of) in [
            (FOUND, "{from}"),
            (MADE, "{n}"),
            (MADE, "all of its {more}"),
        ] {
            let said = what.strip_prefix("kept: ").expect("its name");
            assert!(
                text.contains(&format!("say!(p, \"{said}{of}\")")),
                "{said}{of}"
            );
        }
    }
}
