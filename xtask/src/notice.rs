// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every boot shows the version's name, the copyright line and the rights
//! legend, on the serial line and on the screen, before the first server says
//! anything (ADR 0023, rule 5; ADR 0101, rule 4). The words come from
//! `aspis-version`, as the kernel's do, and that crate's tests hold them to
//! the accepted text.

use crate::ppm::Ppm;
use crate::screen_text::Reader;
use crate::{CONSOLE_BACKGROUND, PANIC_BACKGROUND, TITLE_BACKGROUND};
use aspis_version::{NAME, WIDTH};

/// How the kernel's lines of the notice begin on the serial line.
const KERNEL: &str = "kernel: ";
/// How a server's lines begin there: `klog::USER_TAG`.
pub const SERVER: &str = "user:";
/// The end of the boot stub's last line.
const STUBS_LAST: &str = "entering the kernel";
/// The last sentence of a panic report on the screen: `kernel/src/main.rs`'s
/// `panic`.
const REPORTS_LAST: &str = "The node has stopped. The report is also on the serial console.";

/// The notice's lines on a console with so many columns.
fn lines(columns: usize) -> Vec<String> {
    let lines = aspis_version::lines(WIDTH.min(columns));
    lines.map(|l| l.to_string()).collect()
}

/// Where the lines `want` stand in `text`: each once, one after the other.
fn once_together(text: &[&str], want: &[String]) -> Result<usize, String> {
    for w in want {
        let n = text.iter().filter(|t| *t == w).count();
        if n != 1 {
            return Err(format!("\"{w}\" {n} times, not once"));
        }
    }
    let found = text
        .windows(want.len())
        .position(|t| t.iter().zip(want).all(|(t, w)| t == w));
    found.ok_or("the notice's lines don't follow each other".into())
}

/// What is wrong with the notice on the serial line of one boot, if anything:
/// the kernel's first line has the version's name, and the whole notice comes
/// once, before any server's line.
pub fn on_the_serial_line(seen: &str) -> Result<(), String> {
    let text: Vec<&str> = seen.lines().map(str::trim_end).collect();
    let at = once_on_the_serial_line(&text)?;
    match text[..at].iter().find(|l| l.starts_with(SERVER)) {
        Some(l) => Err(of(format!("a server was before it: \"{l}\""))),
        None => Ok(()),
    }
}

/// [`on_the_serial_line`] for the in-QEMU tests, some of which run before the
/// notice and write lines as a server's.
pub fn among_the_tests(seen: &str) -> Result<(), String> {
    let text: Vec<&str> = seen.lines().map(str::trim_end).collect();
    once_on_the_serial_line(&text).map(drop)
}

fn of(why: String) -> String {
    format!("the notice on the serial line: {why}")
}

/// Where the notice begins, if the name is in the kernel's first line and the
/// whole notice is there once.
fn once_on_the_serial_line(text: &[&str]) -> Result<usize, String> {
    let stub = text.iter().rposition(|l| l.ends_with(STUBS_LAST));
    let first = stub.and_then(|at| text.get(at + 1)).unwrap_or(&"");
    if !first.starts_with(&format!("{KERNEL}{NAME}: ")) {
        return Err(of(format!("the kernel's first line is \"{first}\"")));
    }
    let want: Vec<_> = lines(WIDTH)
        .iter()
        .map(|l| format!("{KERNEL}{l}"))
        .collect();
    once_together(text, &want).map_err(of)
}

/// What is wrong with a picture of the kernel's console, if anything: the
/// title begins with the version's name, and the whole notice is there once.
pub fn on_the_screen(p: &Ppm, letters: &Reader) -> Result<(), String> {
    // The title is a quarter of a cell down, and a cell in.
    let title = letters.rows(p, TITLE_BACKGROUND, letters.cell.1 / 4);
    let title = title.first().map_or("", String::as_str);
    if !title.starts_with(&format!(" {NAME}  ")) {
        return Err(format!("the title is \"{title}\", without \"{NAME}\""));
    }
    let rows = letters.rows(p, CONSOLE_BACKGROUND, 0);
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    let want = lines(p.width / letters.cell.0);
    once_together(&rows, &want)
        .map(drop)
        .map_err(|e| format!("the notice on the screen: {e}"))
}

/// What is wrong with a picture of a panic report, if anything: it is there to
/// its last sentence, and nothing of the notice is left.
pub fn gave_way_to_the_report(p: &Ppm, letters: &Reader) -> Result<(), String> {
    let report = letters.rows(p, PANIC_BACKGROUND, 0);
    let n = report.iter().filter(|r| *r == REPORTS_LAST).count();
    if n != 1 {
        return Err(format!(
            "\"{REPORTS_LAST}\" {n} times on the screen, not once"
        ));
    }
    let log = letters.rows(p, CONSOLE_BACKGROUND, 0);
    let want = lines(p.width / letters.cell.0);
    match report.iter().chain(&log).find(|r| want.contains(r)) {
        Some(line) => Err(format!("the notice is still there: \"{line}\"")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen_text::testing::{Canvas, letters};

    /// The serial line of a boot, around the notice's lines `notice`.
    fn boot(notice: &[String]) -> String {
        let notice: String = notice.iter().map(|l| format!("kernel: {l}\n")).collect();
        format!(
            "UEFI firmware\r\naspis stub: kernel at 0x75a00000, entering the kernel\r\n\
             kernel: {NAME}: first light\nboot: stub 0.1\nsmp: 4 of 4 cores online\n\
             {notice}user:1: the root server starts: 4 cores online\n"
        )
    }

    /// Every way to spoil the notice that a check must see.
    fn spoiled() -> Vec<(&'static str, Vec<String>)> {
        let whole = lines(WIDTH);
        let with = |f: &dyn Fn(&mut Vec<String>)| {
            let mut l = whole.clone();
            f(&mut l);
            l
        };
        let mut all = vec![
            ("left out", vec![]),
            ("twice", [whole.clone(), whole.clone()].concat()),
            ("a line in between", with(&|l| l.insert(2, "x".into()))),
            ("out of order", with(&|l| l.swap(1, 2))),
            ("no β", with(&|l| l[0] = aspis_version::NAME_ASCII.into())),
            (
                "a word less",
                with(&|l| l[3] = l[3].replacen("Use, ", "", 1)),
            ),
            (
                "the title at the left",
                with(&|l| l[2] = l[2].trim().into()),
            ),
        ];
        for i in 0..whole.len() {
            all.push(("a line less", with(&|l| drop(l.remove(i)))));
            all.push(("a letter less", with(&|l| _ = l[i].pop())));
        }
        all
    }

    #[test]
    fn the_notice_is_found_on_the_serial_line() {
        let whole = lines(WIDTH);
        assert!(whole.len() > 5 && whole[0] == NAME);
        let good = boot(&whole);
        assert_eq!(on_the_serial_line(&good), Ok(()));
        assert_eq!(on_the_serial_line(&good.replace('\n', "\r\n")), Ok(()));
        // A test that ends before any server.
        let alone = good.split("user:").next().unwrap();
        assert_eq!(on_the_serial_line(alone), Ok(()));
        for (how, notice) in spoiled() {
            assert!(on_the_serial_line(&boot(&notice)).is_err(), "{how}");
        }
        // After a server's line.
        let early = "cores online\nuser:7: early\nkernel: ";
        let late = good.replacen("cores online\nkernel: ", early, 1);
        assert_ne!(late, good);
        assert!(on_the_serial_line(&late).unwrap_err().contains("early"));
        // A test may write such a line, and must have the whole notice too.
        assert_eq!(among_the_tests(&late), Ok(()));
        for (how, notice) in spoiled() {
            assert!(among_the_tests(&boot(&notice)).is_err(), "{how}");
        }
        // No name in the first line, or no kernel.
        for (from, to) in [
            (format!("{NAME}: first"), "ASPIS 0.1.0: first"),
            (format!("kernel: {NAME}: first light\n"), ""),
            ("entering the kernel".into(), "stops"),
        ] {
            let bad = good.replacen(&from, to, 1);
            assert_ne!(bad, good);
            assert!(on_the_serial_line(&bad).is_err(), "{to}");
        }
        assert!(on_the_serial_line("").is_err());
    }

    /// A console of 80 columns with a title and the notice's lines.
    fn console(title: &str, notice: &[String]) -> Ppm {
        let r = letters();
        let (w, h) = r.cell;
        let mut c = Canvas::new(80 * w, 40 * h, CONSOLE_BACKGROUND);
        c.fill(0..h + h / 2, TITLE_BACKGROUND);
        c.write(&r, (w, h / 4), title, TITLE_BACKGROUND, 0);
        c.write(&r, (68 * w, h / 4), "first light", TITLE_BACKGROUND, 0);
        c.write(&r, (0, 3 * h), "a warning", CONSOLE_BACKGROUND, 1);
        for (i, l) in notice.iter().enumerate() {
            c.write(&r, (0, (5 + i) * h), l, CONSOLE_BACKGROUND, 0);
        }
        c.picture()
    }

    #[test]
    fn the_notice_is_found_on_the_screen() {
        let r = letters();
        let whole = lines(WIDTH);
        assert_eq!(on_the_screen(&console(NAME, &whole), &r), Ok(()));
        for (how, notice) in spoiled() {
            let p = console(NAME, &notice);
            assert!(on_the_screen(&p, &r).is_err(), "{how}");
        }
        for title in ["", "ASPIS 0.1.0", "ASPIS SR", &format!("{NAME}1")] {
            let e = on_the_screen(&console(title, &whole), &r).unwrap_err();
            assert!(e.starts_with("the title is"), "{e}");
        }
    }

    #[test]
    fn a_report_that_is_cut_or_leaves_the_notice_is_seen() {
        let r = letters();
        let (w, h) = r.cell;
        let report = |last: &str, left: Option<[u8; 3]>| {
            let mut c = Canvas::new(80 * w, 20 * h, PANIC_BACKGROUND);
            c.fill(0..3 * h, TITLE_BACKGROUND);
            c.write(&r, (0, 4 * h), "KERNEL PANIC", PANIC_BACKGROUND, 0);
            c.write(&r, (0, 9 * h), last, PANIC_BACKGROUND, 0);
            if let Some(on) = left {
                c.fill(11 * h..12 * h, on);
                c.write(&r, (0, 11 * h), &lines(80)[1], on, 0);
            }
            gave_way_to_the_report(&c.picture(), &r)
        };
        assert_eq!(report(REPORTS_LAST, None), Ok(()));
        assert!(report("", None).is_err());
        assert!(report(&REPORTS_LAST[..40], None).is_err());
        for on in [PANIC_BACKGROUND, CONSOLE_BACKGROUND] {
            let e = report(REPORTS_LAST, Some(on)).unwrap_err();
            assert!(e.contains("still there"), "{e}");
        }
    }
}
