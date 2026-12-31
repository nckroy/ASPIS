// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long something typed takes to the screen, as somebody who sits before it
//! sees it: from QEMU's command for the key to the first picture of the screen
//! that is another one, and to the last. It is for the boot test's rows
//! `dm-times` and `dm-times-small`, which judge nothing (C46a, step dm 6).
//!
//! **A picture is taken as often as QEMU can,** and how often that was is said:
//! no time is more exact than that. Only some areas of the pictures are compared,
//! so that whatever else moves on the screen isn't taken for an answer. For a letter
//! it is the cell where it comes to stand. The text cursor blinks there before, so
//! the last new picture is the one with the letter, and the first may be a blink.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::keys::{Act, Typed};
use crate::ppm::Ppm;

/// What a script's step begins with that measures: what it is about follows, how
/// often it is done, the areas, each as `x,y,width,height` with `+` between two, and
/// for `line` the command.
/// `letter` presses one letter, and takes it away again unmeasured. `keys` has the
/// keys that are measured, and behind a `|` those that lead back. `acts` has a name,
/// and then what is done before, measured, and done after, each behind a `|`, in the
/// words that `keys:` takes: such as a movement of the pointer with a button down. At a
/// `rest` before or after, it waits until nothing changes.
pub const TOOK: &str = "took:";

/// So long nothing may change before the next one, and after the last picture.
const QUIET: Duration = Duration::from_millis(600);
/// So long it may take until something changes at all, and in all.
const MOST: Duration = Duration::from_secs(10);

type Area = [usize; 4];
/// Has QEMU do one command.
type Tell<'t> = &'t mut dyn FnMut(&str) -> Result<(), String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Took {
    /// What the lines say of it.
    name: String,
    times: usize,
    areas: Vec<Area>,
    /// What is typed before, unmeasured, the keys that are measured, and what is
    /// typed after.
    before: Vec<Act>,
    keys: Vec<Act>,
    after: Vec<Act>,
}

/// One of them: the milliseconds to the first new picture and to the last, how
/// many were new, and how many there were in all.
struct One {
    first: f64,
    last: f64,
    new: usize,
    all: usize,
}

impl Took {
    pub fn parse(text: &str) -> Result<Took, String> {
        let bad = || format!("no measurement in \"{text}\"");
        let mut words = text.splitn(4, ' ');
        let what = words.next().ok_or_else(bad)?;
        let times = words.next().and_then(|n| n.parse().ok()).ok_or_else(bad)?;
        let area = |text: &str| -> Option<Area> {
            let numbers: Result<Vec<usize>, _> = text.split(',').map(str::parse).collect();
            numbers.ok()?.try_into().ok()
        };
        let areas: Option<Vec<Area>> = words.next().ok_or_else(bad)?.split('+').map(area).collect();
        let areas = areas.ok_or_else(bad)?;
        let keys = |text: &str| Typed::parse(text).map(|t| t.acts);
        let (name, before, keys, after) = match (what, words.next()) {
            ("letter", None) => (
                "a letter".into(),
                vec![],
                keys("0 x")?,
                keys("0 backspace")?,
            ),
            ("line", Some(line)) => {
                let mut typed = Typed::line(line)?.acts;
                let enter = typed.split_off(typed.len().checked_sub(2).ok_or_else(bad)?);
                (format!("the line \"{line}\""), typed, enter, vec![])
            }
            ("acts", Some(rest)) => {
                let parts: Vec<&str> = rest.split(" | ").collect();
                let [name, before, measured, after] = parts[..] else {
                    return Err(bad());
                };
                let [before, measured, after] =
                    [before, measured, after].map(|text| keys(&format!("0 {text}")));
                (name.into(), before?, measured?, after?)
            }
            ("keys", Some(both)) => {
                let (there, back) = both.split_once(" | ").ok_or_else(bad)?;
                let paced = |text: &str| keys(&format!("0 {text}"));
                (
                    format!("the keys {there}"),
                    vec![],
                    paced(there)?,
                    paced(back)?,
                )
            }
            _ => return Err(bad()),
        };
        Ok(Took {
            name,
            times,
            areas,
            before,
            keys,
            after,
        })
    }

    /// Does it all, with the pictures in the file `path`. What comes back is a line
    /// for the run's log.
    pub fn measure(&self, path: &Path, tell: Tell<'_>) -> Result<String, String> {
        let mut all = Vec::new();
        for time in 1..=self.times {
            self.does(path, tell, &self.before)?;
            // For who looks into a failure: what was there before the keys.
            let before = path.with_extension("before.ppm");
            fs::copy(path, &before).map_err(|e| format!("{}: {e}", before.display()))?;
            let one = self.watch(path, tell, &self.keys);
            all.push(one.map_err(|e| format!("{e}, at time {time} of {}", self.times))?);
            self.leads_back(path, tell)?;
        }
        Ok(self.says(&all))
    }

    /// What isn't measured. After the last act nothing changes any more, and so at
    /// each `rest`: a click has no order against the keys behind it (ADR 0106, rule 9).
    fn does(&self, path: &Path, tell: Tell<'_>, acts: &[Act]) -> Result<(), String> {
        for act in acts {
            if *act == Act::Rest {
                self.watch(path, tell, &[])?;
            }
            tell(&act.command())?;
        }
        self.watch(path, tell, &[]).map(drop)
    }

    /// The way back has to be seen too. Otherwise a slow machine answers it together
    /// with the next keys, and no picture is another one.
    fn leads_back(&self, path: &Path, tell: Tell<'_>) -> Result<(), String> {
        let rest = self.after.iter().rposition(|act| *act == Act::Rest);
        let (first, last) = self.after.split_at(rest.map_or(0, |at| at + 1));
        if !first.is_empty() {
            self.does(path, tell, first)?;
        }
        self.watch(path, tell, last).map(drop)
    }

    /// The areas as they are now.
    fn look(&self, path: &Path, tell: Tell<'_>) -> Result<(Vec<[u8; 3]>, Instant), String> {
        let file = path.display().to_string();
        tell(&format!(
            r#"screendump {{"filename": "{file}", "format": "ppm"}}"#
        ))?;
        let at = Instant::now();
        let picture = Ppm::parse(&fs::read(path).map_err(|e| format!("{file}: {e}"))?)?;
        let mut all = Vec::new();
        for area in &self.areas {
            let [x, y, width, height] = *area;
            if x + width > picture.width || y + height > picture.height {
                return Err(format!("{area:?} isn't on the screen"));
            }
            for y in y..y + height {
                all.extend_from_slice(&picture.row(y)[x..x + width]);
            }
        }
        Ok((all, at))
    }

    /// Has the keys pressed, if there are some, and looks until nothing changes.
    fn watch(&self, path: &Path, tell: Tell<'_>, keys: &[Act]) -> Result<One, String> {
        let (mut is, _) = self.look(path, tell)?;
        let began = Instant::now();
        for act in keys {
            tell(&act.command())?;
        }
        let mut one = One {
            first: 0.0,
            last: 0.0,
            new: 0,
            all: 0,
        };
        let mut changed = began;
        loop {
            let (next, at) = self.look(path, tell)?;
            one.all += 1;
            if next != is {
                let ms = at.duration_since(began).as_secs_f64() * 1_000.0;
                if one.new == 0 {
                    one.first = ms;
                }
                (one.last, one.new, changed, is) = (ms, one.new + 1, at, next);
            }
            let waits = one.new == 0 && !keys.is_empty();
            if waits && began.elapsed() > MOST {
                return Err(format!("{}: nothing changed", self.name));
            }
            if (!waits && changed.elapsed() > QUIET) || began.elapsed() > MOST * 2 {
                return Ok(one);
            }
        }
    }

    /// The middle, the worst and how often there was a picture.
    fn says(&self, all: &[One]) -> String {
        let of = |f: fn(&One) -> f64| {
            let mut each: Vec<f64> = all.iter().map(f).collect();
            each.sort_by(f64::total_cmp);
            let middle = each.get(each.len() / 2).copied().unwrap_or(0.0);
            let worst = each.last().copied().unwrap_or(0.0);
            format!("{middle:.0} ms in the middle and {worst:.0} at worst")
        };
        let pictures: usize = all.iter().map(|o| o.all).sum();
        let time: f64 = all.iter().map(|o| o.last).sum::<f64>()
            + all.len() as f64 * QUIET.as_secs_f64() * 1_000.0;
        format!(
            "measured: {}, {} times: the first new picture after {}, the last after {}, {} new \
             ones at most; a picture every {:.0} ms",
            self.name,
            all.len(),
            of(|o| o.first),
            of(|o| o.last),
            all.iter().map(|o| o.new).max().unwrap_or(0),
            time / pictures.max(1) as f64,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_says_what_is_measured() {
        let letter = Took::parse("letter 100 4,712,700,22").unwrap();
        assert_eq!((letter.times, letter.areas), (100, vec![[4, 712, 700, 22]]));
        assert_eq!((letter.keys.len(), letter.after.len()), (2, 2));
        let line = Took::parse("line 10 0,0,9,9 ld /services").unwrap();
        assert_eq!(line.name, "the line \"ld /services\"");
        assert_eq!((line.before.len(), line.keys.len()), (24, 2));
        let two = Took::parse("line 1 0,0,9,9+1,2,3,4 pst").unwrap();
        assert_eq!(two.areas, [[0, 0, 9, 9], [1, 2, 3, 4]]);
        let text = "acts 9 0,0,9,9 a movement | +button:left | place:7,8 | -button:left";
        let acts = Took::parse(text).unwrap();
        assert_eq!((acts.name.as_str(), acts.times), ("a movement", 9));
        assert_eq!(acts.keys, [Act::Place { x: 7, y: 8 }]);
        assert_eq!((acts.before.len(), acts.after.len()), (1, 1));
        let f12 = Took::parse("keys 10 0,0,9,9 f12 | esc").unwrap();
        assert_eq!(f12.name, "the keys f12");
        assert_eq!((f12.before.len(), f12.keys.len()), (0, 2));
        assert_eq!(f12.after.len(), 2);
        for bad in [
            "",
            "acts 1 0,0,9,9",
            "acts 1 0,0,9,9 a | b | c",
            "acts 1 0,0,9,9 a | b | place:c | d",
            "keys 1 0,0,9,9 f12",
            "letter",
            "letter 1 2,3",
            "letter 1 0,0,9,9+",
            "letter 1 0,0,9,9 x",
            "line 1 0,0,9,9",
        ] {
            assert!(Took::parse(bad).is_err(), "{bad}");
        }
    }

    /// What is typed after a `rest` is typed once the picture is still.
    #[test]
    fn a_rest_waits_for_the_picture() {
        let took =
            Took::parse("acts 1 0,0,1,1 it | rest | x | button:left rest backspace").unwrap();
        let path = std::env::temp_dir().join(format!("aspis-took-{}.ppm", std::process::id()));
        let mut told = Vec::new();
        let mut shows = 0;
        let mut tell = |command: &str| {
            if command.starts_with("screendump") {
                // Another picture once the letter is typed, until it is taken away.
                let has = |key: &str| told.iter().any(|c: &String| c.contains(key));
                let is = has("\"x\"") && !has("backspace");
                fs::write(
                    &path,
                    [b"P6\n1 1\n255\n".as_slice(), &[is.into(); 3]].concat(),
                )
                .unwrap();
                shows += 1;
                return Ok(());
            }
            told.push(format!("{shows} {command}"));
            Ok(())
        };
        took.measure(&path, &mut tell).unwrap();
        fs::remove_file(&path).unwrap();
        fs::remove_file(path.with_extension("before.ppm")).unwrap();
        let at = |i: usize| told[i].split_once(' ').unwrap().0.parse::<u32>().unwrap();
        let rest = told
            .iter()
            .rposition(|c| c.contains("query-status"))
            .unwrap();
        assert!(told[rest + 1].contains("backspace"), "{told:?}");
        assert!(at(rest) > at(rest - 1) + 1, "{told:?}");
    }

    #[test]
    fn the_middle_and_the_worst_are_said() {
        let took = Took::parse("letter 3 0,0,9,9").unwrap();
        let one = |first: f64| One {
            first,
            last: first + 1.0,
            new: 1,
            all: 40,
        };
        let says = took.says(&[one(30.0), one(10.0), one(20.0)]);
        assert!(
            says.contains("after 20 ms in the middle and 30 at worst, the last"),
            "{says}"
        );
    }
}
