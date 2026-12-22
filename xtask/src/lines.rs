// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a run of QEMU is judged by, and driven by: the text that its UART
//! has shown so far (`qemu::Options`). A text is found anywhere, inside a
//! line or across two.

use std::time::Duration;

/// The first of `texts` that `seen` has.
pub fn any_of<'t>(seen: &str, texts: &'t [String]) -> Option<&'t str> {
    let mut texts = texts.iter().map(String::as_str);
    texts.find(|t| seen.contains(t))
}

/// Why `seen` isn't all that a run must show, if it isn't: each of
/// `require`, and both of each pair of `order`, whose first text must be
/// there before the second is there for the first time.
pub fn missing(seen: &str, require: &[String], order: &[(String, String)]) -> Option<String> {
    if let Some(r) = require.iter().find(|r| !seen.contains(r.as_str())) {
        return Some(format!("no \"{r}\""));
    }
    order.iter().find_map(
        |(a, b)| match (seen.find(a.as_str()), seen.find(b.as_str())) {
            (None, _) => Some(format!("no \"{a}\"")),
            (_, None) => Some(format!("no \"{b}\"")),
            (Some(x), Some(y)) if x >= y => Some(format!("\"{b}\" before \"{a}\"")),
            _ => None,
        },
    )
}

/// Why what `seen` says of each of `steady` changed, if it did. Every line
/// that has one of these texts must go on in the same way after it, up to
/// the text `until`, and there must be two such lines at least.
pub fn changed(seen: &str, steady: &[&str], until: &str) -> Option<String> {
    steady.iter().find_map(|&of| {
        let mut says = seen.lines().filter_map(|l| {
            let (_, rest) = l.split_once(of)?;
            Some(rest.split(until).next().unwrap_or(rest).trim_end())
        });
        let first = says.next();
        let mut later = says.peekable();
        match (first, later.peek()) {
            (Some(first), Some(_)) => {
                let other = later.find(|l| *l != first)?;
                Some(format!("\"{of}{first}\", and later \"{other}\""))
            }
            _ => Some(format!("not two of \"{of}\"")),
        }
    })
}

/// "When this appears, send that", one after the other.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Script {
    steps: Vec<(String, String)>,
    /// The next step, and where in what was seen its text may begin: after
    /// the step before it found its own. So two steps may wait for the same
    /// text, and the second then waits for it to come again.
    next: usize,
    from: usize,
    /// The longest that a step may wait for its text, and since when the
    /// next one waits, as [`Script::due`] was told the time.
    within: Duration,
    since: Duration,
}

impl Script {
    /// Each step's text to wait for, and what to send then, whose line end
    /// is added. Each text must come `within` that long of the one before,
    /// so a run that waits in vain says for what, and soon.
    pub fn new(steps: Vec<(String, String)>, within: Duration) -> Script {
        Script {
            steps,
            within,
            ..Script::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The line to send now, if the next step's text has come. `seen` is all
    /// there is so far, and only ever grows. `at` is the time, from the
    /// start of the run.
    pub fn due(&mut self, seen: &str, at: Duration) -> Option<String> {
        let (when, send) = self.steps.get(self.next)?;
        let found = seen.get(self.from..)?.find(when.as_str())?;
        self.from += found + when.len();
        self.next += 1;
        self.since = at;
        Some(format!("{send}\n"))
    }

    /// The text that the next step has waited for too long at the time `at`,
    /// if it has.
    pub fn overdue(&self, at: Duration) -> Option<&str> {
        let waited = at.saturating_sub(self.since);
        self.waits_for().filter(|_| waited > self.within)
    }

    /// The text that the script still waits for, so nothing after it was
    /// sent.
    pub fn waits_for(&self) -> Option<&str> {
        self.steps.get(self.next).map(|(when, _)| when.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WITHIN: Duration = Duration::from_secs(10);

    fn list(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|t| t.to_string()).collect()
    }

    fn pairs(texts: &[(&str, &str)]) -> Vec<(String, String)> {
        texts
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn any_text_of_a_list() {
        let rejects = list(&["PANIC", "past its limit"]);
        assert_eq!(any_of("all\nis well\n", &rejects), None);
        assert_eq!(
            any_of("x: past its limit\n", &rejects),
            Some("past its limit")
        );
        assert_eq!(any_of("a PANIC\npast its limit", &rejects), Some("PANIC"));
        assert_eq!(any_of("anything", &[]), None);
    }

    #[test]
    fn what_is_missing_or_out_of_order() {
        let seen = "one\ntwo\none\nthree\n";
        let check =
            |require: &[&str], order: &[(&str, &str)]| missing(seen, &list(require), &pairs(order));
        assert_eq!(check(&["one", "three"], &[("one", "two")]), None);
        assert_eq!(check(&["four"], &[]), Some("no \"four\"".into()));
        // Both must be there.
        assert_eq!(check(&[], &[("one", "four")]), Some("no \"four\"".into()));
        assert_eq!(check(&[], &[("four", "one")]), Some("no \"four\"".into()));
        // The first of each counts: `one` comes again after `two`.
        assert_eq!(
            check(&[], &[("two", "one")]),
            Some("\"one\" before \"two\"".into())
        );
        assert!(check(&[], &[("one", "one")]).is_some(), "not after itself");
    }

    #[test]
    fn what_must_stay_the_same() {
        let seen = "x: jobs of a: 5 free; its run's: 3\r\nx: jobs of b: 7\r\n\
                    x: jobs of a: 5 free; its run's: 4\r\nx: jobs of b: 8\r\n";
        let changed = |of: &[&str]| changed(seen, of, "; its run's");
        assert_eq!(changed(&["jobs of a: "]), None);
        assert_eq!(
            changed(&["jobs of a: ", "jobs of b: "]),
            Some("\"jobs of b: 7\", and later \"8\"".into())
        );
        // One line, or none, shows nothing.
        assert!(super::changed("jobs of a: 5\n", &["jobs of a: "], ";").is_some());
        assert!(changed(&["jobs of c: "]).is_some());
    }

    #[test]
    fn a_script_goes_one_step_at_a_time() {
        let steps = pairs(&[("> ", "jobs"), ("> ", "stop a"), ("ended", "jobs")]);
        let mut s = Script::new(steps, WITHIN);
        let mut seen = String::from("booting\n");
        assert_eq!(s.due(&seen, Duration::ZERO), None);
        seen.push_str("> ");
        assert_eq!(s.due(&seen, Duration::ZERO).as_deref(), Some("jobs\n"));
        // The same prompt doesn't count twice.
        assert_eq!(s.due(&seen, Duration::ZERO), None);
        assert_eq!(s.waits_for(), Some("> "));
        // Two at once are taken one by one, in order.
        seen.push_str("jobs: 3\n> a ended\n");
        assert_eq!(s.due(&seen, Duration::ZERO).as_deref(), Some("stop a\n"));
        assert_eq!(s.due(&seen, Duration::ZERO).as_deref(), Some("jobs\n"));
        assert_eq!((s.due(&seen, Duration::ZERO), s.waits_for()), (None, None));
    }

    /// A text that came before its step's turn isn't waited for in vain: it
    /// must come again, so a script names what follows its own line.
    #[test]
    fn a_script_doesnt_look_back() {
        let mut s = Script::new(pairs(&[("second", "x"), ("first", "y")]), WITHIN);
        let seen = "first\nsecond\n";
        assert_eq!(s.due(seen, Duration::ZERO).as_deref(), Some("x\n"));
        assert_eq!(s.due(seen, Duration::ZERO), None);
        assert_eq!(s.waits_for(), Some("first"));
        assert!(Script::default().is_empty() && !s.is_empty());
    }

    /// Each step has its time from the one before it, however long the
    /// script is.
    #[test]
    fn each_step_of_a_script_has_its_own_time() {
        let at = Duration::from_secs;
        let mut s = Script::new(pairs(&[("one", "x"), ("two", "y")]), WITHIN);
        assert_eq!(s.overdue(at(10)), None);
        assert_eq!(s.overdue(at(11)), Some("one"));
        assert!(s.due("one", at(9)).is_some());
        assert_eq!(s.overdue(at(19)), None);
        assert_eq!(s.overdue(at(20)), Some("two"));
        assert!(s.due("one two", at(19)).is_some());
        // Nothing waits any more.
        assert_eq!(s.overdue(at(1_000)), None);
        assert_eq!(Script::default().overdue(at(1_000)), None);
    }
}
