// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The programs of a login, and the process manager that has them, in the everyday
//! image ([`login_rows`](super::login_rows)):
//!
//! | Row | What it shows |
//! |---|---|
//! | `logout-ends-all` | Ten logouts of two people in turn, one with a shell that hangs, one with a directory open and one with four pads. Once, the next person's first shell starts while nothing of the last four is cleared yet. No program says anything after its login, and nothing of one is left. |
//! | `programs-restart` | The process manager ends again and again, also between a logout and the clearing of its programs. Each window keeps its text and gets a shell again. |

use super::ceremony::Then;
use super::login_rows::*;
use super::*;

pub(super) const LOGOUT_ENDS_ALL: Run = Run {
    name: "logout-ends-all",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&LOGOUTS])))),
    ..ROW
};
pub(super) const PROGRAMS_RESTART: Run = Run {
    name: "programs-restart",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&RESTARTS])))),
    ..ROW
};

/// What is typed in a new pad before its shell is there is kept for it, and shown
/// without the prompt. So a step waits for the shell before it types.
type Step = (&'static str, &'static str);

/// The pad of dm's own, soon after a logout, whatever the programs do.
const AT_ONCE: Step = ("soon:Press F12 to log in. && !$", "");
/// How much each server has in use now.
const JOBS: [Step; 2] = [("", "jobs"), ("jobs of processes: ", "")];
/// dm says what its heap has in use, while its own pad is there and nobody types. With the
/// boxes of the login it has some 15 KB more, so [`heap_goes_back`] needs this after each
/// login. The script waits for two: the first may come before the login's programs are
/// stopped.
const AT_REST: Step = ("dm: measured: heap in use: ", "");
/// One more shell is there.
const SHELL_TOO: Step = ("process-manager: measured: program ", "");
/// The third choice after F12.
const LOGS_OUT: &str = "keys:20 down down ret";
const NEW_PAD: &str = "keys:20 +shift f1 -shift";
/// The first prompt of a login.
const SHELL_IS_THERE: &str = "screen:$ && RIGHTS LEGEND && !Press F12";

/// Ten logins and ten logouts.
///
/// A program is cleared in some milliseconds, and nobody logs in as fast. So the
/// process manager's test build holds the clearing of login 4, which has four
/// programs, until the next login's first one has started.
const LOGOUTS: Run = Run {
    args: "root.keys.test-key=9 root.processes.held=4 root.dm.heap=1",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        (IS_UP, ""),
        // 1. What is there after this one is there after the last one. So it has as
        // many pads as there can be shells, and a `pst`, since the node manager's
        // first one opens its session with the process manager.
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (SHELL_IS_THERE, "line:ld /"),
        (WILLOW, NEW_PAD),
        ("ever:process-manager: program 2: ready", ""),
        ("screen:pad0001 && $", "line:ld /"),
        (WILLOW, NEW_PAD),
        ("ever:process-manager: program 3: ready", ""),
        ("screen:pad0002 && $", "line:ld /"),
        (WILLOW, NEW_PAD),
        ("ever:process-manager: program 4: ready", ""),
        ("screen:pad0003 && $", "line:pst"),
        ("screen:$ pst && processes", "line:lo"),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        ("ever:process-manager: login 0: nothing is left", ""),
        // 2. A shell that hangs. It says so in its title.
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        (SHELL_IS_THERE, "line:test-loop"),
        ("screen:loops", F12),
        ("screen:Log out", LOGS_OUT),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        // 3. A directory is open.
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND && !loops", "line:wd /willow"),
        ("screen:$ wd /willow", "line:ld"),
        ("screen:$ ld && 0 entries", "line:lo"),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        // 4. A command that never ends.
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        ("screen:$ && RIGHTS LEGEND && !willow", "line:pst -r 1"),
        ("soon:$ pst -r 1 && processes", F12),
        ("soon:Log out", LOGS_OUT),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        // 5. As many programs as there can be, one of which hangs. The memory of all
        // four is still theirs when the next person needs a shell. No name of a pad
        // comes twice.
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND && !processes", NEW_PAD),
        ("soon:pad0008 && $", ""),
        ("ever:process-manager: program 9: ready", ""),
        ("screen:pad0008 && $", NEW_PAD),
        ("soon:pad0009 && $", ""),
        ("ever:process-manager: program 10: ready", ""),
        ("screen:pad0009 && $", NEW_PAD),
        ("soon:pad0010 && $", ""),
        ("ever:process-manager: program 11: ready", ""),
        ("screen:pad0010 && $", "line:test-loop"),
        ("screen:loops", F12),
        ("screen:Log out", LOGS_OUT),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        // 6.
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        ("soon:$ && RIGHTS LEGEND", ""),
        ("screen:$ && RIGHTS LEGEND && !pad0010", "line:date"),
        ("screen:$ date && !? (date)", "line:lo"),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        // 7. Nobody waits for the shell here, but until it is started. A logout that
        // came sooner would find no program to end.
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("soon:RIGHTS LEGEND", ""),
        ("ever:process-manager: program 13: started", F12),
        ("soon:Log out", LOGS_OUT),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        // 8. And here it dies in a command. Nobody knows whether that did something.
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (SHELL_IS_THERE, "line:test-die"),
        ("screen:$ test-die", "line:crd /oak"),
        ("screen:The shell has ended.", F12),
        ("soon:Log out", LOGS_OUT),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        // 9.
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        (SHELL_IS_THERE, "line:lo"),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        ("ever:process-manager: login 8: nothing is left", ""),
        // 10. The same as the first.
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (SHELL_IS_THERE, "line:ld /"),
        ("screen:$ ld / && willow && entries && !? (", "line:lo"),
        AT_ONCE,
        JOBS[0],
        JOBS[1],
        AT_REST,
        AT_REST,
        ("ever:process-manager: login 9: nothing is left", ""),
        ("", "poweroff"),
    ],
    require: &["process-manager: ended program run 14: exit status 1"],
    reject: &[
        "FAILED: ",
        " panicked: ",
        ": fault ",
        "started dm run 2",
        "started display-svg run 2",
        "started provider run 2",
        "started names run 2",
        "started node run 2",
        "started processes run 2",
        "display-svg: the thread that takes keys is held up",
        "is lost",
        "not started ",
        "no answer from ",
    ],
    look: Some(|seen| {
        starts_before_the_clearing(seen, 4)?;
        ends_with_its_login(seen, 10)?;
        heap_goes_back(seen, 10)
    }),
    limit_s: 2 * LONGER,
    ..AT_SCREEN
};

/// The process manager ends at six moments. Its second thread holds the clearing of
/// the first login, so it ends with that undone.
const RESTARTS: Run = Run {
    args: "root.keys.test-key=9 root.processes.held=0",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready processes run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (SHELL_IS_THERE, "line:ld /"),
        (WILLOW, ""),
        // The console's window comes when it can, and the order of them matters.
        ("screen:Console", NEW_PAD),
        ("ever:process-manager: program 2: ready", ""),
        ("screen:pad0001 && $", "line:obty /willow"),
        (OBTY, "restart processes"),
        // 1. Both shells come back, and both windows have their text.
        ("ready processes run 2", ""),
        SHELL_TOO,
        SHELL_TOO,
        (OBTY_AGAIN, "keys:20 f2"),
        (LD_AGAIN, "line:wd"),
        (WD, "restart processes"),
        // 2. While the new shells start.
        ("ready processes run 3", ""),
        ("process-manager: program 1: started", "restart processes"),
        // 3. With a shell that hangs.
        ("ready processes run 4", ""),
        SHELL_TOO,
        SHELL_TOO,
        (WD, "line:test-loop"),
        ("screen:loops", "restart processes"),
        ("ready processes run 5", ""),
        SHELL_TOO,
        SHELL_TOO,
        // What is typed arrives in both. The console is between the two.
        (WD, "line:date"),
        ("screen:$ date && !? (date)", "keys:20 f2 f2"),
        (OBTY_AGAIN, "line:wd"),
        ("screen:$ obty /willow && $ wd", F12),
        // 4. During a logout: the programs are stopped, and none is cleared. dm's own
        // pad is there all the same, and the next person's shell comes.
        ("screen:Log out", LOGS_OUT),
        ("ever:process-manager: login 0: over", "restart processes"),
        AT_ONCE,
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        ("ever:ready processes run 6", ""),
        (
            "screen:$ && RIGHTS LEGEND && !willow && !pad0001",
            "line:date",
        ),
        ("screen:$ date && !? (date)", "line:lo"),
        AT_ONCE,
        ("ever:process-manager: login 1: nothing is left", ""),
        ("", "jobs"),
        ("jobs of processes: ", ""),
        // 5. Nobody is logged in.
        ("", "restart processes"),
        ("ready processes run 7", ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (SHELL_IS_THERE, "line:ld /"),
        (WILLOW, "line:lo"),
        AT_ONCE,
        ("ever:process-manager: login 2: nothing is left", ""),
        ("", "jobs"),
        ("jobs of processes: ", "poweroff"),
    ],
    reject: &[
        "FAILED: ",
        " panicked: ",
        ": fault ",
        "started dm run 2",
        "started display-svg run 2",
        "started provider run 2",
        "started names run 2",
        "started node run 2",
        "started processes run 8",
        "display-svg: the thread that takes keys is held up",
        "is lost",
        "stays stopped",
    ],
    look: Some(|seen| {
        ends_in_mid_logout(seen, 0)?;
        nothing_is_left(seen, 2)
    }),
    limit_s: 2 * LONGER,
    ..AT_SCREEN
};
/// What the front window had when the process manager ended, and what it and the
/// other one have when there is another.
const OBTY: &str = "screen:$ obty /willow && aspis.directory && !? (";
const OBTY_AGAIN: &str = "screen:$ obty /willow && aspis.directory && The shell has ended.";
const LD_AGAIN: &str = "screen:$ ld / && willow && 2 entries && The shell has ended.";
const WD: &str = "screen:$ ld / && willow && 2 entries && $ wd";

const PM: &str = "process-manager: ";

/// The pages that a service may have more of in use for each login, and after which
/// login that begins to count.
///
/// - The process manager keeps nothing.
/// - **The name service and the node manager** keep the tokens that they have checked,
///   16 at most, and none longer than it is good ([`dm_screens::nothing_is_left`]).
/// - dm's pages grow whenever a block comes to lie where none was before, also when
///   nothing is kept. In this script the last such step comes with the seventh login,
///   which ends as its shell starts. So [`heap_goes_back`] looks at what the heap has
///   in use, from the first login on, and this at the rest of dm's memory.
const MORE: &[(&str, u64, usize)] = &[
    ("processes", 0, 1),
    ("names", 16, 1),
    ("node", 16, 1),
    ("dm", 1, 7),
];

/// Nothing is left of the programs of so many logins: the process manager has as many slots free each
/// time that it has no program, with none of their sessions open, and after the last
/// login it and its managers have as many pages in use as after the first.
fn nothing_is_left(seen: &str, logins: usize) -> Result<(), String> {
    let of = |start: &'static str| {
        seen.lines()
            .filter_map(move |l| Some(l.split_once(start)?.1.trim_end()))
    };
    let free: Vec<&str> = of("process-manager: measured: without programs: ").collect();
    let Some(first) = free.first() else {
        return Err("the process manager never was without programs".into());
    };
    if free.iter().any(|f| f != first) {
        return Err(format!(
            "the process manager had other slots free: {free:?}"
        ));
    }
    if !first.ends_with(", 0 of their sessions open") {
        return Err(format!("a program's session is left: {first}"));
    }
    let took: Vec<&str> = of("process-manager: measured: cleared ").collect();
    eprintln!("xtask: the programs of a login were cleared: {took:?}");
    let over = of(PM).filter(|l| l.ends_with("over, and all its programs are stopped"));
    if over.count() < logins {
        return Err(format!("not {logins} logins were over"));
    }
    for (name, more, since) in MORE {
        let start: &'static str = format!("jobs of {name}: ").leak();
        let pages: Option<Vec<u64>> = of(start).map(dm_screens::in_use).collect();
        let pages = pages.ok_or(format!("the jobs of {name} can't be read"))?;
        eprintln!("xtask: {name}: {pages:?} pages in use");
        if pages.len() < 2 {
            return Err(format!("the jobs of {name} came {} times", pages.len()));
        }
        // The first login that counts, or the last but one.
        let since = since.saturating_sub(1).min(pages.len() - 2);
        let of_those = pages.get(since..).unwrap_or_default();
        // Some logins take a service less: whoever leaves at once asked it nothing.
        let [first, .., last] = of_those else {
            return Err(format!("{name}: {pages:?}"));
        };
        if *last > first + more * (of_those.len() as u64 - 1) {
            return Err(format!(
                "{name} keeps something of each login: {of_those:?} pages in use"
            ));
        }
    }
    Ok(())
}

/// The octets that dm's heap may have more of in use after a login than after the
/// first. It had 737 to 742 KB, by what the pad showed just then.
const HEAP_MORE: u64 = 8 << 10;

/// dm keeps nothing of a login in its heap: between each logout and the next login's
/// first program, it has as little in use as after the first one. The script waits for it
/// to say so each time ([`AT_REST`]).
fn heap_goes_back(seen: &str, logins: usize) -> Result<(), String> {
    let mut least: Vec<Option<u64>> = Vec::new();
    let mut is_over = false;
    for line in seen.lines() {
        if let Some((_, says)) = line.split_once(PM) {
            if says.contains(": over, and all its programs are stopped") {
                is_over = true;
                least.push(None);
            } else if says.starts_with("program ") && says.trim_end().ends_with(": started") {
                is_over = false;
            }
        } else if let Some((_, says)) = line.split_once("dm: measured: heap in use: ") {
            let octets = says.split(' ').next().and_then(|n| n.parse().ok());
            let octets: u64 = octets.ok_or(format!("can't be read: {line}"))?;
            if let Some(l) = least.last_mut().filter(|_| is_over) {
                *l = Some(l.map_or(octets, |l| l.min(octets)));
            }
        }
    }
    eprintln!("xtask: dm's heap after each login: {least:?} octets in use");
    let said: Vec<u64> = least.iter().flatten().copied().collect();
    if least.len() != logins || said.len() != logins {
        return Err(format!("dm didn't say what its heap has: {least:?}"));
    }
    let most = said[0] + HEAP_MORE;
    match said.iter().find(|l| **l > most) {
        None => Ok(()),
        Some(_) => Err(format!("dm's heap keeps something of a login: {least:?}")),
    }
}

/// The place of a line of the process manager's that begins so.
fn at(seen: &str, says: &str) -> Option<usize> {
    let of = |l: &str| l.split_once(PM).is_some_and(|(_, l)| l.starts_with(says));
    seen.lines().position(of)
}

/// The first program after this login started before the login was cleared: in the
/// room that no login may take as its fifth.
fn starts_before_the_clearing(seen: &str, login: u64) -> Result<(), String> {
    let over = at(seen, &format!("login {login}: over"));
    let cleared = at(seen, &format!("login {login}: nothing is left"));
    let (Some(over), Some(cleared)) = (over, cleared) else {
        return Err(format!("login {login} wasn't over, or wasn't cleared"));
    };
    let between = seen.lines().take(cleared).skip(over);
    let started = |l: &str| l.contains(PM) && l.trim_end().ends_with(": started");
    match between.filter(|l| started(l)).count() {
        1 => Ok(()),
        n => Err(format!(
            "{n} programs, and not one, started while login {login} was cleared"
        )),
    }
}

/// The process manager ended after it had stopped this login's programs, and before
/// it had cleared them.
fn ends_in_mid_logout(seen: &str, login: u64) -> Result<(), String> {
    if at(seen, &format!("login {login}: over")).is_none() {
        return Err(format!("login {login} wasn't over"));
    }
    match at(seen, &format!("login {login}: nothing is left")) {
        None => Ok(()),
        Some(_) => Err(format!("login {login} was cleared before the end")),
    }
}

/// Each login is over and cleared, and no program says anything from its logout on
/// until the first one of the next login starts.
fn ends_with_its_login(seen: &str, logins: usize) -> Result<(), String> {
    let mut is_over = false;
    for line in seen.lines() {
        if let Some((_, says)) = line.split_once(PM) {
            if says.contains(": over, and all its programs are stopped") {
                is_over = true;
            } else if says.starts_with("program ") && says.trim_end().ends_with(": started") {
                is_over = false;
            }
        } else if is_over && line.contains(": shell: ") {
            return Err(format!("after the logout a program said: {line}"));
        }
    }
    let count = |what: &str| seen.lines().filter(|l| l.contains(what)).count();
    for what in [
        "over, and all its programs are stopped",
        "nothing is left of its programs",
    ] {
        let times = count(what);
        if times != logins {
            return Err(format!("\"{what}\" {times} times, not {logins}"));
        }
    }
    nothing_is_left(seen, logins)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a run shows that the two judges find nothing wrong with.
    fn good() -> String {
        let login =
            |n: u32, pages: u32| {
                let jobs: String = MORE.iter().map(|(name, ..)| {
                format!(
                    "user:2: jobs of {name}: 0 pages free, 64 reserved, 0 borrowed, limit 9; \
                     its run's: 3 pages free, {pages} reserved, 0 borrowed, limit 9\n"
                )
            }).collect();
                format!(
                    "user:9: {PM}program {n}: started\nuser:a: shell: ready\n\
                 user:9: {PM}login {n}: over, and all its programs are stopped\n\
                 user:9: {PM}login {n}: nothing is left of its programs\n\
                 user:9: {PM}measured: without programs: 7 and 8 slots free, 0 of their \
                 sessions open\nuser:9: {PM}measured: cleared 9 ms after the login\n{jobs}"
                )
            };
        login(1, 20) + &login(2, 20)
    }

    #[test]
    fn what_is_left_of_a_login_is_seen() {
        let good = good();
        assert_eq!(ends_with_its_login(&good, 2), Ok(()));
        let bad = |from: &str, to: &str| {
            let text = good.replacen(from, to, 1);
            assert_ne!(text, good);
            assert!(ends_with_its_login(&text, 2).is_err(), "{to}");
        };
        bad("7 and 8 slots", "6 and 8 slots");
        bad("0 of their", "1 of their");
        bad("login 1: nothing is left", "login 1: something");
        bad(", 20 reserved", ", 19 reserved");
        bad(
            "login 1: nothing",
            "x\nuser:a: shell: a line\nuser:9: process-manager: login 1: nothing",
        );
        assert!(ends_with_its_login(&good, 3).is_err());
        assert!(nothing_is_left("", 1).is_err());
    }

    #[test]
    fn what_dm_keeps_in_its_heap_is_seen() {
        let login = |octets: u64| {
            format!(
                "user:9: {PM}login 1: over, and all its programs are stopped\n\
                 user:92: dm: measured: heap in use: 1900000 octets\n\
                 user:92: dm: measured: heap in use: {octets} octets\n\
                 user:9: {PM}program 2: started\n\
                 user:92: dm: measured: heap in use: 1900000 octets\n"
            )
        };
        let of = |all: [u64; 4]| all.map(login).concat();
        let good = of([737_000, 742_000, 737_000, 738_000]);
        assert_eq!(heap_goes_back(&good, 4), Ok(()));
        assert!(heap_goes_back(&good, 5).is_err());
        // 3 KB of each, and a step that stays.
        assert!(heap_goes_back(&of([737_000, 740_000, 743_000, 746_200]), 4).is_err());
        assert!(heap_goes_back(&of([737_000, 737_000, 870_000, 870_000]), 4).is_err());
        assert!(heap_goes_back(&good.replace("heap in use", "no"), 4).is_err());
    }

    #[test]
    fn what_comes_before_the_clearing_is_seen() {
        let good = format!(
            "user:9: {PM}login 4: over, and all its programs are stopped\n\
             user:9: {PM}program 12: started\n\
             user:9: {PM}login 4: nothing is left of its programs\n"
        );
        assert_eq!(starts_before_the_clearing(&good, 4), Ok(()));
        assert!(starts_before_the_clearing(&good, 5).is_err());
        let late: String = [0, 2, 1]
            .map(|n| good.lines().nth(n).unwrap().to_owned() + "\n")
            .concat();
        assert!(starts_before_the_clearing(&late, 4).is_err());
        assert!(ends_in_mid_logout(&good, 4).is_err());
        assert!(ends_in_mid_logout(good.lines().next().unwrap(), 4).is_ok());
        assert!(ends_in_mid_logout("", 4).is_err());
    }

    /// Ten people log in and out.
    #[test]
    fn there_are_ten_logouts() {
        let count = |step: Step| LOGOUTS.script.iter().filter(|s| **s == step).count();
        assert_eq!(count(AT_ONCE), 10);
        assert_eq!(count((PRESS, F12)), 10);
    }
}
