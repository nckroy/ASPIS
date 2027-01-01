// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's fonts: `lfont`, `fl`, `stfont` and `dlfont`.
//!
//! **A change takes a while,** since a font is checked to its last letter before
//! anybody sees it, and stored. So the node gives a number for it, and the command
//! asks how that goes until it has ended.

use alloc::string::String;

use aspis_interfaces::aspis::node::v1::{
    Client, META, methods,
    types::{DiskState, Font, FontProblem, Progress},
};
use aspis_session::{Kernel, Session};
use aspis_words::pipe::{Field, Record};
use idl_rt::view::{Str, Unknown};

use crate::{
    run::{Halt, Run, said, warned},
    sentences::{
        BAD_FONT_DISK, FONT_BROKEN, FONT_CHANGED, FONT_CHECKS, FONT_COLLECTION, FONT_DEAR,
        FONT_ENDED, FONT_FAILED, FONT_GONE, FONT_LETTER, FONT_LONG, FONT_NAMELESS, FONT_NO_FAMILY,
        FONT_NO_FILE, FONT_NO_MAP, FONT_NO_OUTLINES, FONT_NO_ROOM, FONT_NOT_KEPT, FONT_REFUSED,
        FONT_SHIPPED, FONT_THERE, FONT_TYPE_1, FONT_UNSURE, FONT_VARIED, FONT_WEB, FONTS_LARGE,
        FONTS_MANY, MISTAKE, NO_FONT, NO_FONT_DISK, NO_SENSE,
    },
    world::World,
};

/// Between two questions how a task goes, or what the font disk has, in
/// milliseconds.
const AGAIN: u64 = 200;
/// How often `lfont -disk` asks while the disk is being read. Reading its list
/// takes much less.
const LOOKS: u32 = 50;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn client<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    methods: &[&str],
) -> Result<Client<Session<'a, K>>, Halt> {
    let channel = run.session(&META, None, methods)?;
    Ok(Client { channel })
}

/// Lists the node's fonts, or the font disk's files.
pub fn lfont<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    if run.asked().has("disk") {
        return files(run);
    }
    let mut client = client(run, &["fonts"])?;
    let (mut from, mut is_there) = (0, false);
    // Each page begins behind the one before.
    loop {
        run.step()?;
        let req = methods::fonts::Request {
            from,
            unknown_: u(),
        };
        let page = client.fonts(&run.options(), req);
        let page = page.map_err(|e| run.failed(&e))?;
        for font in page.fonts.iter() {
            let is_used = font.family == page.windows;
            is_there |= page.chosen.as_ref() == Some(&font.family);
            run.row(row(run.asked(), &font, is_used))?;
        }
        if let Some(next) = page.next {
            if next <= from {
                return Err(said(NO_SENSE));
            }
            from = next;
            run.flow()?;
            continue;
        }
        // The one that windows would use has a row too, which says that alone.
        let gone = page.chosen.as_deref().filter(|_| !is_there);
        if let Some(family) = gone {
            run.row(Record::row(&run.asked().columns, |column| {
                match column.name {
                    "family" => Field::Octets(family.as_bytes()),
                    "use" => Field::Word("chosen"),
                    _ => Field::Lacks,
                }
            }))?;
        }
        let why = match (page.checking, gone, page.refused) {
            (true, ..) => Some(FONT_CHECKS),
            (_, Some(_), _) => Some(FONT_GONE),
            (_, _, 1..) => Some(FONT_REFUSED),
            _ => None,
        };
        run.flow()?;
        return why.map_or(Ok(()), |why| Err(warned(why)));
    }
}

fn row(
    asked: &aspis_words::check::Asked,
    font: &Font<'_>,
    is_used: bool,
) -> Result<Record, aspis_words::pipe::Unfit> {
    let one = |is: bool, yes, no| Field::Word(if is { yes } else { no });
    Record::row(&asked.columns, |column| match column.name {
        "family" => Field::Octets(font.family.as_bytes()),
        "weight" => Field::Number(font.weight.into()),
        "slant" => one(font.italic, "italic", "upright"),
        "width" => one(font.monospaced, "fixed", "varied"),
        "from" => one(font.shipped, "system", "loaded"),
        "use" if is_used => Field::Word("windows"),
        _ => Field::Lacks,
    })
}

/// Lists what the font disk offers.
fn files<'a, K: Kernel + 'a, W: World<'a, K>>(run: &mut Run<'_, 'a, K, W>) -> Result<(), Halt> {
    let mut client = client(run, &["font_disk"])?;
    let (mut from, mut looks) = (0u8, 0);
    loop {
        run.step()?;
        let req = methods::font_disk::Request {
            from,
            unknown_: u(),
        };
        let page = client.font_disk(&run.options(), req);
        let page = page.map_err(|e| run.failed(&e))?;
        match page.disk {
            DiskState::READY => {}
            DiskState::NONE => return Err(warned(NO_FONT_DISK)),
            DiskState::LOOKING if looks < LOOKS => {
                looks += 1;
                run.pause(AGAIN)?;
                continue;
            }
            _ => return Err(said(BAD_FONT_DISK)),
        }
        let mut count = 0u8;
        for file in page.files.iter() {
            count = count.saturating_add(1);
            run.row(Record::row(&run.asked().columns, |column| {
                match column.name {
                    "file" => Field::Octets(file.file.as_bytes()),
                    "octets" => Field::Number(file.octets.into()),
                    "state" if file.is_loaded => Field::Word("loaded"),
                    _ => Field::Lacks,
                }
            }))?;
        }
        let more = page.more;
        run.flow()?;
        match from.checked_add(count) {
            _ if !more => return Ok(()),
            Some(next) if count > 0 => from = next,
            _ => return Err(said(NO_SENSE)),
        }
    }
}

/// The argument as text. What isn't any can't be a file's or a font's name.
fn name<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &Run<'r, 'a, K, W>,
    most: u32,
    none: &'static str,
) -> Result<&'r str, Halt> {
    let name = run.argument(0).ok_or_else(|| said(MISTAKE))?;
    str::from_utf8(name)
        .ok()
        .filter(|name| !name.is_empty() && name.len() <= most as usize)
        .ok_or_else(|| said(none))
}

/// The longest names that a call can have.
const FILE: u32 = aspis_interfaces::aspis::node::v1::consts::MAX_FILE;
const FAMILY: u32 = aspis_interfaces::aspis::node::v1::consts::MAX_FAMILY;

/// Loads a font from the font disk.
pub fn fl<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let file = name(run, FILE, FONT_NO_FILE)?;
    let mut client = client(run, &["load_font", "font_task"])?;
    let opts = run.sends(&[file.as_bytes()])?;
    let req = methods::load_font::Request {
        file: Str::from(file),
        unknown_: u(),
    };
    let task = client.load_font(&opts, req).map(|r| r.task);
    let task = task.map_err(|e| run.failed(&e))?;
    match ends(run, &mut client, task)? {
        Some(family) => run.did_name(family.as_bytes()),
        None => {
            run.did();
            Ok(())
        }
    }
}

/// Chooses the font that windows use.
pub fn stfont<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let family = match run.argument(0) {
        None => None,
        Some(_) => Some(name(run, FAMILY, FONT_NO_FAMILY)?),
    };
    let mut client = client(run, &["choose_font", "font_task"])?;
    let opts = match family {
        Some(family) => run.sends(&[family.as_bytes()])?,
        None => run.sends(&[])?,
    };
    let req = methods::choose_font::Request {
        family: family.map(Str::from),
        unknown_: u(),
    };
    let task = client.choose_font(&opts, req).map(|r| r.task);
    let task = task.map_err(|e| run.failed(&e))?;
    ends(run, &mut client, task)?;
    run.did();
    Ok(())
}

/// Takes a loaded font away.
pub fn dlfont<'r, 'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'r, 'a, K, W>,
) -> Result<(), Halt> {
    let family = name(run, FAMILY, FONT_NO_FAMILY)?;
    let mut client = client(run, &["remove_font", "font_task"])?;
    let opts = run.sends(&[family.as_bytes()])?;
    let req = methods::remove_font::Request {
        family: Str::from(family),
        unknown_: u(),
    };
    let task = client.remove_font(&opts, req).map(|r| r.task);
    let task = task.map_err(|e| run.failed(&e))?;
    ends(run, &mut client, task)?;
    run.did();
    Ok(())
}

/// Waits until the task has ended, for as long as that takes: a person can stop
/// it. The answer is the family that it was about.
///
/// **From the task's beginning to its end nobody knows what comes of it,** and
/// whatever ends the command meanwhile, it says so.
fn ends<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
    client: &mut Client<Session<'a, K>>,
    task: u32,
) -> Result<Option<String>, Halt> {
    loop {
        let req = methods::font_task::Request {
            task,
            unknown_: u(),
        };
        let is = client.font_task(&run.options(), req);
        let is = is.map_err(|e| run.lost(&e))?;
        match is.progress {
            Progress::RUNNING => {}
            Progress::DONE => return Ok(is.family.as_deref().map(String::from)),
            Progress::FAILED => {
                let why = is.problem.ok_or_else(|| said(NO_SENSE))?;
                if why != FontProblem::UNSURE {
                    run.refused();
                }
                return Err(said(problem(why)));
            }
            _ => return Err(said(NO_SENSE)),
        }
        run.pause(AGAIN)?;
    }
}

/// What a person hears of it.
pub fn problem(of: FontProblem) -> &'static str {
    match of {
        FontProblem::NO_DISK => NO_FONT_DISK,
        FontProblem::UNREADABLE => BAD_FONT_DISK,
        FontProblem::NO_FILE => FONT_NO_FILE,
        FontProblem::CHANGED => FONT_CHANGED,
        FontProblem::THERE_ALREADY => FONT_THERE,
        FontProblem::TOO_MANY => FONTS_MANY,
        FontProblem::TOO_LARGE => FONTS_LARGE,
        FontProblem::NO_ROOM => FONT_NO_ROOM,
        FontProblem::NOT_KEPT => FONT_NOT_KEPT,
        FontProblem::NO_FAMILY => FONT_NO_FAMILY,
        FontProblem::SHIPPED => FONT_SHIPPED,
        FontProblem::NOT_MONOSPACED => FONT_VARIED,
        FontProblem::UNSURE => FONT_UNSURE,
        FontProblem::FILE_TOO_LONG => FONT_LONG,
        FontProblem::COLLECTION => FONT_COLLECTION,
        FontProblem::WEB_FONT => FONT_WEB,
        FontProblem::TYPE_1 => FONT_TYPE_1,
        FontProblem::NO_FONT => NO_FONT,
        FontProblem::BROKEN => FONT_BROKEN,
        FontProblem::NO_OUTLINES => FONT_NO_OUTLINES,
        FontProblem::NO_CHARACTERS => FONT_NO_MAP,
        FontProblem::NO_NAME => FONT_NAMELESS,
        FontProblem::LETTER => FONT_LETTER,
        FontProblem::TOO_DEAR => FONT_DEAR,
        FontProblem::ENDED_THE_SERVICE => FONT_ENDED,
        _ => FONT_FAILED,
    }
}
