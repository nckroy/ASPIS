// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every sentence and every question of the commands, each once. What an
//! interface's error means stands in `aspis-words`' table, and so do the words
//! about what happened.
//!
//! All of it is a default of Claude's.

// Of paths.
pub const LONG_PATH: &str = "The path is too long, or a link on it makes it so.";
pub const MANY_LINKS: &str = "The path leads through more than 40 links. They may go in a circle.";
pub const MANY_STEPS: &str = "The path takes too many steps.";
pub const NO_VALUE: &str = "A link on the path names a variable that has no value here.";
pub const ELSEWHERE: &str = "Another server keeps what is there, and no command can ask it yet.";

// Of answers.
pub const NO_SENSE: &str = "The server's answer makes no sense.";
pub const NO_SESSION: &str = "The server gave no session that can be used.";
pub const MISTAKE: &str = "The command asked for what it may not. That is a mistake in ASPIS.";

// Of changes.
pub const UNTOLD: &str = "Nobody could be told of the change before it was sent, so it wasn't.";
pub const NOT_YES: &str = "You didn't say yes.";

// Of single commands.
pub const NO_LINK: &str = "It isn't a link.";
pub const NOT_DESCRIBED: &str = "It doesn't describe itself yet.";
pub const NO_DATE: &str = "The node has no date.";
pub const UNSURE_DATE: &str = "The time is too unsure to rely on.";
pub const NO_TODAY: &str = "A time alone means one of today, and the node has no date that you may see. Write the date too.";
pub const NO_MOMENT: &str =
    "Nobody knows when you entered this line, so its time may be wrong. Type it again.";
pub const LOST_LINES: &str = "Some lines of the log were overwritten before they could be read.";

/// What `shut` asks, and with `-r`.
pub const SHUT: &str = "This node starts again only when somebody types its passphrase. Shut down?";
pub const SHUT_AND_START: &str =
    "This node then starts again, and waits until somebody types its passphrase. Shut down?";
/// What `calendar` asks before the clock goes back. Between the two stands the
/// time that somebody vouched for.
pub const BACK: [&str; 2] = [
    "The node's clock was at ",
    " UTC already. If it goes back, dates that it gave since then lie in the future. Go back?",
];

// What `date -a` says of the clock.
pub const SYNCHRONIZED: &str = "A clock that the node trusts agreed a moment ago.";
pub const HOLDOVER: &str = "No clock confirms the time now, so it gets less sure.";
pub const UNSYNCHRONIZED: &str =
    "The time is no longer confirmed, or other clocks say another one.";
pub const UNSET: &str = "Nobody has vouched for a time since the node started.";
pub const OTHER_STATE: &str =
    "The node says something of its clock that this command doesn't know.";

// Of fonts. `cargo xtask fonts` says the same of a file.
pub const FONT_CHECKS: &str = "Fonts are still being checked, so more may come.";
pub const FONT_GONE: &str =
    "The font that was chosen for windows isn't there, so they use the system's own.";
pub const FONT_REFUSED: &str =
    "Some font files on this node can't be used. logs fonts -last 100 says why.";
pub const NO_FONT_DISK: &str = "This node has no font disk.";
pub const BAD_FONT_DISK: &str =
    "The font disk can't be read. If somebody is writing it, ask again in a moment.";
pub const FONT_NO_FILE: &str =
    "The font disk has no file of this name. lfont -disk shows what it has.";
pub const FONT_CHANGED: &str = "The font disk changed while the file was read. Ask again.";
pub const FONT_THERE: &str = "The node has this very font already.";
pub const FONTS_MANY: &str =
    "There are as many loaded fonts as there can be. dlfont takes one away.";
pub const FONTS_LARGE: &str =
    "All loaded fonts together would be too large. dlfont takes one away.";
pub const FONT_NO_ROOM: &str = "The node's disk has no room for it.";
pub const FONT_NOT_KEPT: &str =
    "The node can't keep fonts now: its storage doesn't answer, or isn't ready yet.";
pub const FONT_NO_FAMILY: &str = "The node has no font of this name. lfont shows them.";
pub const FONT_SHIPPED: &str =
    "A font of this name came with the system, and that one stays as it is.";
pub const FONT_VARIED: &str = "Its letters aren't all equally wide, and windows count in letters. \
                               Documents can still use it by its name.";
pub const FONT_UNSURE: &str = "The node's storage gave no answer.";
pub const FONT_LONG: &str = "The file is longer than a font may be.";
pub const FONT_COLLECTION: &str = "The file holds several fonts. Each needs a file of its own.";
pub const FONT_WEB: &str = "It is a font for web pages (WOFF). ASPIS reads TrueType and OpenType.";
pub const FONT_TYPE_1: &str = "It is a Type 1 font. ASPIS reads TrueType and OpenType.";
pub const NO_FONT: &str = "It is no font that ASPIS can read. ASPIS reads TrueType and OpenType.";
pub const FONT_BROKEN: &str = "The font file is broken, or a part is missing.";
pub const FONT_NO_OUTLINES: &str = "The font has no outlines, only pictures or colors.";
pub const FONT_NO_MAP: &str = "The font doesn't say which letter is which character.";
pub const FONT_NAMELESS: &str = "The font has no name that can be used.";
pub const FONT_LETTER: &str = "A letter of the font can't be drawn.";
pub const FONT_DEAR: &str = "The font would take too long to check.";
pub const FONT_ENDED: &str =
    "The server for fonts ended while it checked this font, so it won't again.";
pub const FONT_FAILED: &str = "It failed for a reason that this command doesn't know.";
