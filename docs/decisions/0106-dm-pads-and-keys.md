<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0106. dm's windows, keys, commands and pads

- **Status:** Proposed
- **Date:** 2026-12-26, updated 2027-01-02

## Context

[0011](0011-dm-window-system.md) makes dm, the display manager, the one client of Display SVG that places windows and routes the focus. Its rule 6 leaves the rest to the design session: the command language, the keys, the kinds of pads and what happens to windows. The backlog has that as [D103](../design/design-backlog.md#m6-a-console-you-can-log-in-to).

Much is settled around it. [0100](0100-input-from-keyboards-and-pointers.md) says how a key reaches the server, [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md) how the attention key, the focus and the surfaces work, [0104](0104-the-svg-profile-and-the-documents-tree.md) what a surface can show, and [0105](0105-the-command-language.md) how a line is read. All four are accepted. This record isn't yet (rule 14).

**What the project owner decided on 2026-12-24:**

- **Click first.** A window gets the keyboard by a click or with a key, never because the pointer is over it. Apollo's DM went by the pointer.
- **Apollo's look:** "For pad coloring, use the original Apollo dm colors and styles. Use the same red mouse cursor/etc. as Apollo." Where a default of Claude's differs from Apollo's look, Apollo's look holds.
- **The bar at the top is always shown.**
- **The pointer:** "The mouse cursor should have a very thin (1px-ish) white outline. The arrow tip should be filled in red."
- **F12 is the attention key, and the other function keys are dm's,** for commands on windows and near to Apollo's keyboard. No program gets any of them.
- **Commands are short, as on Apollo.**

**On 2026-12-31, after a try on a Mac, the project owner asked** for windows that the mouse can move and size, for smoother letters, and for a screen of 1280 by 1024 at the start. The first is in rule 4, and the last in [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 2. How the mouse does it is Claude's default. The letters came with rule 1 and [0109](0109-fonts-are-bound-late.md).
- **The version's name** stands in dm's bar, and in each pad when it is opened ([0101](0101-versions-their-names-and-releases.md)).

**On 2026-12-31 the project owner decided how the pad for the login looks** (rule 17). They asked:

> the login pad should use svg graphics to draw the ASPIS logotype and logo, as well as the login text boxes. The boxes should be "depressed" or negative-embossed into the DM pad using the darker and lighter shades used to contrast with the pad's background. The username and passphrase fields should be left-justified, and the login boxes should be left-justified spaced an attractive amount to the right of those words. The ASPIS logotype and logo should be positively embossed (lifted up appearance-wise, versus the text fields' "lowered down" appearance), using the same color techniques to simulate height. Here is an example of an old HP-UX login window that has the right look

The example was the login of HP-VUE, on HP-UX 10.20. They then saw one drawing in three colors, and chose: "This looks great. Use the third option, the deeper yellow."

**Everything else here is Claude's default,** and open to change: every name that isn't Apollo's, every number, every message, where windows go, and what F12 offers in the middle of work. Claude drafted this record. In the rules, *owner* marks what is the project owner's, with its date if that isn't 2026-12-24.

**What is built.** The logic is `crates/dm` (`aspis-dm`), over `crates/pad` (a pad's text and its editing), `crates/words` (the reading of a line) and `crates/login` (the login pad and the lock). It is tested on the host against the real logic of Display SVG, for a part of the tests with its real pictures. **The program is `programs/dm`, in test images alone** ([0036](0036-qemu-configuration-and-test-builds.md), rule 5). In the boot tests `login-window` people log in on the screen of a node whose realm was founded, and in those named `dm` a trial has nobody to log in. All of them type and click on the real screen, and read what it shows. A person can try the first with `cargo xtask run --window --login`, and the other with `--dm`. No production image has dm yet, and none of this has been on hardware. How fast it is in QEMU stands in the Consequences.

**Why this record is still Proposed.** The project owner found its 16 windows and four shells far too few on 2026-12-31. Since then the process manager starts the shells and a logout ends them (rules 12 and 16), but the numbers are the same. There are to be up to 256 of each at a time, to begin with, and a node's administrator must be able to change these limits. The limits are settings now ([0112](0112-settings-of-a-realm-and-of-a-node.md)), and the project owner decided what happens when many shells work at once. How so many windows and shells fit in a node isn't in this record yet (rule 14). It stays Proposed until it is. Then the project owner decides on it.

**Terms.** A **pad** is a window's text: the transcript above and the input line below. A **surface** is Display SVG's, a rectangle with a document of its own. **dm's line** is the command line at the bottom of the screen. **The focus** is where typing goes. The **root document** is what dm draws around the windows.

## Decision

### The screen

1. **It looks as Apollo's did.** *Owner: Apollo's colors and styles, and the bar.*
   - **Each window has a pale ground, and a title and frame of the same hue in dark.** New windows take four pairs in turn, whatever they hold: brown, green, red, blue, and brown again.

     | Pair | Ground | Title and frame |
     |---|---|---|
     | Brown | `#F0F0AA` | `#965A00` |
     | Green | `#F0FFBE` | `#1E9B00` |
     | Red | `#FFF0B4` | `#D21400` |
     | Blue | `#FFFFE6` | `#3C3CC8` |

   - Text is black, errors too, which begin with `?` or `??`. Titles are white. Marked text is black on the pair's dark color. The screen behind the windows is black. Corners are square, and no window has a shadow or a button. The pads for the login, the lock and F12's choices look different (rule 17).
   - The title shows dm's own name for the pad, and to the right of it the title that a program set, if it set one. No program can change dm's part. The names are `pad0000` to `pad9999` in the order in which the pads were opened, and then `pad10000` and on (the project owner, 2026-12-26). While dm runs, no name comes twice. At the right it has three small boxes: `I` where text can be typed or `R` where it can only be read, `H` while the view is held, and one that is empty so far.
   - **In the lower right corner of each window is a sign,** three small steps in the pair's dark color, 12 pixels wide. It says that the window can be pulled there (rule 4). dm draws it over the window's content, so no program can hide it. The input line's last two columns stay free for it, so it hides nothing that is typed. A line of the transcript may end under it.
   - **At the top is a bar,** 30 pixels high, which no window can cover. It has the version's name and the hidden windows at the left, the realm and the node in the middle, and who is logged in and the time at the right. It says `no date` as long as nobody has told dm the time. **While the login, the lock or F12's choices are there, it says "This is ASPIS's own pad"** behind the version's name, and the middle gives way to it. It never says so over windows. **After a real login the realm and the node are still missing:** no interface tells dm the realm's name before somebody has logged in, and it isn't decided how a node is named. Until then the login can't show which realm it is for.
   - **At the bottom are three small windows in one row,** as on Apollo: dm's line, the alarm and dm's messages.
   - Display SVG draws the pointer and the text cursor ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 16).
   - **All letters are Noto Sans Mono, 15 pixels high,** in cells of 9 by 19, and bold for headings and warnings. The font is read while the system runs, and an administrator can choose another one for all windows ([0109](0109-fonts-are-bound-late.md), rule 14).
     - **The size is one setting,** from 12 to 40 pixels. Every size that goes by the letters follows from it and from the font's width: the bar, titles, boxes and the rows at the bottom. So far only a test build takes another one, by the argument `root.dm.letters`. If the letters are so large that a row has no room for 64 of them, or the screen none for 12 lines, dm takes the largest that do: 25 at 1024 by 768. **The pad for passphrases has one size on every screen** (rule 17), so its letters never have more than 15 pixels, and fewer if its longest line wouldn't fit.
     - dm measures the font when it starts, and again when Display SVG says that fonts changed, and lays everything out anew if the cells did. Before there is a font the cells are those of Noto Sans Mono, so nothing moves.
     - The first pad has 80 letters in a row. Marked text, dm's own lines and the text cursor have the whole cell.
   - **There is one look.** [0011](0011-dm-window-system.md), rule 1 wants themes with CSS. Nothing of that is built, and all colors and sizes are in one file, `crates/dm/src/look.rs`.
     - **Before the first production release, ASPIS SR 1.0, a person can choose the size of the letters.** *Owner, 2026-12-31. Decided, not built.* Where they choose it, and which sizes there are, is open.
     - **Themes stay a goal without a date.** *Owner, 2026-12-31.*
2. **What dm says can be told from what a program says.**
   - In a pad, dm's own lines are white on the pair's dark color. The first line is dm's, with the version's name. No meaning that a program can give to its text looks like that.
   - **Colors prove nothing** all the same: a pad can have the blue pair, which the bar has too, and a program can draw the login's pad in its window as soon as it can draw there at all (rule 10). Place does. No window covers the bar, and F12 leads to the real login.

### Windows

3. **A window gets the focus by a click or with a key.** *Owner.* F2 is that key.
   - **The first click only gives the focus.** The next one sets the text cursor, or takes a name that the program marked. So a click that was meant to choose a window changes nothing in it. On the strip at a window's side and on the sign, a click counts in the text when the button goes up, since until then it may become a pull (rule 4).
   - **A click and F2 bring a window to the front only if its input line is covered,** wholly or in part, or if nothing of the window can be seen. *Owner, 2026-12-26.* So nobody begins to type in a line that they don't see. Each pad has that line, also while its program takes each key. The console's window has none, so it comes to the front only in the second case. `wp -t` does it always.
   - **Something of the window with the focus can always be seen.** If `wp`, a move or another size of the screen leaves it wholly under others, the topmost window gets the focus.
   - **Only the text cursor shows which window has the focus,** as on Apollo. *Owner, 2026-12-26.*
4. **dm places new windows,** in a large place at the left and a small one at the right, and further ones lower down, each with its title in sight.
   - **A person moves (`wme`) and sizes (`wge`) a window with the arrows, or with the left button of the mouse.** A hollow frame shows where it goes, and the window stays until the end. Enter keeps it, and with the mouse the button's release does, wherever that is. This holds for every window, the console's too. One that fills the screen can't be moved, and if it is sized it no longer fills it.
   - **Where the mouse takes hold** is in `crates/dm/src/look.rs`, one constant each:

     | Place | Does | Default |
     |---|---|---|
     | The title | Moves | The dark bar |
     | A side | Sizes, and that side goes along | 4 pixels inside the window, and 4 outside where no other window lies. At the top it is the title's first rows |
     | A corner | Sizes, and both sides go along | In that strip, within 16 pixels of the corner |
     | The sign | Sizes by the lower right corner | A square of 14 pixels |

     The topmost window at the place decides. Everywhere else in the text a pull marks text, and goes on doing so beyond the window.
   - **A press does what a click does,** and only 3 pixels of movement make it a pull. So a click changes no place and no size.
   - **There is one hollow frame, which the arrows or the mouse have,** with the same limits and the same end. So both make the same picture, which the boot test `dm-drag` compares pixel by pixel. The arrows move the right and the lower side. With the mouse the side across from the one that is pulled stays where it is, also at the limits.
   - **The frame follows from where the button went down and where the pointer is now.** So it makes no difference how many movements were joined or lost. However many come, they are one change of the root document in each frame, and no pad is drawn again.
   - **These give it up:** Escape, F12, each of dm's keys, a lock, a logout, the window's end, hiding it, another size of the screen, lost events, the loss of the surface that hears of the button, since no release comes from there, and a restart of Display SVG. After that the button does nothing until it goes down again. Enter, the arrows and letters do nothing while the mouse has the frame. A press of the button gives up what the arrows had.
   - **While the mouse has the frame, the surface that hears of its button has the keys too:** the root document, or the pad if the button went down on the strip inside of it. So the release and the letters come in one stream, in their order. A letter before the release is nobody's, with its repeats and its up, and one right behind the release or behind Escape is the window's.
   - **Another button may stay down meanwhile,** also through several pulls. Display SVG counts places from where the pad was when the first button went down, and dm keeps that place until all are up. So the window under the pointer is the one that moves.
   - **No program has a part in it.** None can begin or end it, and none hears of it ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 11).
   - **No window leaves the room between the bar and the bottom row,** so its title stays on the screen.
   - The smallest window is 200 by 119 pixels, and the largest 2560 by 1440. There are at most 16.
   - A hidden window (`wi`) stands in the bar with its name or number, and its program runs on.
5. **dm asks before it closes a window whose program runs,** and while dm asks or the arrows move a window, the root document has the focus. **No key answers a question before all of its words are on the screen,** wherever it was typed, dm's own line too. Display SVG says when a change of the root document can be seen, and that dm sent the words doesn't count. So nothing that was typed earlier does, such as a second Enter behind `wc`. Enter is yes. Escape, a click anywhere, F12 and any of dm's keys are no. Letters do nothing. The question's words stay on the screen until then. An answer counts at once, from the moment the words are on the screen, with no least time (*owner, 2026-12-30*).
   - If the program had begun a change and not said how it ended, dm says that nobody knows. dm's own words come first, and the program's words behind them are cut to one row, since that place is dm's.
6. **The alarm lights** when a program writes into a window that is hidden or partly covered. `aa` accepts it, and `ap` shows the window too. **Each window calls by itself:** one that writes on and on doesn't hide another. The one that has waited longest is accepted first, and the alarm is lit until none is left. There is no sound.

### Keys and commands

7. **Every function key but F12 is a command of dm's,** as on Apollo, and whatever a key does can be typed too. *Owner: that these keys are dm's, and on 2026-12-26 which key does what:*

   | Key | Alone | With Shift |
   |---|---|---|
   | F1 | `tdm`: to dm's line | `cp`: a new shell |
   | F2 | `tn`: the next window | `tlw`: the last window |
   | F3 | `wp`: to the front, or to the back | `wi`: hides the window |
   | F4 | `wge`: sizes it | `wme`: moves it |
   | F5 | `dr`: sets a mark | |
   | F6 | `xc`: copies | `xd`: cuts |
   | F7 | `xp`: pastes | `undo` |
   | F8 | `ag`: puts the line under the cursor into the input line | `dq`: stops what the pad runs |
   | F9 | `wh`: holds the view | `help` |
   | F10 | `wc`: closes the window | `wc -q`: stops its program first |
   | F11 | `wfull`: as large as the screen | |

   - F13 to F24 are free. Only Shift is looked at, and a key that is held acts once.
   - **Which keys are the system's stands in one table,** `aspis_input::system::KEYS` ([0100](0100-input-from-keyboards-and-pointers.md), rule 7). dm asks Display SVG for the keys that are dm's there. What each does is `TABLE` in `crates/dm/src/keys.rs`.
   - **Keys are done in the order in which they were typed,** although dm's keys come in one stream and a pad's in another ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 11). `crates/dm/src/order.rs` joins them. What is typed behind a key that leads elsewhere, one of dm's or Enter on its line, goes to where that led, so a letter right behind F1 lands on dm's line. With two such keys in a row it goes to where the second led. What is typed ahead of a question that dm asks is dropped (rule 5). A key's up goes where its down went. A click has no order against keys: letters that come before dm has moved the focus go to the window that had it. The end of a pull isn't a click, and has one (rule 4). The keyboard and the mouse have a driver each, so a press can even overtake a key that was sent first. In one traced run it did, by 42 ms.
   - `kd` changes a key until the logout. F12 can't be changed, and F1 alone stays `tdm`, or nobody could come back to dm's line.
8. **dm's commands are Apollo's, with three of ours.** *Owner: short, as on Apollo.* They are `tdm`, `cp`, `tn`, `tlw`, `wp`, `wi`, `wge`, `wme`, `wfull`, `wh`, `wc`, `dq`, `dr`, `xc`, `xd`, `xp`, `undo`, `ag`, `pp`, `pv`, `ph`, `pt`, `pb`, `aa`, `ap`, `kd`, `lo` and `help`. `wfull`, `ag` and `help` are ours.
   - A line has the form of [0105](0105-the-command-language.md), rules 2 to 5, without pipes. It is checked whole before anything happens.
   - `/text/` searches forward and `\text\` backward. `//` and `\\` go on with the last search. Any other key and any click end a search, and then dm says nothing of it.
   - A command of the shell's isn't run here, and the message says that it belongs in a pad.
   - **A typed command works on the window that had the focus** before the person went to dm's line. Escape leaves the line, and what was typed there is gone: `undo` doesn't bring it back, since it may be a passphrase.
9. **[The guide](../guide/using-aspis.md) has the same tables for the people who use them,** and tests compare it with `crates/dm`: the commands and their keys, and the function keys with their commands. A test holds rule 7's table too.

### Pads

10. **A program gets a pad through `aspis.pad/1`,** number 0x0235 ([0070](0070-the-object-id-format.md), rule 5), which is `[local]` and unpublished.
    - **A program writes lines, and says what each part of one means:** a heading, a warning, a path, an object and a few more. It chooses no color, and moves no cursor. A control character is shown as a mark, so an escape sequence does nothing ([0011](0011-dm-window-system.md), rule 3).
    - A program can name what a part stands for. If a person clicks it, the name goes into the input line, and nothing runs.
    - It can replace its own last lines, for progress. It never reaches what a person entered, what dm wrote or what another run did.
    - **A pad has two modes:** `line`, where dm edits what is typed and hands over whole lines, and `keys`, where the program gets each key. It never gets a function key. Only a program of the tests uses `keys` so far. Pads for terminals come later ([0011](0011-dm-window-system.md), rule 3).
    - **A program that gets each key can hide what is typed.** In `line`, dm always shows it. In `keys`, dm shows nothing of it, and the program decides what appears, so it could imitate a prompt for a passphrase. **Only F12 leads to a real login** (rule 15).
    - **dm shows a mark in the title while a program gets each key.** *Owner, 2026-12-31. Decided, not built.* So editors stay possible, and a person can see it. How the mark looks is open.
    - **The process manager brings the programs** ([0113](0113-the-process-manager-and-a-logins-programs.md), rule 8, proposed). dm tells it through `aspis.pad.programs/1`, number 0x023b, how many it wants and for which login. Each gets one of four places, a bind capability that dm made itself. dm never calls the process manager, so it waits for no start and no end.
    - **Drawings between the lines** ([0011](0011-dm-window-system.md), rule 3) come in a later minor. The type `entry` has room for them.
11. **A shell has more: the group `shell`.**
    - `session` asks dm for a session with an object's manager, for the person who is logged in. dm binds as that person on a second thread, and answers `later` until it is there, so a manager that hangs holds up no window. A program has at most four such sessions at once. For a fifth, dm closes the oldest that isn't over. When the program ends, however it ends, dm closes those that it had. It does so too as soon as the program's pad is closed, whether the program ends then or not, since what a shell may do without a window nobody sees. A session that a shell opened itself on one of these, for a listing, ends with them, also if the shell crashes in the middle of it ([0066](0066-capability-parameters-and-server-streams.md), rule 5).
    - `changing` says that a change is about to be sent. If the shell ends before it says how that went, dm writes that nobody knows whether it happened ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 5). One change is open at a time. A shell that lost the answer gets `change_is_open` when it asks again, with the change's number, and closes it with that.
    - **There is no method for a question,** such as the one before `shut`. The shell writes it into the pad, and then asks `state` how many lines wait. Those were typed ahead, and none of them is an answer: a `y` meant for something else would shut the node down. The first line after them is, and only `y` and `yes` mean yes. The lines before it are run afterward, as what they are.
    - `input` and `complete` are for Tab. Each Tab lets the shell change the input line once, as it was then. `input` always answers, so a shell sees what isn't entered yet.
    - `log_out` ends the login. Only a shell with a pad can do that, so that one left from an earlier login can't end somebody else's.
12. **A pad outlives its shell.** dm says "The shell has ended." The next shell gets the same pad with all that is written there. Lines that were typed ahead aren't given to it: they go into the transcript, marked as not run, because what was right before may do harm after a command that failed. dm can't say this of lines that the shell had taken already, those before the answer to a question. If the shell ends then, they are lost without a word.
    - **A shell that ends too often starts later each time,** and is never given up (*Owner, 2026-12-30;* [0082](0082-supervision-of-system-servers.md), rule 1). After "The shell has ended." the pad says "The next shell starts in at most 8 seconds.", with the time that it is: up to a minute, and a second for the start. The pad's place waits for that, and no other shell is started for it sooner. One that is there without a pad takes it at once, and dm says no time. Of several pads that wait, only the one that has waited longest says it, since it gets the next shell.
    - **The process manager starts a shell when a pad wants one,** after somebody has logged in, and four run at a time ([0113](0113-the-process-manager-and-a-logins-programs.md), rules 5 and 6, proposed). So each new pad waits for a moment. dm says so on its line, and takes that back once the shell is there. What is typed meanwhile is run, and shown without the prompt in front of it. A fifth pad stays open and waits until another is closed. There are to be up to 256 (rule 14).
13. **All text can be marked, copied and searched,** also in a pad whose program has ended. Only the input line can be edited. **The console is the exception:** its text is Display SVG's own, so dm can't copy from it, and [0011](0011-dm-window-system.md), rule 4 isn't met there.
14. **Everything has a limit,** in `crates/dm/src/limits.rs` and in `aspis_pad::limits`. The main ones:

    | What | Limit |
    |---|---|
    | Windows, pads, programs | 16 of each. The console's is one of the windows. Four of the programs can be the process manager's, which are the shells |
    | A transcript | 1 MiB and 10,000 lines. The oldest lines go, and the pad says how many |
    | What a program writes | 256 KiB at once, then 1 MiB in a second |
    | Drawings of one pad | 30 in a second, and only the newest state |
    | Keys that wait for a program | 128 |
    | A manager's answer to a bind | 5 seconds |

    So a program that floods its pad costs a bounded amount, and the other pads are drawn in turn.

    **16 windows and four shells are what is built. Decided are up to 256 windows and 256 shells at a time, to begin with, and a node's administrator can change these limits.** *Owner, 2026-12-31. The records for the two settings are built, with 1 to 384 as the bounds, which is Claude's default. dm doesn't read them yet.*

    **Eight command lines work at a time, and the next ones wait for their turn.** Their windows say so. *Owner, 2026-12-31. Not built.* All programs together have a quarter of core 1 today ([0113](0113-the-process-manager-and-a-logins-programs.md), rule 5, proposed), which is plenty while most shells wait for somebody to type.

    What the design of so many windows and shells still has to say here:
    - what so many windows and shells may cost in memory, on a small node too. With today's sizes, 256 transcripts of 1 MiB would take 256 MiB, and 256 shells of 3 MiB each 768 MiB (reckoned, not measured);
    - how Display SVG's 32 surfaces and its pixels for all windows grow with it ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 7), and what else counts windows;
    - how more than four shells share a core: eight commands work at once, the next wait for their turn, and the window says so (*owner, 2026-12-31;* [0113](0113-the-process-manager-and-a-logins-programs.md), rule 7, proposed). That shells start when they are needed is built (rule 12);
    - what happens if the node hasn't the memory for what an administrator set.

### The person

15. **F12 leads to ASPIS's own pad,** and hides every window ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rules 9 and 10). *Owner: that F12 is that key.*
    - Nobody is logged in: the login. The screen is locked: the lock's pad. One press is good for one passphrase, and a wrong one needs another press. What the two pads ask and check is in [0099](0099-the-token-profile-and-login.md), rules 15 to 21.
    - **A locked screen shows whose it is and why it is locked,** and nothing of the windows. Only that person's passphrase opens it.
    - **An administrator can end somebody else's login at the lock.** *Owner, 2026-12-31. Decided, not built.* It comes before the first production release, ASPIS SR 1.0. An administrator logs in there, and that ends the other's login. They never see its windows. Those and all unsaved work are lost, but the node goes on. The log says that it happened. Until then nobody else can log in at a locked screen: whoever locked it comes back, or the node is shut down. How the lock's pad offers it is open.
    - **dm locks by itself after 15 minutes without a key or the mouse.** What a program writes doesn't count. The check of a passphrase does: whoever waits for it isn't idle, and the time begins anew with the answer. A half-typed pad is shut after the same time. It locks too when the login service, or Display SVG, ends (*owner, 2026-12-31*), and 24 hours after the passphrase was typed. Nobody tells dm of the login service's end, so it asks every 10 seconds whether the login still stands.
    - **Each realm is to choose how long a login lasts,** within limits, and begins with the 24 hours ([0099](0099-the-token-profile-and-login.md), rule 21). **The 15 minutes become a setting of the realm too,** from 1 to 60, and each person may choose a shorter time for themselves ([0112](0112-settings-of-a-realm-and-of-a-node.md)). *Owner, 2026-12-31. The records are built. dm still has both numbers as constants.*
    - **In the middle of work it locks nothing.** *Owner, 2026-12-26.* dm offers to go back, to lock and to log out. Escape goes back.
    - What stood on dm's line, an open question and a window that was being moved or sized are given up. The windows and their input lines stay.
    - **One test image has a trial in place of the login** (C46a), for the boot tests named `dm`. F12's pad says that this is a test image, that nobody is logged in, and that nobody should type a passphrase. Enter opens the windows. Whoever sits there acts as an administrator of a realm whose keys everybody has, and may see the log. There is no lock and no logout: F12 says so, and `lo` closes its own pad alone. The trial is a build of its own, for tests alone, and its marker may be in no production image ([0036](0036-qemu-configuration-and-test-builds.md), rule 8).
    - **When dm itself ends, all windows are gone.** *Owner, 2026-12-31.* Its next run begins at the login's pad, or at the trial's, and says there that a change under way may or may not have happened ([0082](0082-supervision-of-system-servers.md), rule 2). All shells end with it ([0113](0113-the-process-manager-and-a-logins-programs.md), rule 11, proposed).
16. **The logout closes every pad.** dm wipes what was typed and written, forgets what was copied, and undoes what `kd` changed. It closes the sessions that it got for the shells, and with that each copy of them that a shell holds, and what a shell opened on these (rule 11). Then it shows its own pad, and waits for nobody. What dm asks for itself, such as the date, goes on.
    - **A logout ends all of that login's programs at once,** and the process manager does it, before the first prerelease, ASPIS SR β1.0. **No production image gets the login before that.** *Owner, 2026-12-31. Built in test images* (C49a; [0113](0113-the-process-manager-and-a-logins-programs.md), rule 9, proposed). No program is asked first, so one that hangs or loops ends like the others. On a developer's Mac dm's pad was there 19 to 265 ms after the last key, and nothing was left of the programs after 1 to 213 ms.
    - **If the process manager ends, the windows stay** with their text, and each gets a new shell ([0113](0113-the-process-manager-and-a-logins-programs.md), rule 12, proposed).
17. **The pads for the login, the lock and F12's choices are one raised pad,** with ASPIS's logo raised from it and the boxes sunk into it. *Owner, 2026-12-31: this look, and the shades, the layout and the sizes of the drawing (Context).* [The mockup](../mockups/login.svg) shows it as it is built.
    - **Light comes from the upper left.** What is raised is light at its top and left, and dark at its bottom and right: the pad, and each part of the logo, which has the pad's own color. What is sunk is the other way round: the boxes, a line below the logo and a ring in the soldier's shield. Nothing of HP's is copied, but this way of showing height.

      | Shade | Color | Where |
      |---|---|---|
      | Ground | `#ECD98F` | The pad and the logo |
      | Light | `#FFF8D8` | A raised thing's top and left, a sunk one's bottom and right |
      | Dark | `#94803C` | A raised thing's bottom and right |
      | Deep | `#75632A` | A box's top and left |
      | Well | `#D9C478` | A box's ground |

    - **The pad is 640 by 470 pixels,** in the middle of the screen. The labels `Username:` and `Passphrase:` begin in one column and the boxes in another, all equally wide. All text is black.
    - **It is all SVG shapes in one document of dm's** ([0104](0104-the-svg-profile-and-the-documents-tree.md)), and no picture made of pixels.
    - **The boxes begin 217 pixels from the pad's left side,** since the label `New passphrase:` needs the room with letters 9 wide. *Owner, 2027-01-01.* The first drawing had 184.
    - **What follows is Claude's default:**
      - The lock, F12's choices, the trial and a build without a login have the same pad as the login.
      - Before F12 there is no box, since nothing can be typed yet. While a passphrase is checked the boxes stay, and are empty. A box never moves. On the lock the name stands there without a box.
      - **The box that has the keys has a thin black line inside,** beside the cursor, so that not a color alone shows it. The one of F12's choices that is chosen is a raised plate with a `>`.
      - That a one-time code goes into the passphrase's box stands in a line below. A message takes that line's place, or that of the first line on the page for a new passphrase, and nothing else moves. What is said of a typed date stands next to its box.
      - A name that is too long for its place ends with an ellipsis. In a box to type in its end is shown, with the cursor.
      - A screen with less than 470 rows below the bar has a pad of 284, without the logo and the line.
    - **The logo comes from one file,** `assets/logo/aspis-boot.svg`, which the boot screen has too. ASPIS can't read SVG files yet. So a step of dm's build turns that file into drawing operations, and tests hold them to the file. *Once C44b's reader is there, dm reads the file itself, late,* and that step goes. Until then a new logo needs a new build.
    - **This look proves nothing,** as no color does (rule 2). What shows that a pad is ASPIS's own is F12 and the bar at the top. In the boot test `login-window-hostile` a program plays the login in its window, and the bar never calls that ASPIS's own.

**Open:**

- **A pointer that looks different over a side that can be pulled.** Display SVG has one arrow, and another needs a method for it ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), Open).
- **Two rare cases in which a key goes astray,** found by seeded runs at 20 times their usual number. F3 can choose another window if several keys came before dm had a turn. And a letter that is typed in the moment in which its window closes is lost.
- Themes, and a sound for the alarm.
- Whether a pad's transcript can be kept or searched after the logout, and how a text is copied between ASPIS and another machine.
- The catalog browser, and files in windows, which need the editor.

## Consequences

- **dm isn't a terminal.** A program from elsewhere that moves a cursor needs the terminal pads that come with the POSIX layer.
- **People who knew Apollo have to look for the keys,** which stood in blocks beside the letters there. The pairs on F1, F4, F6, F7, F9 and F10 are the same as on its keyboard. Everybody has `help`, which is on Shift-F9, and the guide.
- **Of a font that is wider fewer letters fit on the screen,** and of a much wider one a row has fewer than 80. A family whose bold letters aren't as wide as its regular ones can't be chosen for windows.
- **A Mac laptop needs fn** for these keys, unless its setting is changed.
- **A person who looks away can miss where the focus is,** since the frame doesn't show it. The input line of the window with the focus can still be covered by what comes later: another window that is moved over it, or `wp -b`. F3 shows it then.
- **A copy of a crashed dm or shell can hold the text of windows.** Both may be copied, encrypted, but not while they hold a passphrase (the project owner, 2026-12-31; [0098](0098-encrypted-copies-of-crashed-servers.md)). So such text can outlast the logout, for as long as a copy is kept. *Decided, not built:* no node makes copies yet, and how that moment is marked is C85's to design, on the safe side.
- **All pads take up to 16 MiB for their transcripts.** With all of them full, a fifth of dm's heap of 22 MiB is free. The goal was a third, and is missed. The Raspberry Pi 4 has to show whether that is too much.
- **How fast it is,** measured on QEMU with 4 cores on a developer's Mac (Apple M5 Max) that had other work too, on 2026-12-30 and 31, with a screen of 1024 by 768 on `bootfb` (the boot test `dm-times`). In milliseconds: the middle value of each of three runs, from the lowest to the highest, and the worst of all three. **One run can be three times as fast as the next,** so none of them alone says much:

  | What | Goal | In emulation | On Apple's hypervisor |
  |---|---|---|---|
  | A key until its letter is there | 50 | 64 to 79, 202 | 3 to 6, 99 |
  | Enter until the whole page of `help` is there | 100 | 427 to 575, 808 | 49 to 98, 212 |
  | Enter until the whole answer of `ld /services` is there | 100 | 281 to 575, 959 | 44 to 73, 164 |
  | Enter until the whole page of `pst` is there | 100 | 170 to 542, 842 | 86 to 96, 308 |

  - **In emulation every goal is missed.** On the hypervisor each is met in the middle and missed at worst. On a screen of 800 by 600 `pst` missed it there in the middle too in one run of three, with 232. A pad that scrolls gets some 20 pictures a second on both.
  - **Beside a shell that loops and a program that floods its pad,** dm answers F12 within 180 ms of the press, and says within 58 that a program is told to stop (goal: 1,000). Both are upper bounds, since a picture is taken only every 160 ms or so, and the first one after the keys are up. A letter took 862 ms once, on the hypervisor, and 231 at worst in the other runs. Why isn't known. **Since the process manager, the fonts and the pad in relief came,** F12 takes longer there (2027-01-01, at 1280 by 1024 on the virtio GPU): 25 to 272 ms in 12 runs on the hypervisor, and 421 to 848 in 11 of 14 in emulation. The other three, while the Mac was busy, took 1,026 to 1,446. In emulation the empty pad is on the screen 6 ms after the press. What dm puts into it came 498 to 699 ms after the press in three runs, most likely because the program that floods takes of dm's share too. Which of the three costs how much wasn't measured. The boot test allows 4 seconds in emulation for now (the project owner, 2027-01-01; [0036](0036-qemu-configuration-and-test-builds.md), rule 5), until a later build makes dm faster there ([D196](../design/design-backlog.md#decided-on-2026-12-31-and-not-built)).
  - Most of a letter's time in emulation goes into asking Display SVG whether more has come, some 28 ms. One call that reads all of a window manager's streams would save about 20 of them ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md)). It isn't built.
  - dm's threads may use 30% of a core together there, and 25% in the build with the login, which signs no tokens itself. At rest they use about a tenth of a percent, while somebody types up to 4, and beside a flood up to 16.
  - **The login's pad is there about as soon as the plain one before it,** but in emulation its first picture isn't (`login-window-pad-times`, 2026-12-31, on the same Mac while it had other work). In milliseconds, the middle and the worst:

    | What | Before, on the hypervisor | Now | Before, in emulation | Now |
    |---|---|---|---|---|
    | dm's start until the first picture of the pad, 6 times | 366, 465 | 376, 405 | 1,384, 1,803 | 1,832, 2,230 |
    | F12 with nobody logged in, until the boxes are there, 8 or 9 times | 35, 205 | 33, 51 | 31, 38 | 33, 212 |
    | A letter in a box, 30 a run, the middle of each run | 29 and 31, 110 | 9 and 12, 86 | 71 and 86, 222 | 80 to 95, 238 |
    | F12 with somebody logged in, 20 a run, the middle of each run | 9 and 36, 124 | 35 and 38, 88 | 148 and 199, 345 | 196 and 200, 635 |

  - **The first F12 after a quiet minute took longer in emulation:** 33, 190 and 212 ms in three runs, and 27 and 38 in two before. Every later one took 73 at most.
  - **Drawing the whole pad takes up to 3,227 of the 4,000 units,** for a new passphrase with both boxes full, with letters from the font. Display SVG has those 4,000 for it in one turn ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md)), and most of what is used is the logo's. Before it took 69. The logo is sent once, in 16 KiB with all the rest, and each letter behind the first one in a box takes 12 octets and 2 units.
  - **It takes more memory:** Display SVG has 8,049 pages of its 24,640 in use with two windows open, 1,273 to 1,278 more than before, which is 5 MiB. dm's heap has 2,020,640 octets at its fullest and had 1,973,120, of 22 MiB, and dm's file is 81 KiB larger.
  - These are times on the firmware's screen. Those at 1280 by 1024 on the virtio GPU, which a person's window has now, and those of a window that is pulled are in [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), Measurements.
  - **Since letters come from fonts** ([0109](0109-fonts-are-bound-late.md)) each was measured once more, one run each on the hypervisor: a letter 4 ms and 3 before, the whole answer of `ld /services` 87 and 135, and `help` 135 and 54. By the line above, one run says little. Emulated nothing was measured with them.
- **Which core dm gets in production is open.** In the test images it is on core 2, with 25%. With everything that a first login needs, core 2 would have 113% in production, and 97% without the network server. Core 0 or core 3 has room for it. A test of `tools/boot-manifest` has the sums ([the cores](../design/node-components.md#5-the-cores)).
- **dm and its shells are too large for a full node today.** A shutdown may have to clear 160 MiB at most ([0081](0081-shutdown-reboot-and-power.md)). dm may hold 27 MiB of that, the process manager with its shells 17 and the node manager 3, and 23.2 MiB are left for them. So 23.8 MiB are missing, before the login has anything. The test images have fewer other servers, so all fits there. **Settled by the project owner on 2026-12-31:** once production has the login, a shutdown may have to clear 288 MiB, and the root server has 40 s for its own work, after a measurement with every server at its full size. Until then the 160 MiB and 20 s stay. *Not built.* The 288 count Display SVG with 96 MiB, which is right for a screen of 1024 by 768, and four shells. So they have room neither for a larger screen nor for more shells.
- **Production is to have screens of up to 5120 by 2880 pixels,** which is 5K (the project owner, 2026-12-31). *Decided, not built.* What that asks of Display SVG and of a shutdown is in [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), Consequences. dm's largest window, 2560 by 1440, would be a quarter of such a screen, for `wfull` too. The choice of the letters' size (rule 1) has to come with it.
- **A window can be without a picture.** All windows together may have 6,291,456 pixels, which is Display SVG's limit. dm gives them to the window with the focus first, and then to those that can be seen, from the front. **One for which none are left says so,** "No room for its text. Click here to show it.", and a click gives it the focus. It keeps its text. With new pads at their own places, every window that can be seen has its text at 1024 by 768, however many there are. At 1280 by 1024 one is without it from 12 pads on, at 1920 by 1080 from 8 and at 1920 by 1200 from 7. *Open:* a limit that follows the screen's size. It costs 8 octets of Display SVG's memory for each pixel, which a shutdown has to clear. That number has to grow with more windows and larger screens.
- **`aspis.pad/1` can still change.** dm's own program serves it to the shell, in test images. Like the interfaces of the login and the rights, it is published only once 256 windows and the mouse are in, since publishing can't be undone (the project owner, 2026-12-31).

## References

- [0011, dm](0011-dm-window-system.md)
- [0065, typed errors and minor versions on the wire](0065-typed-errors-and-minor-versions-on-the-wire.md)
- [0070, the object ID format](0070-the-object-id-format.md)
- [0100, input from keyboards and pointers](0100-input-from-keyboards-and-pointers.md), [0103, Display SVG's surfaces](0103-display-svgs-surfaces-the-focus-and-the-pad.md), [0104, the SVG profile](0104-the-svg-profile-and-the-documents-tree.md), [0105, the command language](0105-the-command-language.md) and [0109, fonts](0109-fonts-are-bound-late.md)
- [0098, encrypted copies of crashed servers](0098-encrypted-copies-of-crashed-servers.md) and [0099, the token profile and login](0099-the-token-profile-and-login.md)
- [0113, the process manager and a login's programs](0113-the-process-manager-and-a-logins-programs.md)
- [Using ASPIS](../guide/using-aspis.md), parts 1 and 2
- [A mockup of the login's pad](../mockups/login.svg)
- `interfaces/aspis/pad/v1.idl`, `crates/dm`, `crates/pad`
- [AEGIS and Domain/OS](../research/aegis-domain-os.md), section 2.9
