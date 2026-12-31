<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Using ASPIS

*2026-12-24, updated 2026-12-31. How to log in, work with windows and type commands on an ASPIS node. For the person who sits down at the machine. It rests on [ADR 0011](../decisions/0011-dm-window-system.md) (the window system), [0031](../decisions/0031-abnf-is-not-a-command-language.md) (the command language isn't a protocol grammar), [0105](../decisions/0105-the-command-language.md) (the command language, proposed), [0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md) (F12 and who gets the keys, proposed) and [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md) (the disk's passphrase, proposed). The records for the windows and the login are still to be written.*

> **Nearly none of this can be typed yet.** ASPIS has no login, no windows and no commands today. Only three parts exist: the start in QEMU, the rights legend among the start messages, and the question for the disk's passphrase, which a node with a store on its disk asks at each start. What [part 3](#3-commands) says about the form of a line, the columns and the messages is built too, but only as a library with tests: no program uses it yet, and no command runs. This guide describes what is being built, so that you can see how it will work, and so that the builders have one text to follow. Where the finished system differs, this guide gets corrected. The [status in the README](../../README.md#status) says what runs today.

**The marks.** Each command, key and feature has one of these:

| Mark | Means |
|---|---|
| **(first)** | Planned for the first login |
| **(later)** | Planned for after the first login |
| **(open)** | Not settled. Don't rely on it |

**All output here is an example.** Names, numbers and times are made up, and the exact wording can still change. Lines that begin with `$` are what you type, without the `$`.

An ADR is an architecture decision record, one of the project's written decisions. A *node* is one machine that runs ASPIS. A *realm* is a group of nodes, with its own people and rules. At first a realm has one node. A *pad* is a window for text, in which you type and read ([more](#what-a-pad-is-first)). A *server* here is a program of ASPIS itself that runs on the node and does one job, such as storing data. It isn't another computer.

**Contents**

1. [Logging in](#1-logging-in)
2. [Windows and pads](#2-windows-and-pads)
3. [Commands](#3-commands)

## 1. Logging in

### The short version

The very first time, [set up a realm](#set-up-a-realm-once-first), and keep its one-time code. Then, at each start:

1. Start the machine.
2. Type the disk's passphrase.
3. Wait for the login pad, and press **F12**. On a Mac laptop, press fn and F12.
4. Type your name and your own passphrase. The first time, type the one-time code in place of the passphrase, and then choose a passphrase.
5. Type commands, such as `ld /` or `help`.
6. When you are done, type `lo` to log out, or `shut` to turn the node off.

### Two passphrases

| | The disk's passphrase | Your login passphrase |
|---|---|---|
| Belongs to | The machine | You |
| Asked | At each start, before ASPIS runs | At each login, and to unlock the screen |
| Opens | Everything that the node stores | What you have rights to |
| If it is forgotten | Everything on the disk is lost | See [below](#a-forgotten-passphrase) |

- Use two different ones. ASPIS can't compare them for you, because no part of it ever has both.
- Both follow the same rules: 15 to 128 characters, at least five of them different, and not one of the common ones that a thief tries first. Five or more random words are good.
- Use only the letters, digits and signs of an American keyboard. ASPIS reads the keyboard as an American one at first, whatever is printed on the keys.
- **Give the disk's passphrase only to people whom you trust with everything.** Whoever knows it, and can also copy the disk, can become anybody in the realm.

### What you need on the Mac

- A copy of the ASPIS repository.
- Rust, in the version that the repository's file `rust-toolchain.toml` names.
- QEMU, the Quick Emulator: a program that acts as a whole computer in a window.
- mtools, and Docker, which builds the program that starts ASPIS.

The [README's status](../../README.md#status) has this list too, under "Building". `cargo xtask` is the project's build tool. Type its commands in the Mac's Terminal, in the repository's folder.

### Set up a realm, once (first)

Before anybody can log in, somebody creates the realm. On a Mac, a command of the build tool will do it. Its name is planned as `cargo xtask found`, and it doesn't exist yet.

1. It asks for the realm's name, the time and the name of the first administrator. **The realm's name is permanent.** A new name means a new realm.
2. It creates the realm. This takes a while in QEMU, since several keys are made.
3. It shows two secrets in the Mac's terminal, once:
   - **a one-time code,** with which the first administrator logs in the first time;
   - **the recovery key,** a long random key that belongs to the root key's file.
4. It asks you to type the recovery key back. If you don't, no realm is kept.

You also get the **root key's file**, on a disk image of its own. Keep that file and the recovery key in two different places. Whoever has both has the realm's most important key. Your terminal may keep what it showed, so close it afterwards.

At which point of this you choose the disk's passphrase isn't described yet **(open)**. A pad on ASPIS's own screen that does all this comes **(later)**.

### Start it in QEMU on a Mac (first)

In the Mac's Terminal, in the repository's folder:

```text
cargo xtask run --window
```

This command exists already, but today the window shows no login. This is what will appear in it, in order:

1. **Some lines of the firmware,** the program that starts the machine.
2. **The question for the disk's passphrase.**
3. **ASPIS's logo, the rights legend and the start messages.**
4. **The login pad.** The start messages go away.

The command as it stands here names no disk. `cargo xtask run` also has the option `--disk <file>`, which starts a disk image that exists already, and keeps what ASPIS writes to it. Whether a realm's disk is started the same way isn't settled **(open)**.

Closing QEMU's window is like pulling the plug. Use `shut` instead.

### The disk's passphrase (first)

This question exists already. A node asks it at each start if its disk has a store, and a node without one asks nothing. It looks like this:

```text
Type this node's passphrase to start it.
If no * shows when you type, attach a keyboard or a serial line, and start again.
Passphrase: *********************
```

- Each character shows as `*`. Press Enter at the end. The check takes a moment.
- A wrong try harms nothing. You can try as often as you like, with no wait.
- **On a new disk it asks for a new passphrase,** twice. **If you see that on a node that you have used before, type nothing and turn the node off.** The disk isn't the one it was.
- The node asks at every start, also after a crash or a power cut. No node with an encrypted disk starts again without a person.
- Changing this passphrase is planned: at the question you type `change`, the old one, and the new one twice **(later)**. Keep the old one until the node says that it was changed.

### The rights legend (first)

ASPIS prints a rights legend twice: at the start, and at the top of your first pad after each login. The one at the start exists already, on the screen and on the serial line. Apollo's system showed one too, in the first pad after the login. ASPIS's version and a copyright line stand above it, with the holder, the years and "and contributors". Then:

> RIGHTS LEGEND. Use, duplication, modification or disclosure of this software, by the U.S. Government or anyone else, is subject to the Mozilla Public License 2.0. For the Government it is commercial computer software, provided under its public license (DFARS 227.7202-1, FAR 12.212).

- FAR is the Federal Acquisition Regulation, the purchasing rules of the United States government. DFARS is the Defense Federal Acquisition Regulation Supplement, which adds the Department of Defense's own.
- **It takes nothing away from you.** The license gives everybody the right to use, copy and change ASPIS ([ADR 0008](../decisions/0008-mpl-2.0-license.md)).
- You needn't press a key or agree to anything.

### F12, the attention key (first)

**Press F12 before you type your login passphrase. Every time, to log in and to unlock.** The disk's passphrase is the exception: that question comes before ASPIS runs, and F12 does nothing there.

Why: once programs run, one of them could draw a window that looks like the login. F12 protects you from that.

- F12 always goes to the system. No program ever gets it, whatever else is held down.
- When you press it, all windows disappear, with their titles and all text in the pads, and so does the [bottom row](#the-screen-first). Programs get no more keys.
- The real login pad takes no text before F12. **So once ASPIS runs, a pad that lets you type a passphrase without F12 is a false one.**
- A bar at the top of the screen says that the real pad is there. No program can draw on that bar or cover it.
- **ASPIS never asks for your login passphrase anywhere else.** No command and no program does.
- **The disk's passphrase is asked for only at a start, before the bar at the top has appeared.** Once you have seen the bar, a question for it is false, until the next start. If in doubt, press F12: a false one vanishes, and the real pad comes.

**F12 in the middle of your work locks nothing.** dm shows your name and three choices: back to the windows, lock, and log out. The arrows choose, and Enter takes. Escape goes back at once. Going back needs no passphrase, and your programs go on all the time. If the screen was locked already, only your passphrase opens it.

After F12, wait until the pad is ready. What you type before that is dropped, with no sign. Type it again. If you press F12 while you type a passphrase, it is cleared, and you begin again.

F12 doesn't protect you from a camera, a changed machine, or the computer that QEMU runs on. Your Mac sees every key.

### Your name and passphrase (first)

![A mockup of the login pad on a black screen: at the top the bar with ASPIS's version, the words "This is ASPIS's own pad" and the date and time, and in the middle a deep yellow pad. The logo, a hoplite with shield and spear, and the word aspis stand out of the pad as if raised. Below them are the labels Username and Passphrase, each with a box to its right that looks sunk into the pad. The first box has the name alice, and the second a mark for each character of the passphrase and a red cursor](../mockups/login.svg)

*A mockup: the login pad doesn't run yet, and its words may still change.* The name, the marks and the time are samples. The look alone proves nothing, since a program can draw the same pad in a window: [F12](#f12-the-attention-key-first) and the bar at the top show that it is the real one.

1. Press F12.
2. Type your name, and then your passphrase. The passphrase shows a mark for each character, never the text. Which key leads from the name to the passphrase, and which one sends both, isn't settled **(open)**. **Check that the cursor is in the passphrase's field before you type it.**
3. Wait. The check, and what follows it, can take some seconds in QEMU.

Then you see your first pad, with the rights legend at the top and a line to type in. If somebody tried wrong passphrases on your name since your last login, it says how many.

**The first time, you have no passphrase yet.** Type your name and your one-time code. The pad then asks for a new passphrase, twice. After that the code is used up.

- The first administrator's code comes from setting up the realm. It has no end.
- Everybody else gets a code from an administrator **(later)**. Such a code ends after 7 days.
- **Whoever uses the code first becomes that person.** If the pad says that your code was already used, and you didn't use it, tell an administrator at once.

**If the node has no date,** nobody can log in fully, because a login has an end time. If you are an administrator, the pad shows the time of the machine's clock after your passphrase, and asks you to confirm or correct it. An ordinary start in QEMU doesn't need this.

### When it doesn't let you in (first)

- **A wrong name and a wrong passphrase get the same answer.** So nobody can find out which names exist.
- **The first five wrong tries cost nothing.** After that you wait: 5 seconds, then twice as long each time, up to 5 minutes. A restart doesn't clear the count.
- **You are never locked out for good.** A good login clears your count.
- Check Caps Lock, and that the keyboard is read as an American one.

| What the pad says, in short | What it means |
|---|---|
| This node was restored | The disk was copied, or an older copy was put back. The realm's keys are locked, and the pad takes no passphrase. At first the only way out is to set up a new trial realm |
| No shell is there | You are logged in, but the program that takes commands can't start. The exact way out isn't settled **(open)** |

### Lock, log out and shut down

| What | How | What happens | |
|---|---|---|---|
| Lock | By itself after 15 minutes without a key or the mouse | Your programs go on. Press F12 and type your passphrase to come back | **(first)** |
| Lock now | Press F12, and choose "lock" | The same | **(first)** |
| Log out | `lo`, or F12 and "log out" | Your pads close, **and everything in them is erased.** The login pad comes back | **(first)** |
| Shut down | `shut` | It asks once more, then stops the node in order. Only administrators may | **(first)** |
| Start again | `shut -r` | The same, and then the node starts and asks for the disk's passphrase | **(first)** |

- After 24 hours the system asks for your passphrase again, even if you were busy the whole time.
- How a second person logs in while the screen is locked isn't settled **(open)**.
- **Pressing the machine's power key** shuts the node down in order, for anybody. A second press turns the power off at once, and what wasn't saved is lost. The disk stays usable ([ADR 0081](../decisions/0081-shutdown-reboot-and-power.md), rule 3). How to press this key in QEMU isn't described yet **(open)**.

### What a trial realm means (first)

**The first realms are for trying out. They may be erased later,** and the login pad says so. Don't keep anything in one that you can't lose. Nobody outside the project has checked ASPIS's security. In a trial realm, some ways back from a mistake don't exist yet.

### A forgotten passphrase

| Forgotten | At first | Later |
|---|---|---|
| The disk's | **Everything on that disk is lost.** Nobody can reset it, and the authors of ASPIS can't either. See [A forgotten passphrase](../design/a-forgotten-passphrase.md) | The same |
| Your login passphrase, and there is another administrator | There may be no command yet that makes a new code | An administrator makes a new code for you. Your things stay as they are |
| The only administrator's login passphrase | **The realm is lost.** Set up a new one | An emergency way in, with the root key's file, the recovery key and the first node together |

So write both passphrases down, and keep the paper in a safe place away from the machine.

## 2. Windows and pads

**dm** is ASPIS's window system. It is named after Apollo's Display Manager, and [looks like it](#colors-and-pointer-first).

### The screen (first)

- **The bar at the top** belongs to dm. It shows ASPIS's version on the left, such as `ASPIS SR β1.0`, the realm and the node in the middle, and your name and the time on the right. If you are an administrator, it says so. Without a date it says `no date`. No window ever covers it. Hidden windows are listed there.
- **The desktop** below it has the windows.
- **The bottom row** has three small windows of dm's own, side by side. They are always there while you are logged in, and gone while the login pad or the lock screen is up.
  - **dm's command line** is on the left, with the label `Command:`. F1 moves the cursor to it.
  - **The alarm** is in the middle. Two bells appear in it when a program writes into a window that is hidden or partly covered.
  - **dm's messages** are on the right.
- **The console's window** has the kernel's messages. It is there only if you may read logs, and it goes away when the screen locks or you log out. The kernel is the innermost part of the system.

At most 16 windows can be open. **At the first login, at most two pads can take commands.** More come later.

### Colors and pointer (first)

Windows have the colors of Apollo's Display Manager, each a pale ground with a darker title and frame: yellow with brown, green with a darker green, orange with red, and cream with blue. Your first pad is yellow, the next windows are green, orange and cream, and then it begins again. The bar, dm's command line and the login pad are cream and blue too. **So a color never proves that something is dm's. The bar at the top and F12 do.**

The desktop is black, and so is the text. Only titles are white. Warnings and errors are black too, and `?` or `??` marks them.

The mouse pointer is a small red arrow, much as on Apollo, with a filled tip and a thin white outline so that you see it on every color. The text cursor is a blinking red block. You never see both: the arrow goes when you type, or a second after the mouse rests. The [picture in the README](../../README.md) shows how it all looks.

### What a pad is (first)

A pad is a window for text. It has two parts:

- **The input line,** at the bottom, where you type. It is as many lines long as you need. Enter runs it.
- **The transcript,** above it. It has everything that was typed and shown, from the beginning. It only grows at its end. Its first line is ASPIS's version, such as `ASPIS SR β1.0`.

**Reading the version.** SR stands for software release, as on Apollo. β1.0 is the first prerelease, and 1.0 will be the first full release. The numbers follow [Semantic Versioning](https://semver.org/).

A pad isn't a terminal. The text in it is real text, so you can go back, select it and copy it at any time. A terminal for Unix programs comes **(later)**.

**How much it keeps:** the newest 10,000 lines or 1 MiB, whichever is reached first. The 1 MiB is what the pad stores: a million plain letters at most, and fewer when lines are short or their letters aren't English. Then the oldest lines go, and the first line says how many went.

**Long lines** aren't broken. They run on past the window's edge, as on Apollo, and Shift with Left or Right moves the view by 10 columns. A line of more than 4,096 octets goes on in the next row.

**When the view moves by itself.** A new line of output brings the window to the end of the transcript and to its first column, also after you scrolled back. It doesn't while the cursor is in the transcript, or while HOLD is on. Going back to the input line does the same, unless HOLD is on. HOLD also keeps a window that you moved to the right.

**Characters that can't be shown,** and broken ones, appear as a mark, `�`.

**Nothing in a pad is saved.** There are no files with contents at first, so you can't save a transcript or a text. When you log out, or if dm itself crashes, the pads are gone.

**Some words in a transcript stand for a thing,** such as a path or a command. Choosing one puts it into the input line. It never runs by itself. A click chooses one. Without a mouse, bring the cursor to its line in the transcript, and AGAIN (F8) brings the whole line. A key for the word alone isn't settled **(open)**.

### Typing and editing (first)

| Key in the input line | Does |
|---|---|
| Enter | Runs what you typed |
| Shift-Enter | Begins a new line without running anything. Enter then hands over all of them, 16 lines at most |
| Left, Right | Moves by a character |
| Alt-Left, Alt-Right | Moves by a word |
| Control-A, Control-E | Goes to the beginning or the end of the line |
| Up, Down | Brings back earlier lines of this pad |
| Backspace, Delete | Deletes the character before the cursor, or under it |
| Alt-Backspace, Alt-Delete | Deletes the word before the cursor, or the one at it |
| Control-K, Control-D | Deletes to the end of the line, or the whole line |
| Tab | Completes a word. See [Tab](#tab-first) |
| Control-Q | Stops the command that runs in this pad |
| Page Up, Page Down | Scrolls the transcript by a page |
| Home, End | Shows the top or the bottom of the transcript |
| Shift-Up, Shift-Down | Scrolls the transcript by a line |
| Shift-Left, Shift-Right | Moves the view sideways, by 10 columns |
| Alt-Up | Goes into the transcript. See [Copy, cut and paste](#copy-cut-and-paste-first) |

Alt is the Option key on a Mac. These keys are a first choice, near to Apollo's, and can still change.

- **Words and lines that you delete can be pasted.** They take the place of what you copied last. Single characters don't.
- **UNDO (Shift-F7) doesn't reach behind Enter.** To get a line back that you ran, press Up.
- **If you type ahead** while a program runs, your lines stand above the input line until the program takes them.

**If you paste several lines,** nothing runs. They wait in the input line until you press Enter.

### The function keys (first)

The function keys belong to dm. No program gets any of them. The words in capitals are the labels of Apollo's keyboard. F11 and F12 are ASPIS's own. F13 to F24, where a keyboard has them, are dm's too, and do nothing yet.

**On a Mac laptop, hold fn with each of these** ([On a Mac](#on-a-mac)).

| Key | Alone | | With Shift | |
|---|---|---|---|---|
| **F1** | **CMD** | Goes to dm's command line | **SHELL** | Opens a new pad for commands |
| **F2** | **NEXT WNDW** | Goes to the next window | | Goes to the window before |
| **F3** | **POP** | Brings the window to the front | | Hides the window |
| **F4** | **GROW** | Changes the window's size | **MOVE** | Moves the window |
| **F5** | **MARK** | Begins a selection | | Free |
| **F6** | **COPY** | Copies what is selected | **CUT** | Cuts it out |
| **F7** | **PASTE** | Pastes | **UNDO** | Undoes the last edit |
| **F8** | **AGAIN** | Puts the line under the cursor into the input line | **STOP** | Stops what this pad runs |
| **F9** | **HOLD** | Freezes the view while the program goes on, and lets it go again, which shows the end at once | **HELP** | Shows help |
| **F10** | **EXIT** | Closes the window | **ABORT** | Closes it and stops its program, after a question |
| **F11** | | Fills the screen between the bar and dm's command line, and back | | Free |
| **F12** | **Attention** | See [F12](#f12-the-attention-key-first) | | The same |

On the login pad and the lock screen, F1 to F11 do nothing.

**One difference from Apollo:** its window keys were blocks of their own beside the letters, and programs could use the row at the top. A Mac has only that row, so here it is dm's.

### Moving, sizing and hiding windows (first)

- **Focus.** One window has the focus, which means that it gets what you type. The red block is in it, and its frame looks like all others. It changes with F2 or Shift-F2, or with a click. It never changes because the mouse merely passes over a window.
- **Placing.** A new window goes where there is room, beside the others. You can move it, and windows may overlap.
- **Size:** press F4, use the arrows, and press Enter to keep the new size or Escape to go back.
- **Move:** press Shift-F4, and then the same.
- **Hide:** Shift-F3. The window is then listed in the bar, and its program goes on. The command `wi -w` shows a window again, and `wi` alone changes over. How you say which one isn't settled **(open)**.
- **Close:** F10. If a program still runs in the window, dm asks first. **This doesn't log you out.** If no pad is left, press Shift-F1 for a new one, or press F1 and type `lo` to log out.

### Copy, cut and paste (first)

1. Press F5 (MARK) where the text begins.
2. Move to where it ends.
3. Press F6 (COPY), or Shift-F6 (CUT) in the input line.
4. Go to where you want it, and press F7 (PASTE).

With the mouse, drag over the text instead of steps 1 and 2. Marked text is black on the dark color of the window's title.

- You can copy from any transcript and from the console's window. You can't cut there, since a transcript never changes.
- There is one copy at a time, for all windows. It is erased when you log out.
- Nothing that you type into the login pad can be copied.
- **The character under the cursor at the end isn't copied,** as on Apollo. If you marked nothing, COPY takes the text from the cursor to the end of the line.
- The mark ends after copying, when you change the text, and when you go to the other part of the window. Escape or Control-X takes it away too.
- If a program replaces lines that you marked, the mark goes, and COPY says so and copies nothing. Mark them again.
- A pasted text never runs by itself.
- Copying between ASPIS and your Mac isn't described yet **(open)**.

**The cursor in the transcript.** A click brings it there. Without a mouse, press Alt-Up in the input line, or Control-T for the first character of the transcript and Control-B for the last.

- All four arrows move it freely. Down past the last line leads back to the input line, and so do Alt-Down, Escape and Enter. Enter does nothing else there.
- F8 (AGAIN) puts the line under the cursor into the input line, if the beginning of that line is still in the transcript.
- What you type goes to the input line.

### Search (later)

You type the search on [dm's command line](#dms-command-line-first), as on Apollo: `/text/` looks forward, and `\text\` backward. In the pad, Control-R then looks forward for the same text again, and Control-U backward. The part that searches exists, and dm's commands for it are still to be built.

- From the input line it goes through the whole transcript. In the transcript it goes on from the cursor, and it stops at the end or the beginning. It doesn't go around.
- Any key stops a search that takes long.
- Small and capital letters count as the same.
- `% $ ? * [ ] { }` need an `@` before them, and `@` is typed as `@@`. They are kept for Apollo's patterns.
- An accented letter can be stored in two ways, as one character or as two. If a program wrote it the other way, the search doesn't find it.

Until then, use `fpat` on a command's output, as in `logs -last 200 | fpat storage`. Without `-last`, `logs` hands on only the newest 20 lines.

### The mouse (first)

- **A click** gives a window the focus, sets the cursor, and chooses a path or a command in a transcript.
- **Dragging** marks text.
- **Moving and sizing** windows with the mouse come **(later)**. Use F4 and Shift-F4.

In QEMU the Mac's own pointer disappears over the window, and ASPIS draws its own.

### dm's command line (first)

Nearly every function key runs a command of dm, and you can type the same command yourself. Press F1, type it, and press Enter. So you can do without most keys. F1 and F12 themselves have no other way.

| Command | Does | Key |
|---|---|---|
| `tdm` | Goes to dm's command line | F1 |
| `cp` | Opens a new pad for commands. With a program's name **(later)** | Shift-F1 |
| `tn`, `tlw` | To the next window, to the one before | F2, Shift-F2 |
| `wp` | Brings a window to the front or puts it to the back. `-t`: front. `-b`: back | F3 |
| `wi` | Hides or shows a window. `-i`: hide. `-w`: show. Without either, it changes over | Shift-F3 |
| `wge`, `wme` | Changes the size, moves | F4, Shift-F4 |
| `wfull` | Fills the screen between the bar and this line, and back | F11 |
| `wh` | Holds the view. `-on`, `-off` | F9 |
| `wc` | Closes a window. `-q`: stops its program too | F10, Shift-F10 |
| `dq` | Stops what this pad runs | Shift-F8, Control-Q |
| `dr`, `xc`, `xd`, `xp`, `undo` | Mark, copy, cut, paste, undo | F5 to F7 |
| `pp n`, `pv n` | Scrolls by `n` pages, by `n` lines. A negative number scrolls back: `pp -1`. Whole numbers only | |
| `ph n` | Moves the view sideways by `n` columns. A negative number moves it back | |
| `pt`, `pb` | To the top, to the bottom | |
| `aa`, `ap` | Accepts the alarm. `ap` also brings the window that called to the front | |
| `kd` | Shows all keys. `kd key` shows one, and `kd key 'command'` changes it until you log out. F12 can't be changed. How you write a key's name isn't settled **(open)** | |
| `lo` | Logs out | |

- These commands belong on dm's line, and those of [part 3](#3-commands) in a pad. If you type a pad's command on dm's line, dm says that it belongs in a pad. A pad does the same with dm's commands. `lo` works in both.
- A line here has the same form as in a pad, without `|`.
- How you leave this line without a command, and which window a typed command works on, isn't settled **(open)**.
- **AGAIN and HELP have no typed form yet (open).** For help, type `help` in a pad.

### On a Mac

F1 to F12 reach ASPIS in QEMU's window, alone and with Shift. That was tried on one Mac on 2026-12-25. [CONTRIBUTING.md](../../CONTRIBUTING.md#which-keys-reach-aspis-on-a-mac) says how to try it on yours in a minute.

- **On a Mac laptop, hold fn for F1 to F12.** Otherwise the keys change the brightness and the sound. A setting of macOS turns this round: "Use F1, F2, etc. keys as standard function keys".
- **Page Up, Page Down, Home and End** are fn with an arrow key.
- **If F11** shows the Mac's desktop, click into QEMU's window first. Or turn that shortcut off in the Mac's settings, or type `wfull` on dm's line.
- **Control or Option with F1 to F12** reach ASPIS only while QEMU has captured the mouse. ASPIS uses none of these.
- **Command with a letter** normally goes to the Mac, not to ASPIS.
- **Control-Option-G** gives the mouse back to the Mac, if QEMU's window keeps it.

**The function keys were tried on one Mac.** The rest of this list is what Apple's pages and QEMU's source say.

### When a program hangs (first)

A program that hangs doesn't stop dm. You can always go to another window.

1. **Press Shift-F8, or Control-Q.** This cancels the command. If it hasn't ended 2 seconds later, the part that takes commands is stopped and started again. The pad and its text stay.
2. **Read how it ended.** If the command was changing something, the pad says whether it happened, or that nobody knows. See [`??`](#how-a-command-ends-first).
3. A command waits at most 10 seconds for an answer in any case.

| What happens | What you see |
|---|---|
| A program writes without end | Its pad turns over quickly. Other pads go on. Stop it |
| A program crashes | Its pad stays, and the last line says how it ended |
| The part that takes commands ends | A line says so, and a new one starts in the same pad. Whether you must press Enter for that isn't settled **(open)** |
| The login service ends | The screen locks. Press F12, and your passphrase opens it again |
| dm itself hangs or crashes | It is started again, and the login pad comes back. Your pads and what was in them are gone |

## 3. Commands

> **No shell runs yet, so none of this can be typed.** What reads a line, checks it, and makes the columns, the messages and the help is built and tested. The program around it, and the commands themselves, are still to come. The lines, tables, options and messages below are compared with what is built, so that they stay true to it. What is said in words, such as what an option does, is compared with nothing. The rows, names and times are made up.

### The form of a line (first)

```text
name  [argument | -option [value]] ...   { |  name ... }   [# comment]
```

In words: a command's name, then its arguments and options, in any order. `[ ]` means that you may leave it out, and `...` that there may be more. You type neither.

| Line | Means |
|---|---|
| `ld /services` | The command `ld` with one argument |
| `ld -a /services` | The same with the option `-a` |
| `ld /services -a` | Exactly the same |
| `logs network-time -last 20` | One argument, and the option `-last` with the value `20` |
| `pst -s \| fpat -x running` | Two commands. The second gets the text of the first |

- **Names** are in small letters, and always written out. `LD` isn't `ld`.
- **Words** are separated by blanks or tabs.
- **The whole line is checked before anything runs.** If something in it is wrong, nothing happens at all.
- **A line** has at most 4,096 characters, 64 words and 8 commands.

This is a language for people. It has nothing to do with the notation in which ASPIS's protocols are specified ([ADR 0031](../decisions/0031-abnf-is-not-a-command-language.md)).

### Options (first)

- An option begins with `-` and is written out in full: `-last 20`. There is no `-l 20`, no `-last=20`, and no `-xc` for `-x -c`. Tab saves you the typing.
- Options may stand before, between or after the arguments.
- An option's value is the next word, whatever it looks like.
- A `-` with only digits after it is a number and no option, as in `pp -1` on dm's line.
- The same option twice is an error. So are two that say different things, such as `-a` with `-col`.

**Every command has these three.** Nothing else stands on the line with them:

| Option | Shows |
|---|---|
| `-usage` | The form of the command, in a line |
| `-help` | The form, each option and column, the errors, and examples |
| `-version` | Which build of ASPIS this is |

**Every command that prints a table also has** `-col` and `-tab`. See [Columns](#columns-and--col-first).

### Quotes and @ (first)

Some characters have a meaning. To use one as an ordinary character, quote the word or put `@` before the character.

| You type | You get |
|---|---|
| `'two words'` | Everything up to the next `'`, as it is |
| `"two words"` | The same, but `@"`, `@@` and `@^` stand for `"`, `@` and `^`, and `@:` works too. A `^` without `@` is an error |
| `two@ words` | One word with a blank in it |
| `'-old'` or `@-old` | A word that begins with `-` and is no option |
| `it's` | Just that. A quote counts only at the beginning of a word |
| `ada@example.org` | Just that. `@` counts only before a special character, and in `@:` |
| `odd@:0aname` | A name with something in it that can't be typed, here a line end |

After a closing quote comes a blank, a `|` or the end of the line.

**`@:` and two hexadecimal digits,** `0` to `9` and small `a` to `f`, stand for one octet, which is eight bits. It is only for what you can't type: `@:41` is an error, since it is `A`, and so is `@:00`. In `'…'` it has no meaning. Tab writes it for you when it completes such a name.

**Characters that nobody sees are refused,** also in quotes: line ends, blanks that aren't a space, marks that turn the direction of the writing, and joiners. With one of them, two names could look the same. The message says how to write it if it does belong there, such as `@:e2@:80@:ae`, and in `'…'` it has the whole word. So names in scripts that need a joiner, such as Persian, and emoji that are made of several have to be written this way. Here too, Tab does it.

### Pipes and comments (first)

**`|` hands the text of one command to the next.** The commands that take text are the filters: `fpat`, `srf` and `flen`.

```text
$ pst -s -col name,state | fpat -x running
network-time   waiting
```

- **Only the three filters stand after a `|`,** and they stand nowhere else.
- **A command that changes something stands alone on its line.** Otherwise you might not see how it ended. `pst -s | crd x` is an error.
- **Error messages never go into a pipe.** They always come to the pad.
- If the text was cut short on the way, `flen`, `srf` and `fpat -c` print nothing and say so, because a wrong number looks like a right one.

**`#` at the beginning of a word starts a comment,** up to the end of the line:

```text
$ date    # is the clock right?
```

### Columns and `-col` (first)

A command such as `pst` prints a table. On the screen it has a header, straight columns, and sometimes a total.

**In a pipe it is plainer:** one line for each row, one tab between two fields, no header and no total. A field without a value is `-`. Dates are written in full, as `2026-12-24T14:02:11Z`, where the Z means UTC (Coordinated Universal Time). A field is written as it would stand in `"…"`: `@@` for an `@`, `@"` and `@^` for a quote and a `^`, and `@:0a` for what can't be typed. The filters look at what it stands for. A line in a pipe has at most 8,192 octets.

**On the screen,** a name that needs quotes is shown in them, so you can type it as you see it. A text with two blanks side by side is in quotes too, so that it can't look like two columns, and so is one with a blank at its beginning or end. A text that begins its line is also in quotes if it begins with `?`, `$` or a digit, so that it can't look like a message, a line that you typed or a total. What nobody can see is shown as in a pipe, such as `@:1b`. So that no text can pass for that, an `@` before a `:` or before another `@` is shown twice. A value is never cut: if it is wider than 40 columns, its line runs on.

**One limit:** where a field can be without a value, you can't tell that `-` from a value that is just `-`. Names and paths in the first column always have a value, so there `-` is the name.

**`-col` chooses columns by name,** in the order that you give:

```text
$ pst -s -col state,name
state     name
running   storage
waiting   network-time
2 processes
```

**Use `-col` in every line that you keep.** Then it can't read the wrong column. A name that the table doesn't have is an error, and nothing runs. It also helps a search: `fpat` looks at every field, so without `-col` a note with the word "running" would match too. It looks at each field by itself: to find two words in two columns, use `-a`, as in `pst | fpat -a storage running`.

| Command | Columns that always show | With `-a` also |
|---|---|---|
| `ld` | `name`, `kind` | `object`, `position` |
| `obty` | `path`, `type` | `object`, `interfaces` |
| `pst` | `name`, `state`, `since`, `note` | `kind`, `run`, `restarts`, `ended` |
| `netstat` | `what`, `value`, `state` | It has no `-a` |
| `logs` | `time`, `level`, `writer`, `text` | It has no `-a` |
| `lusr` | `name`, `node`, `since` | It has no `-a` |
| `lusr -all` | `name`, `state` | It has no `-a` |

The columns that always show never change. New ones come only with `-a` or by name. `ld` has one more, `target`, which shows with `-lt` or by name.

**`-tab`** shows on the screen exactly what a pipe would get. Use it when you write a line that you want to keep. It has no quotes, so there a text that begins a line can look like a message.

### Tab (first)

Press Tab at the end of a word to complete it. Press it again to see the choices, 200 at most. A name that needs quotes gets them.

It completes command names, options after `-`, values from a list, column names after `-col`, servers' names and paths. It only looks, and never changes anything. It shows only what you may see. If the line before the cursor has a mistake, it does nothing: press Enter, and the message says what is wrong.

### Help (first)

| You type | You see |
|---|---|
| `help` | All commands, by task |
| `help ld` | The same as `ld -help` |
| `help keys` | The function keys |
| `help pipes` | How text goes through a pipe |

```text
$ ld -usage
ld [path ...] [-a] [-c] [-ent] [-lt] [-nhd] [-col name,name] [-tab]
```

### Paths (first)

A path names something in the tree of names, with `/` between two names, such as `/services/names`.

- A path that begins with one `/` starts at the node's root. One that begins with `//` starts above all nodes: `//` lists realms, and a realm's name after it leads to that realm's root. What of this works at the first login isn't settled **(open)**.
- Any other path starts at your **working directory**, which `wd` shows and sets. Where you start after a login isn't settled **(open)**.
- `..` is the directory above.
- A name can have nearly any character but `/`. Quote it if it has a blank or a special character.
- The full rules are in [ADR 0078](../decisions/0078-the-realm-namespace-and-path-resolution.md).

**Directories hold names, not files.** You can make, rename and remove directories and links at first. Files with contents come **(later)**.

### What you may do (first)

Each time a command needs a part of the system, that part asks whether you have the right to it. Knowing a command gives you no right.

- **Administrators** can do everything in this part.
- **Everybody else** can see the time, the network's state, which servers run and their own login, and can use what they were given. At first they can list no directory, not even `/`.
- Giving rights to others comes **(later)**.

If you lack a right, the command says so, and nothing happens.

### Commands about names

#### `ld`: list a directory (first)

`ld [path ...]`. For something that isn't a directory, it describes the thing itself. *Name: Apollo's.*

| Option | Does |
|---|---|
| `-a` | Shows all columns |
| `-c` | Names alone, in one column. Not with `-a` or `-lt` |
| `-ent` | Shows the entry itself, not what is in it |
| `-lt` | Shows where links lead, in one more column |
| `-nhd` | No header |

```text
$ ld /services
name      kind
entropy   object
keys      object
memory    object
names     object
4 entries
```

#### `crd`: make a directory (first)

`crd path ...`. *Name: Apollo's.* If all goes well it says nothing.

```text
$ crd /lab /lab/notes
$ ld /lab
name    kind
notes   collection
1 entry
```

A `collection` is something that holds other things, such as a directory.

#### `chn`: change a name (first)

`chn old new`. The entry stays in its directory. *Name: Apollo's.*

```text
$ wd /lab
$ chn notes drafts
```

#### `dlt`: delete a directory (first)

`dlt path ...`. *Name: Apollo's.*

- **It deletes only an empty directory.** Apollo's deleted the whole tree. Ours refuses, and says so.
- It doesn't ask first.
- `-l` names what it deletes.

```text
$ dlt -l /lab/drafts
/lab/drafts
```

#### `crl` and `dll`: make and delete a link (first)

`crl link target` and `dll path ...`. A link is a name that leads to another name. *Names: Apollo's.*

**The new name comes first,** the other way round than with `ln -s` on Unix.

```text
$ crl /lab/s /services
$ ld -lt /lab
name   kind            target
s      symbolic_link   /services
1 entry
$ dll /lab/s
```

What isn't a link has `-` there. The target needn't exist. `crl`, `dll`, `obty` and `calendar` may come a little after the first login, if time is short.

#### `obty`: show what something is (first)

`obty path ...`. Shows an object's type. `-a` adds its ID (its lasting number) and its interfaces, which say what can be done with it. *Name: Apollo's, where it could also set the type.*

```text
$ obty /lab
path   type
/lab   aspis.directory
```

Some objects can't answer at first. Then it says that the object doesn't describe itself yet.

#### `wd`: working directory (first)

`wd` shows it, and `wd path` sets it. *Name: Apollo's.*

```text
$ wd /lab
$ wd
/lab
```

### Commands about the node

#### `date`: the date and time (first)

`-d`: the date alone. `-t`: the time alone. `-a`: also how sure the node is. *Name: Apollo's. `-a` is ours.*

```text
$ date
2026-12-24 14:02:11 UTC
```

If nobody has vouched for a time, it says that the node has no date. It never shows a made-up one. All times are in UTC, since there are no time zones yet. What `-a` adds to this line isn't settled **(open)**.

#### `calendar`: vouch for the date (first)

`calendar date time`. *Name: Apollo's, where it was a tool for a machine that wasn't running normally.* You say what the time is, and the node believes you. To go back before a time that it already knew, it asks once more. Type `y` or `yes` to say yes.

```text
$ calendar 2026-12-24 14:05:00
```

The date is the year, the month and the day, and the time has 24 hours. You may leave out the seconds, as in `calendar 2026-12-24 14:05`. One word as in a pipe works too: `calendar 2026-12-24T14:05:00Z`. All of it is in UTC. Only administrators may do it.

#### `netstat`: the network (first)

Shows the network connection, the node's addresses and its name servers. It has no options of its own at first. *Name: Apollo's, where it showed statistics.*

```text
$ netstat
what          value             state
link          up                -
address       2001:db8::52/64   preferred
name server   2001:db8::1       -
```

These addresses are IPv6, version 6 of the Internet Protocol. The older IPv4 comes **(later)**. `preferred` means that the address is in use. `tentative` means that the node still checks whether another machine has it.

#### `pst`: what runs (first)

Shows the processes, which are the programs that run. At first these are the node's servers. Your own programs come **(later)**. *Name: Apollo's.*

| Option | Does | Whose |
|---|---|---|
| `-s` | Servers alone | Ours |
| `-a` | All columns | Ours |
| `-r n` | Again every `n` seconds, from 1 to 3,600. Stop it with Control-Q | Apollo's |

```text
$ pst -s
name           state     since      note
storage        running   13:58:02   -
network-time   waiting   14:02:11   network
...
27 processes
```

`waiting` isn't an error. The note says what the server waits for. A time of today is shown without its date.

Whether `-r` may stand before a `|` isn't settled **(open)**. The list never ends then, so `srf` and `flen` would show nothing.

#### `logs`: the log (first)

`logs [writer]`. Shows the kernel's messages, and the servers' warnings. With a server's name, only that server's. *Ours.*

| Option | Does |
|---|---|
| `-last n` | The newest `n` lines. **20 if you leave it out,** also in a pipe. At most 10,000 |
| `-level word` | By how serious a message is. The levels are `debug`, `info`, `notice`, `warning`, `error` and `panic`. **You see that level and worse ones** |
| `-since time` | From a time on, in UTC: `14:02` or `14:02:11` for today, a date such as `2026-12-24`, or both in one word, `2026-12-24T14:02:11Z` |
| `-r n` | Again every `n` seconds |

```text
$ logs network-time -last 2
time       level     writer         text
14:02:11   warning   network-time   no answer from the network
14:03:11   warning   network-time   no answer from the network
```

**At first only what this run of the node still has in memory.** Older days, and each server's full log, come **(later)**. Only administrators may read logs, unless somebody was given the right.

#### `lusr`: who is logged in (first)

`-me`: only you. `-all`: everybody who has an account. Only administrators see others. `lusr -me` works for everybody. *Name and `-me`: Apollo's. `-all` is ours.*

```text
$ lusr
name   node    since
ada    first   13:59:40
1 person
```

#### `shut`: shut the node down (first)

`-r`: start it again afterwards. `-nq`: don't ask. *Name: Apollo's. `-r` is ours.*

It asks once more, and says that the node needs its disk's passphrase to start again. Programs are told first. Only what was completed is kept. Only administrators may do it, unless somebody was given the right.

```text
$ shut
This node starts again only when somebody types its passphrase. Shut down?
```

Type `y` or `yes`, and press Enter. Everything else means no, and nothing happens.

### Commands about the pad and the login

#### `help` (first)

See [Help](#help-first). *Name: Apollo's.*

#### `stcode`: explain the last error (first)

Shows everything about the last error: the interface that said it, the error, the request's number and the time. `-u` lists everything in this login that ended with `??`. *Name: Apollo's, where it turned a number into words. `-u` is ours.* What the two look like isn't settled **(open)**.

#### `lo`: log out (first)

Ends your login. Everything in your pads is erased. *Name: Apollo's.*

```text
$ lo
```

### The filters

They stand after a `|`, and work on lines of text.

#### `fpat`: find lines (first)

`fpat text ...`. Shows the lines that have one of the texts. *Name and options: Apollo's.*

| Option | Does |
|---|---|
| `-x` | Lines that have none of them |
| `-a` | Lines that have all of them. Not with `-x` |
| `-c` | Only how many lines there are. Not with `-l` |
| `-i` | Capitals and small letters count as the same |
| `-l` | Numbers the lines |
| `-rm n` | Stops after `n` lines |

```text
$ logs -last 200 | fpat -i -c storage
3
```

**It looks for plain text at first,** and not for patterns. The characters `% $ ? * [ ] { } @` are kept for patterns. To look for one, put `@` before it and quote the word: `fpat '100@%'` finds `100%`, and `fpat 'ada@@example.org'` finds `ada@example.org`. If you forget it, the message says how to write the text.

#### `srf`: sort lines (first)

`-r`: backwards. `-f`: capitals and small letters count as the same. `-num`: by the number that a line begins with. Lines without one come last. It takes at most 1 MiB and 65,536 lines. *Name, `-r` and `-f`: Apollo's. `-num` is ours.*

```text
$ lusr -all -col name | srf
ada
grace
```

It compares the first column, then the next. So put the one that you sort by in front, as in `ld -col position,name | srf -num`.

#### `flen`: count (first)

`-l`: lines. `-w`: words. `-c`: characters. Without an option you get all three, in this order. *Name and options: Apollo's.*

```text
$ lusr -all -col name | flen -l
2
```

### How a command ends (first)

**If nothing is said, it worked.** Otherwise the pad shows a message. It names the command, the reason and, in parentheses, the interface that says so:

```text
$ shut
? (shut) - You may not do this. (aspis.rpc)
  nothing happened
```

**One question mark: it failed, and here is why.** The next line says what that did:

| It says | Means |
|---|---|
| `nothing happened` | The command was refused, never arrived, or had no answer before it changed anything. You can safely try again |
| `nothing more happened` | Of several names, some were done before this one. The next line says which |
| `it may have changed something` | It began and then failed. Look before you try again |

A command that only reads has no such line, since it can't change anything.

**Two question marks: nobody knows.** The command was to change something and was sent, and no answer came:

```text
$ crd lab/x
?? (crd) "lab/x" - No answer came in time. (aspis.rpc)
   it may or may not have happened. Look with: ld lab
```

**Don't just repeat it. Look first.** For `shut` and `lo` no command shows what happened, so the message names none. ASPIS doesn't repeat it for you either. This can happen in any system that sends messages. ASPIS says so instead of guessing ([ADR 0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 5).

- **Stopping counts too.** If you stop a command that changes something, after it was sent and before the answer came, it ends with `??`. Stopping one that only reads, such as `pst -s -r 5`, does no harm.
- **With several names,** the names are done one after another. The first that fails ends the command. The pad says what was done, what failed and what wasn't tried:

  ```text
  $ crd lab/a lab/b lab/c
  ?? (crd) "lab/b" - No answer came in time. (aspis.rpc)
     it may or may not have happened. Look with: ld lab
     done: "lab/a"
     not tried: "lab/c"
  ```

- `stcode` tells more about the last error, and `stcode -u` lists what ended with `??`.

Each ending has a word, which is Apollo's: `ok`, `true`, `false`, `warning`, `error`, `output invalid` and `internal fatal`. ASPIS adds one, `unknown`, which is the `??`.

**A command may be slow the first time,** a second or more. Your rights are checked then. The next time it is faster.

### Recipes (first)

**Is everything running?**

```text
pst -s -col name,state | fpat -x running
```

If it shows nothing, every server runs.

**What went wrong lately?**

```text
logs -level warning
```

This shows warnings and what is worse, up to 20 lines. With `-last 50` it shows up to 50.

**Find something in the log**

```text
logs -last 200 | fpat storage
```

Without `-last`, only the newest 20 lines are searched.

**Watch the servers, every 5 seconds**

```text
pst -s -r 5
```

Stop it with Control-Q.

**How many servers wait?**

```text
pst -s -col state | fpat -c waiting
```

**What is this node's address?**

```text
netstat -col what,value | fpat address
```

**Make a directory, look at it, and remove it**

```text
crd /lab
ld /lab
dlt /lab
```

**Work with an odd name**

```text
crd 'my notes'
crd '-old'
dlt '-old'
```

Or let Tab write it.

**A change ended with `??`**

1. Look whether it happened, as the message says: `ld lab`.
2. If it didn't, type the command again. Up brings the line back.

**Look at long output in peace**

Press F9 (HOLD), and scroll with Page Up. Press F9 again to go on.

**Leave for lunch**

Press F12, and choose "lock". Your programs go on and your pads stay. If you forget it, the screen locks by itself after 15 minutes.

### What is refused today, and why

These characters give an error, unless they are quoted or have `@` before them. They are kept, so that they can get Apollo's meaning later without changing what an old line does.

| Characters | Kept for (later) | Until then |
|---|---|---|
| `;` | Several commands on a line | Type one line after another |
| `&` | Running in the background | Use a second pad |
| `( )` | Groups of commands | |
| `<` `>` | Files as input and output | Copy from the transcript. Nothing can be saved |
| `* ? % [ ] { } =`, and `...` in a path | Patterns for names | Write each name, with Tab |
| `^` `!` | Variables and scripts | |
| `~` | Your own directory | Write the path |
| `$` `\` and the backtick | Nothing on Apollo. Kept so that nobody gets used to them | |
| `-` alone, `@` at the end of a line, a path in place of a command's name | Reading from the input, going on in the next line, running a program by its path | |

A path in the place of a command's name stays an error however you write it. The message names the character and says what to do:

```text
$ ld /a; ld /b
? (shell) - ; is kept for several commands on a line. To have it as it is, put an @ before it.
  nothing happened
```

**These commands come later,** all with Apollo's names:

| Commands | For | Waits for |
|---|---|---|
| Any program by its name, `sigp`, `csr` | Starting programs, ending them, where to look for them | The part that starts programs |
| `acl`, `edacl`, `edrgy` | Who may do what; people and groups | The part that changes rights |
| `cpf`, `catf`, `dlf`, `mvf`, `tee`, `crpad` | Copy, show, delete and move files, and edit text | Files with contents |
| `ctob`, `uctob` | Give a name to an object, and take it away | |

A command for changing your own login passphrase isn't chosen yet **(open)**.

### If you know Unix

A command that ASPIS doesn't know is an error. For many names from Unix the message has ours, but it never runs that by itself:

```text
$ ls /services
? (shell) - There is no command ls. Near to it: ld.
  nothing happened
```

| Unix | ASPIS | Note |
|---|---|---|
| `ls` | `ld` | |
| `cd`, `pwd` | `wd` | One command for both |
| `mkdir` | `crd` | |
| `rmdir` | `dlt` | Only an empty one |
| `mv a b` | `chn a b` | Only a new name, in the same directory |
| `ln -s target link` | `crl link target` | **The other way round** |
| `rm link` | `dll link` | |
| `file` | `obty` | |
| `ps` | `pst` | |
| `dmesg`, `journalctl` | `logs` | |
| `ip address` | `netstat` | |
| `who`, `whoami` | `lusr`, `lusr -me` | |
| `date -s` | `calendar` | |
| `grep -F`, `grep -v` | `fpat`, `fpat -x` | Plain text. **`-x` means "without"** |
| `cut` | `-col`, on the command itself | |
| `sort`, `sort -n` | `srf`, `srf -num` | |
| `wc` | `flen` | |
| `man ls` | `help ld` | |
| `echo $?` | `stcode` | Words, not a number |
| `shutdown`, `reboot` | `shut`, `shut -r` | |
| `exit` | `lo` | |
| Control-C | Control-Q | |
| `cat`, `cp`, `rm`, `mv` for files | `catf`, `cpf`, `dlf`, `mvf` | **(later)** |
| `kill` | `sigp` | **(later)** |

`cp` exists in ASPIS, and means something else. On dm's line it opens a pad. A Unix shell in a terminal is planned **(later)** ([ADR 0012](../decisions/0012-posix-compatibility-layer.md)).

### If you know Apollo

Most of it will look familiar. These things differ:

| On Apollo | On ASPIS |
|---|---|
| The shell and the Display Manager had two languages, with different special characters | One form of a line for both |
| Options could be shortened | Never |
| `dlt` deleted a whole tree | Only an empty directory, at first |
| `netstat -a` asked all nodes | No `-a`. There is one node |
| `fpat` took patterns | Plain text at first. The pattern characters are kept |
| `obty` could set a type | It only shows it |
| `stcode` turned a number into words | It explains the last error in full |
| Seven words for how a command ended | One more, `unknown`, shown as `??` |
| A shell looked for a command in the working directory first | Never. Somebody could put a false `ld` there |
| The window keys were blocks beside the letters | They are on the row of function keys |
| `EXIT` was `pw;wc -q` | It is `wc`, which asks if a program still runs |
| A window could become an icon | It is hidden, and listed in the bar |

### What is Apollo's, and what is ours

**Apollo's:** pads and transcripts, their colors, a command line for the screen, the short names, options with `-`, text in pipes, `@`, the words for how a command ended, the form of `? (name) - reason`, and most of the keys' labels.

**ASPIS's own:**

- the commands `logs` and `wfull`;
- the options `-col` and `-tab`, `-s` and `-a` of `pst`, `-a` of `date` and `obty`, `-all` of `lusr`, `-r` of `shut`, `-num` of `srf` and `-u` of `stcode`;
- the ending `unknown`, and its `??`;
- `@:0a` for what can't be typed;
- the bar at the top, F12 as the attention key, and F11 to fill the screen;
- the filled tip and the white outline of the pointer.

Apollo's names were looked up in its manuals of 1988: the *Aegis Command Reference*, the *Domain/OS Display Manager Command Reference*, *Using Your Aegis Environment* and *Getting Started With Domain/OS*. None of Apollo's code, fonts or icons is used.
