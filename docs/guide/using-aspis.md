<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Using ASPIS

*2026-12-24, updated 2027-01-01. How to log in, work with windows and type commands on an ASPIS node. For the person who sits down at the machine. It rests on [ADR 0011](../decisions/0011-dm-window-system.md) (the window system), [0031](../decisions/0031-abnf-is-not-a-command-language.md) (the command language isn't a protocol grammar), [0105](../decisions/0105-the-command-language.md) (the command language), [0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md) (F12 and who gets the keys), [0106](../decisions/0106-dm-pads-and-keys.md) (windows, pads and dm's keys, proposed), [0099](../decisions/0099-the-token-profile-and-login.md) (the login) [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md) (the disk's passphrase) and [0109](../decisions/0109-fonts-are-bound-late.md) (fonts, proposed).*

> **You can try the login, the windows and the commands on a Mac today,** with one command: [Try it](#try-it-first). It starts a trial realm in QEMU, in a *test image*. That is a build of ASPIS for its own tests, with keys that everybody has. **ASPIS's ordinary images have no login, no windows and no commands yet.** There only these parts can be seen: the start in QEMU, the rights legend among the start messages, and the question for the disk's passphrase, which a node with a store on its disk asks at each start. This guide describes what is being built, so that you can see how it will work, and so that the builders have one text to follow. Where the finished system differs, this guide gets corrected. The [status in the README](../../README.md#status) says what runs today.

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

### Try it (first)

In the Mac's Terminal, in the repository's folder, with [what you need](#what-you-need-on-the-mac) at hand:

```text
cargo xtask run --window --login
```

**Everything in this realm is public.** Its keys are the tests', and your passphrase could be read on the Mac. So use no name and no passphrase that you use elsewhere.

1. **The first time it sets up a realm by itself,** which takes some minutes. Then QEMU's window opens, and is small at first ([its size](#the-window-and-its-screen-first)). Click into it, so that all keys reach ASPIS.
2. **Type nothing at the question for the disk's passphrase.** The command answers it.
3. Wait until the pad in the middle says "Press F12 to log in." Press **F12**, on a Mac laptop with fn.
4. Two boxes appear. Type `alice` into the one behind "Username:", and Enter. Type the one-time code that the Terminal shows into the one behind "Passphrase:", and Enter. Then choose a passphrase, and type it twice.
5. You have a pad. Try `help`, `ld /`, `crd /lab`, `pst` and `date`. Pull the window by its title, and by a side or a corner ([moving and sizing](#moving-sizing-and-hiding-windows-first)).
6. Press F12 again, the arrow down and Enter. The screen is locked, and F12 and your passphrase open it.
7. `lo` logs you out, and `shut` turns the node off. The realm stays for the next time.

**For somebody without an administrator's rights,** log in as `bob`. The Terminal shows a code for them too. `cargo xtask run --window --login --new-realm` erases the realm and sets up another.

### Try a font of your own (first)

The letters in the windows come from font files that ASPIS reads while it runs. The system's own are Noto Sans Mono, in regular and bold. You can give a node another font, without building anything anew and while it runs.

1. Start [the trial](#try-it-first), and log in as `alice`, the administrator. If the Terminal says that the realm is older than the commands for fonts, start it once with `--new-realm` too.
2. Look at what is there: type `lfont` in a pad.
3. **On the Mac, in another Terminal window,** in the repository's folder, put a font on the *font disk*. That is a small disk of its own, which the node reads and can't write. Courier New is on each Mac:

   ```text
   cargo xtask fonts add "/System/Library/Fonts/Supplemental/Courier New.ttf"
   ```

   It checks the font as the node will, and says what to type there:

   ```text
   courier-new.ttf: "Courier New", weight 400, upright. Windows can use it, and documents.
   On the node, lfont -disk shows what is there, and fl loads one:
     fl courier-new.ttf, and then: stfont "Courier New"
   ```

4. **In the pad,** load it, and have all windows use it:

   ```text
   lfont -disk
   fl courier-new.ttf
   stfont "Courier New"
   ```

   Every window changes at once, and so do the bar and the login pad. The console's window keeps the kernel's own letters.
5. Type `shut`, and start the trial again with the same command as in step 1, without `--new-realm`. The login pad has the font already, before anybody has logged in.
6. `stfont` alone goes back to Noto Sans Mono, and `dlfont "Courier New"` takes the font off the node.

- **Only an administrator can load, choose or take away a font.** Everybody can look with `lfont`. What is chosen holds for everybody on the node.
- **Whether you may use a font is between you and its license.** ASPIS doesn't look at that.
- On the Mac, `cargo xtask fonts list` shows what is on the font disk, and `cargo xtask fonts remove courier-new.ttf` takes a file off. The node keeps what it loaded.
- **Larger letters:** `--letters 20` behind the command that starts the trial. It takes 12 to 40 pixels, and without it letters have 15. You can't change their size while ASPIS runs **(later)**.

[Part 3](#lfont-the-nodes-fonts-first) has the four commands.

### Try it without a login (first)

The same windows and commands, for whoever wants to see them sooner: this needs no realm of its own and no passphrase.

In the Mac's Terminal, in the repository's folder, with [what you need](#what-you-need-on-the-mac) at hand:

```text
cargo xtask run --window --dm
```

**Nobody is logged in there, and everybody has the keys of this realm.** So type no passphrase that you use anywhere, and nothing that nobody may read. The disk is new at each start, and nothing on it stays.

1. The first time, building takes some minutes. Then QEMU's window opens. Click into it, so that all keys reach ASPIS. Control-Option-G gives the mouse back to the Mac.
2. **Type nothing at the question for the disk's passphrase.** The command answers it.
3. Wait until the pad in the middle says "Press F12." Press **F12**, on a Mac laptop with fn, and then **Enter**. Whoever sits there is an administrator of that realm.
4. The first pad opens. Try `help`, `ld`, `pst`, `obty /` and `netstat`. The first command that asks a server takes a moment longer.
5. Try [the function keys](#the-function-keys-first), a second pad with Shift-F1, a click into another window, and [moving and sizing](#moving-sizing-and-hiding-windows-first) one with the mouse.
6. To end it, close QEMU's window, or press Control-C in the Terminal.

What is different from the rest of this guide:

- **There is no lock and no logout.** F12 says so, and `lo` closes its own pad and nothing else.
- **The date is wrong.** The screen begins at 2027-02-01, since the test's certificates do.
- **`lusr` ends with an error,** since the login service isn't there.
- The rights legend is among the start messages, and not in the first pad.

### The window and its screen (first)

With `--login` and with `--dm` ASPIS has a screen of 1280 by 1024 pixels. QEMU fits all of it into its window, however large that is. **Pull the window's corner to make it larger,** or choose Enter Fullscreen in the menu View on a Mac. That doesn't change the number of pixels. These options do, or change how they look:

| Option | Does |
|---|---|
| `--resolution 1920x1200` | Another size. The others are 1920x1080, 1680x1050, 1600x900, 1440x900, 1280x1024, 1280x800 and 1024x768 |
| `--no-gpu` | A machine without the virtio GPU, the graphics card that QEMU plays. Its screen has 1024x768, and no other size |
| `--no-smooth` | Shows each pixel as a sharp square when the window is larger than the screen. Without it a Mac's window shows the enlarged picture softly, if this QEMU can do that |

**What the window shows while ASPIS starts** is less even than it should be. The screen changes its size twice:

1. The firmware, and the question for the disk's passphrase.
2. "Display output is not active.", for about a second. Nothing is wrong then. ASPIS's driver of the card hasn't started yet.
3. The logo, the rights legend and the start messages, on a screen of 1024 by 768. So the picture gets narrower for some seconds.
4. The windows, or the login pad, on the whole screen.

With `--no-gpu` the screen has 1024x768 from that question on.

### Two passphrases

| | The disk's passphrase | Your login passphrase |
|---|---|---|
| Belongs to | The machine | You |
| Asked | At each start, before ASPIS runs | At each login, and to unlock the screen |
| Opens | Everything that the node stores | What you have rights to |
| If it is forgotten | Everything on the disk is lost | See [below](#a-forgotten-passphrase) |

- **You can't change your login passphrase yet,** but for the first one, which you choose with your code. The first prerelease, ASPIS SR β1.0, waits for a way to do it ([ADR 0101](../decisions/0101-versions-their-names-and-releases.md), rule 9). Whether it is a command or a page of the pad isn't settled **(open)**.
- Use two different ones. ASPIS can't compare them for you, because no part of it ever has both.
- Both follow the same rules: 15 to 128 characters, at least five of them different, and not one of the common ones that a thief tries first. Five or more random words are good.
- Use only the letters, digits and signs of an American keyboard. ASPIS reads the keyboard as an American one at first, whatever is printed on the keys.
- **A machine may one day keep the disk's passphrase in its own settings,** if you want that, so that it starts without you. That isn't built. Whoever takes such a machine has everything on it.
- **Give the disk's passphrase only to people whom you trust with everything.** Whoever knows it, and can also copy the disk, can become anybody in the realm.

### What you need on the Mac

- A copy of the ASPIS repository.
- Rust, in the version that the repository's file `rust-toolchain.toml` names.
- QEMU, the Quick Emulator: a program that acts as a whole computer in a window.
- mtools, and Docker, which builds the program that starts ASPIS.

The [README's status](../../README.md#status) has this list too, under "Building". `cargo xtask` is the project's build tool. Type its commands in the Mac's Terminal, in the repository's folder.

### Set up a realm, once (first)

Before anybody can log in, somebody creates the realm. On a Mac, a command of the build tool does it. **It exists already,** for realms that are tried out. A realm that you found this way can't be logged in to yet: for that there is [the trial](#try-it-first).

```text
cargo xtask found --test-build
```

1. It asks for the realm's name, the name of the first administrator, whether the Mac's clock is right, and a passphrase for the node's disk. **The realm's name is permanent.** A new name means a new realm.
2. It starts a new node, which creates the realm. This takes some minutes in QEMU, since several keys are made.
3. It shows two secrets in the Mac's terminal, once:
   - **the recovery key,** a long random key that belongs to the root key's file;
   - **a one-time code,** with which the first administrator logs in the first time.
4. It asks you to type both back, from your paper. If you can't, no realm is kept.
5. It says how to start the node.

You get two files. One is the node's disk. The other has the **root key's file**. Keep that one and the recovery key in two different places, neither of them the Mac. Whoever has both has the realm's most important key. Your terminal may keep what it showed, so close it afterwards.

[Founding a realm](../design/founding-a-realm.md) says all of this in full: what to have ready, what to write down, where to keep it, and what is lost without it. A pad on ASPIS's own screen that does all this comes **(later)**, before the first release for real machines.

**A realm's first node must stay on** once the realm has more nodes. While it is off, nobody can be given access and nobody's can be taken away, and after 10 minutes, unless the realm chose another time, the other nodes let nobody in, and end all access that is open and their connections to each other ([ADR 0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 9).

### Start it in QEMU on a Mac (first)

In the Mac's Terminal, in the repository's folder:

```text
cargo xtask run --window
```

On a Mac with an Apple processor ASPIS then runs on that processor itself, and not in an emulated one, which is much slower. The Terminal says which it is. If you need the emulated one, add `--accel tcg`.

This command exists already, but its window shows no login and no windows of ASPIS's. With `--login` it does, for [the trial realm](#try-it-first), and with `--dm` it shows [windows without a login](#try-it-without-a-login-first). This is what appears then, in order, beside [what the window says in between](#the-window-and-its-screen-first):

1. **Some lines of the firmware,** the program that starts the machine.
2. **The question for the disk's passphrase.**
3. **ASPIS's logo, the rights legend and the start messages.**
4. **The login pad.** The start messages go away.

The command as it stands here names no disk. `cargo xtask run` also has the option `--disk <file>`, which starts a disk image that exists already, and keeps what ASPIS writes to it. A realm's disk is started that way today, in the terminal and without a window: `cargo xtask found` prints the whole command at its end. **Don't rename or move that disk.** The node takes it for another machine then, and locks the realm's keys. How a realm of your own will be started with a window isn't settled **(open)**.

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

ASPIS prints a rights legend twice: at the start, and at the top of your first pad after each login. The one at the start is in every image, on the screen and on the serial line. Apollo's system showed one too, in the first pad after the login. ASPIS's version and a copyright line stand above it, with the holder, the years and "and contributors". Then:

> RIGHTS LEGEND. Use, duplication, modification or disclosure of this software, by the U.S. Government or anyone else, is subject to the Mozilla Public License 2.0. For the Government it is commercial computer software, provided under its public license (DFARS 227.7202-1, FAR 12.212).

- FAR is the Federal Acquisition Regulation, the purchasing rules of the United States government. DFARS is the Defense Federal Acquisition Regulation Supplement, which adds the Department of Defense's own.
- **It takes nothing away from you.** The license gives everybody the right to use, copy and change ASPIS ([ADR 0008](../decisions/0008-mpl-2.0-license.md)).
- You needn't press a key or agree to anything.

### F12, the attention key (first)

**Press F12 before you type your login passphrase. Every time, to log in and to unlock.** The disk's passphrase is the exception: that question comes before ASPIS runs, and F12 does nothing there.

Why: once programs run, one of them could draw a window that looks like the login. F12 protects you from that.

- F12 always goes to the system. No program ever gets it, whatever else is held down.
- When you press it, all windows disappear, with their titles and all text in the pads, and so does the [bottom row](#the-screen-first). Programs get no more keys.
- The real login pad says "Press F12 to log in.", or "Press F12 to open the screen." if it is locked. It has no box to type in before F12. **So once ASPIS runs, a pad that lets you type a passphrase without F12 is a false one.**
- **The bar at the very top of the screen says "This is ASPIS's own pad"** as long as the real pad is there, before F12 and after it. No program can draw on that bar or cover it, and it never says so while windows are there. A program can write the same words, but only below the bar.
- **The look of the pad proves nothing.** A program can draw the same pad in its window, with the same logo and the same boxes. Only F12 and the bar show which one is real.
- **ASPIS never asks for your login passphrase anywhere else.** No command and no program does.
- **A program in a pad can ask to get each key by itself,** as an editor does, and can then hide what you type. So a pad can look as if it asked for a passphrase. Only F12 leads to the real login. A mark in the window's title is planned for as long as a program gets the keys that way **(later)**.
- **The disk's passphrase is asked for only at a start, before the bar at the top has appeared.** Once you have seen the bar, a question for it is false, until the next start. If in doubt, press F12: a false one vanishes, and the real pad comes.

**F12 in the middle of your work locks nothing.** dm shows your name and three choices: back to the windows, lock, and log out. The arrows choose, and Enter takes. Escape goes back at once. Going back needs no passphrase, and your programs go on all the time. If the screen was locked already, only your passphrase opens it.

After F12, wait until the pad is ready. What you type before that is dropped, with no sign. Type it again. If you press F12 while you type a passphrase, it is cleared, and you begin again.

F12 doesn't protect you from a camera, a changed machine, or the computer that QEMU runs on. Your Mac sees every key.

### Your name and passphrase (first)

![A mockup of the login pad on a black screen: at the top the bar with ASPIS's version, the words "This is ASPIS's own pad" and the date and time, and in the middle a deep yellow pad. The logo, a hoplite with shield and spear, and the word aspis stand out of the pad as if raised. Below them are the labels Username and Passphrase, each with a box to its right that looks sunk into the pad. The first box has the name alice, and the second a mark for each character of the passphrase and a red cursor. Three lines below them say what to type the first time and what the keys do](../mockups/login.svg)

*A mockup.* The name, the marks and the time are samples. The pad is there from the start, with ASPIS's logo. After F12 it has two boxes, one behind "Username:" and one behind "Passphrase:". The look alone proves nothing, since a program can draw the same pad in a window: [F12](#f12-the-attention-key-first) and the bar at the top show that it is the real one.

1. Press F12.
2. Type your name into the box behind "Username:", and press **Enter** or **Tab**. That leads to the passphrase. The box that your letters go into has a thin black line inside, and the red cursor. **Shift-Tab** leads back to the name, and a click into a box goes there. **After a click, look where the cursor is before you type:** a letter typed in the very same moment can still go to the box that you came from. Each box keeps what you typed in it, until you press Enter in the last one, Escape or F12. Tab stops at the last box and doesn't go around.
3. Type your passphrase. It shows a mark for each character, never the text. **Enter** sends both. If the name is empty, it sends nothing, and the cursor stays here. Shift-Tab leads to the name. **Check that the cursor is in the passphrase's box before you type it.** Escape clears everything, and you begin again with the name.
4. Wait while it says "Checking. This can take some seconds." With Apple's hypervisor, which QEMU uses on a Mac with Apple's processors, your first pad is there after about 3 seconds. Without it that takes 5 to 8 seconds, and up to 16 on a busy machine. F12 stops it, and you begin again.

Then you see your first pad, with the rights legend at the top and a line to type in. If somebody tried wrong passphrases on your name since your last login, it says how many.

**The first time, you have no passphrase yet.** Type your name, and then your one-time code into the box behind "Passphrase:". The code has no box of its own, and a line below the two says so. The pad then asks for a new passphrase, twice: behind "New passphrase:" and behind "Once more:". Tab, Shift-Tab and a click lead between these two boxes as well. After that the code is used up.

- You can type the code with or without its hyphens.
- The first administrator's code comes from setting up the realm. It has no end.
- Everybody else gets a code from an administrator **(later)**. Such a code ends after 7 days.
- **Whoever uses the code first becomes that person.** If the pad says that your code was already used, and you didn't use it, tell an administrator at once.

**If the node has no date,** nobody can log in fully, because a login has an end time. If you are an administrator and log in, the pad shows the time of the machine's clock after your passphrase. Press Enter if it is right. If not, type the right one, such as `2026-12-30 21:45`, and Enter. **All times there are UTC,** Coordinated Universal Time, and not your own.

- If the date is earlier than one that the node has had already, the pad asks a second time: "Set the date back?" It offers "No" first. Say yes only if you are sure. What has ended could count again.
- **Your own locked screen opens without a date,** and asks nobody for one. An administrator reads beside dm's line then: "The node has no date. To set one, log out and in again."
- An ordinary start in QEMU doesn't need any of this, since QEMU's clock is the Mac's.

### When it doesn't let you in (first)

- **A wrong name and a wrong passphrase get the same answer.** So nobody can find out which names exist.
- **The first five wrong tries cost nothing.** After that you wait: 5 seconds, then twice as long each time, up to 5 minutes. A restart doesn't clear the count.
- **You are never locked out for good.** A good login clears what your next login tells you of. The waits get shorter with time alone.
- Check Caps Lock, and that the keyboard is read as an American one.

These are all the sentences with which the pad can turn you away. A test holds them to what the pad says. Where one has a number, yours may differ.

| The pad says | What it means |
|---|---|
| That isn't right. Press F12 and try again. Is Caps Lock on? The keyboard is read as an American one. | The name, the passphrase or the code is wrong. It doesn't say which |
| There were too many wrong tries, so this wasn't checked. | It may have been right. Wait, and type it again |
| The next try is checked in 20 seconds. | How long you wait. The field comes back by itself when it is over |
| This account is suspended. Ask an administrator of the realm. | Your passphrase was right. Only whoever types the right one hears this |
| That code was already used. If you didn't use it, tell an administrator at once: somebody else has your account. | A code is good once |
| That code has ended. An administrator can make a new one. | Its 7 days are over, or the node's date was put back |
| The login service failed before it was done. Press F12 and try again. | You aren't logged in |
| The login service failed, and may have stored your passphrase. Press F12, and try the new passphrase first. | If the new one isn't right, use the code again |
| The login service gave no answer. Press F12 and try again. | You aren't logged in |
| The login service gave no answer. Press F12, and try the new passphrase first: it may be stored. | As above |
| If you just chose a passphrase, try it: it may be stored. | You pressed F12 while it was being stored |
| There is no memory for that. Press F12 and try again. | dm, the program that shows the pad, has no memory left at the moment |
| The node has no date, so nobody can log in yet. An administrator has to log in first, and confirm the date. | See [above](#your-name-and-passphrase-first) |
| Only an administrator can confirm the date. One of them has to log in first. | The same |

**While something is missing,** the pad says what. "This goes on by itself as soon as it can." stands below if nothing was typed. If something was, it says "What you typed is erased. Press F12 and try again."

| The pad says | What it means |
|---|---|
| One moment. | The pad asks the login service whether it is ready |
| The login service isn't there yet. | The node is still starting, or the service starts again after a failure |
| The login service is still starting. | The same |
| The storage server doesn't answer, or the disk is full. | Without it nobody can be checked |
| The realm's list of people isn't there yet. | It comes from another service, a few seconds after the start |
| The key service doesn't answer yet. | It signs what a login needs |
| The service for random numbers doesn't answer yet. | |
| The time service doesn't answer yet. | |
| There is no memory free to check a passphrase with. | A check needs 64 MiB |
| Too many logins are open. One of them has to end first. | A person can have 16, and a node 128 |
| The login service can't do that at the moment. | It has no better word for it |

**While you type:**

| The pad says | What it means |
|---|---|
| A passphrase has no such character. It wasn't taken. | Only the letters, digits and signs of an American keyboard are |
| A name has at most 63 characters. | |
| Not tried: a passphrase has 15 to 128 characters. | It cost no try. Type it again |
| Not sent: the name is empty. Shift-Tab leads to it. | You pressed Enter at the passphrase. It cost no try, and what you typed there is still in its box. The cursor stays there, so that nothing of a passphrase gets into the box that shows its letters |
| This box is still empty, so nothing was sent. | You pressed Enter behind "Once more:" without a new passphrase above it. Type that now. The lower box still has its text |
| That is too short. It needs at least 15 characters. | These five are about a new passphrase |
| That is too long. It can have 128 characters at most. | |
| That needs at least 5 different characters. | |
| That is one of those that anybody tries first. | It is on a list of common ones |
| That has a character that no passphrase can have. | |
| That can't be a passphrase here. Choose another one. | |
| The two weren't the same. Type both again. | |
| That looks like a one-time code. Choose another one. | You couldn't log in with it |

**If the pad's title is "This node was restored",** the disk was copied, an older copy was put back, or the disk is in another machine. The realm's keys are locked, and the pad takes no passphrase. **Don't type one.** At first the only way out is to set up a new trial realm. If you were logged in when that happened, the same page takes the place of the lock's. It says whose screen it is, and "The windows stay locked as long as the keys are." You can't unlock or log out there, and what was only in your windows is lost. On a machine with a power key, that key shuts the node down in order. The trial has none, so close QEMU's window.

**If you are logged in and no command does anything,** the shell has ended, or there is none that is free. The pad says when the next one starts, or that it waits for one. See [When a program hangs](#when-a-program-hangs-first). `lo` on [dm's line](#dms-command-line-first), F1, logs you out all the same.

### Lock, log out and shut down

| What | How | What happens | |
|---|---|---|---|
| Lock | By itself after 15 minutes without a key or the mouse | Your programs go on. Press F12 and type your passphrase to come back | **(first)** |
| Lock now | Press F12, then the arrow down and Enter | The same | **(first)** |
| Log out | `lo`, or F12 and "Log out" | Your pads close, **and everything in them is erased.** The login pad comes back | **(first)** |
| Shut down | `shut` | It asks once more, then stops the node in order. Only administrators may | **(first)** |
| Start again | `shut -r` | The same, and then the node starts and asks for the disk's passphrase | **(first)** |

**A locked screen shows whose it is and why, and nothing else.** Only that person's passphrase opens it, whatever happens to the node's programs meanwhile. It says one of these:

| The pad says | What it means |
|---|---|
| You locked it. | |
| It locked itself, since nobody used it for 15 minutes. | A program that writes doesn't count as use |
| You typed your passphrase 24 hours ago. | It is asked for again after a day, even if you were busy the whole time. Later each realm can choose how long that is **(later)** |
| The login service ended, so nobody can say who is logged in. | It starts again by itself. Your windows are still there |
| The login service didn't renew your login in time. | The same |
| The screen's server started again. | The same |
| You have a new passphrase, or a code for one. | An administrator made you a code, or you changed your passphrase elsewhere |

- **If dm itself ends, your windows are gone,** and the login pad comes. It says: "dm has started again, and all windows are gone. If a command was changing something, that may or may not have happened."
- What you typed at the pad and left there is erased after 15 minutes too.
- **Nobody else can log in while the screen is locked.** Before ASPIS SR 1.0, an administrator is to be able to log in there. That ends your login and closes your windows, which they never see **(later)**.
- **Pressing the machine's power key** shuts the node down in order, for anybody. A second press turns the power off at once, and what wasn't saved is lost. The disk stays usable ([ADR 0081](../decisions/0081-shutdown-reboot-and-power.md), rule 3). How to press this key in QEMU isn't described yet **(open)**.
- **Shutting down takes a few seconds as a rule, and may take up to four minutes,** while the node's servers finish their work. The screen may go dark or stand still well before the end. Wait until the machine is off. Don't pull the plug, and don't press the power key again: both turn the power off at once.
- **If a shutdown hangs,** a node with a watchdog, a part that restarts a machine that no longer answers, starts again by itself, after about five minutes at the most. It then asks for the disk's passphrase. A node without one stays as it is. Then the power key turns it off: press it, and once more a few seconds later ([ADR 0082](../decisions/0082-supervision-of-system-servers.md), rule 7).

### Who learns that your node is there

- **Five public time servers.** An ordinary image of ASPIS on a network with IPv6 asks them for the date, from its first minute on: `nts.netnod.se`, `ptbtime1.ptb.de`, `any.time.nl`, `time1.mbix.ca` and `ntp0.cam.ac.uk`. So their operators, and whoever runs the networks on the way, can see that a node is there. The kernel argument `root.network-time.servers=none` turns this off. Then a person has to confirm the date. The trial realm asks nobody ([ADR 0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 11).
- **Whoever runs a network can recognize the node** when it comes back, by the address of its network card. A made-up card address for each network is planned, before laptops move between networks **(later)** ([ADR 0089](../decisions/0089-node-networking.md), rule 4).

### What a trial realm means (first)

**The first realms are for trying out. They may be erased later.** The login pad says so: "This realm is for trying out, and may be erased later." Don't keep anything in one that you can't lose. Nobody outside the project has checked ASPIS's security. In a trial realm, some ways back from a mistake don't exist yet.

### A forgotten passphrase

| Forgotten | At first | Later |
|---|---|---|
| The disk's | **Everything on that disk is lost.** Nobody can reset it, and the authors of ASPIS can't either. See [A forgotten passphrase](../design/a-forgotten-passphrase.md) | The same |
| Your login passphrase, and there is another administrator | There may be no command yet that makes a new code | An administrator makes a new code for you. Your things stay as they are |
| The only administrator's login passphrase | **The realm is lost.** Set up a new one | An emergency way in, with the root key's file, the recovery key and the first node together. It is due before ASPIS SR 1.0 |

So write both passphrases down, and keep the paper in a safe place away from the machine.

## 2. Windows and pads

> **You can try all of this in [the trial](#try-it-first).** No ordinary image of ASPIS has dm yet. The table of dm's commands and that of the function keys are compared with what is built, so that they stay true to it. What is said in words is compared with nothing.

**dm** is ASPIS's window system. It is named after Apollo's Display Manager, and [looks like it](#colors-and-pointer-first).

### The screen (first)

- **The bar at the top** belongs to dm. It shows ASPIS's version on the left, such as `ASPIS 0.01a`, and your name and the time on the right. Without a date it says `no date`. While the login pad or the lock is there, it [says that this is the real one](#f12-the-attention-key-first). The realm and the node are to stand in the middle **(later)**: dm doesn't know them yet, so the login pad can't show you which realm you log in to. No window ever covers it. Hidden windows are listed behind the version, as in `Hidden: 2, Console`. The number is the one in the window's title.
- **The desktop** below it has the windows.
- **The bottom row** has three small windows of dm's own, side by side. They are always there while you are logged in, and gone while the login pad or the lock screen is up.
  - **dm's command line** is on the left, with the label `Command:`. F1 moves the cursor to it.
  - **The alarm** is in the middle. Two bells appear in it when a program writes into a window that is hidden or partly covered. There is no sound. `aa` on dm's command line accepts the alarm, and `ap` also shows you the window. If several windows call, each is accepted by itself, the one that has waited longest first, and the bells stay until none is left.
  - **dm's messages** are on the right. A long one is shown in up to six rows until you press the next key.
- **The console's window** has the kernel's messages. It is there only if you may read logs, and it goes away when the screen locks or you log out. The kernel is the innermost part of the system.

At most 16 windows can be open. **On a large screen some of them may have no room for their text:** from about 12 pads on with 1280x1024, and from about 7 on with 1920x1200. Such a window says so. Click on it, and its text is there again. Nothing in it is lost, and another window that lies further back is without its text then. **For now, at most four pads can take commands.** One more opens all the same, and says that it waits for a shell that is free. Up to 256 of each are planned, with limits that a node's administrator can change **(later)**. The *shell* is the program that takes commands.

### Colors and pointer (first)

Windows have the colors of Apollo's Display Manager, each a pale ground with a darker title and frame: yellow with brown, green with a darker green, orange with red, and cream with blue. Your first pad is yellow, the next windows are green, orange and cream, and then it begins again. The bar and dm's command line are cream and blue too. The login pad, the lock and the choices after F12 are one pad of a deeper yellow, with ASPIS's logo, raised edges and sunk boxes. A program can draw the same in its window. **So a look never proves that something is dm's. The bar at the top and F12 do.**

**The letters** are Noto Sans Mono, 15 pixels high, and 80 of them fit in a row of your first pad. An administrator can [choose another font](#fl-stfont-and-dlfont-load-choose-and-take-away-a-font-first). The kernel's letters, which you see at the start and in the console's window, are ready-made pictures and stay as they are.

The desktop is black, and so is the text. Only titles are white. Warnings and errors are black too, and `?` or `??` marks them.

The mouse pointer is a small red arrow, much as on Apollo, with a filled tip and a thin white outline so that you see it on every color. The arrow goes when you type, or a second after the mouse rests. The text cursor is a blinking red block, there for a second and gone for half a one. It shows where your letters go, and you can see both at once: the arrow lies above. The [picture in the README](../../README.md) shows how it all looks.

### What a pad is (first)

A pad is a window for text. It has two parts:

- **The input line,** at the bottom, where you type. It is as many lines long as you need. Enter runs it. Its last two columns stay empty, so that the sign in the window's corner hides nothing that you type.
- **The transcript,** above it. It has everything that was typed and shown, from the beginning. It only grows at its end. Its first line is ASPIS's version, such as `ASPIS 0.01a`.

**A line in white on the window's dark color is dm's own,** such as that first one, or the one that says that a program has ended. No program can write a line that looks so.

**Reading the version.** `ASPIS 0.01a` is a preview. The releases after it are called `ASPIS SR β1.0` and so on: SR stands for software release, as on Apollo. β1.0 is the first prerelease, and 1.0 will be the first full release. The numbers follow [Semantic Versioning](https://semver.org/).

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

The function keys belong to dm. No program gets any of them. If you hold one down, it acts once. Only Shift makes a difference. The words in capitals are the labels of Apollo's keyboard. F11 and F12 are ASPIS's own. F13 to F24, where a keyboard has them, are dm's too, and do nothing yet.

**On a Mac laptop, hold fn with each of these** ([On a Mac](#on-a-mac)).

| Key | Alone | | With Shift | |
|---|---|---|---|---|
| **F1** | **CMD** | Goes to dm's command line | **SHELL** | Opens a new pad for commands |
| **F2** | **NEXT WNDW** | Goes to the next window | | Goes to the window before |
| **F3** | **POP** | Brings the window to the front, or puts it to the back if it is there already | | Hides the window |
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

- **Focus.** One window has the focus, which means that it gets what you type. The red block is in it, at once and also beside the arrow, and its frame looks like all others. While you move or size a window there is no red block, since letters go nowhere then. The focus changes with F2 or Shift-F2, which go through the windows in the order in which they were opened, or with a click. It never changes because the mouse merely passes over a window. If you hold a key meanwhile, Shift too, let go of it and press it again: in the new window it counts only then.
- **To the front:** F3. If nothing covers the window, F3 puts it behind the others. If nothing of it can be seen there, the window at the front gets the focus, so that what you type never goes to a window that is wholly behind others. The same holds when you move a window under another one. When a window gets the focus by a click or F2, it comes to the front only if its input line is covered, wholly or in part, or if nothing of it could be seen. So you always see the line that you begin to type in.
- **Placing.** A new window goes where there is room: into a large place at the left or a small one at the right, and further down if others are there. You can move it, and windows may overlap.
- **Move:** pull the window by its title with the mouse. Or press Shift-F4, use the arrows, and press Enter.
- **Size:** pull a side, a corner or the sign in the lower right corner with the mouse. Or press F4, use the arrows, and press Enter.
- **On a Mac laptop, hold fn with F4.**
- **Meanwhile a hollow frame shows** where the window goes, and the window stays where it is. It goes there when you let go of the button, or with Enter.
- **To give it up, press Escape.** F12 and dm's other keys do that too, and so do the lock, the logout and the window's end. Then the button does nothing until you press it again. A press of the button also gives up what the arrows were doing.
- **Where to take hold.** The sign is three small steps in the window's dark color. A side is a strip: four pixels inside the window, and four outside where no other window lies. So the upper side is the topmost edge of the title. Within 16 pixels of a corner you have both sides. If windows overlap, you get the one on top.
- **A click moves nothing.** Only when the mouse has gone three pixels with the button down does the window follow.
- **The arrows** go by one character, and with Shift by one pixel. With F4 they move the right and the lower side.
- **How far.** A window always stays whole between the bar and the bottom row, so you can always reach its title. It has at least 200 by 119 pixels. One that fills the screen can't be moved. If you size it, it no longer fills the screen.
- **Hide:** Shift-F3. The window is then listed in the bar, and its program goes on. The command `wi -w` shows the one again that you hid last. `wi -w pad0001` or `wi -w 1` shows that one, and so does the beginning of the title that its program gave it. If several fit, dm lists them.
- **Close:** F10. If a program still runs in the window, dm asks first. Enter closes it, and Escape leaves it. Letters do nothing, and a click anywhere or a function key means no. The console's window is only hidden. **This doesn't log you out.** If no pad is left, press Shift-F1 for a new one, or press F1 and type `lo` to log out.

### Copy, cut and paste (first)

1. Press F5 (MARK) where the text begins.
2. Move to where it ends.
3. Press F6 (COPY), or Shift-F6 (CUT) in the input line.
4. Go to where you want it, and press F7 (PASTE).

With the mouse, drag over the text instead of steps 1 and 2. Marked text is black on the dark color of the window's title.

- You can copy from any transcript. You can't cut there, since a transcript never changes.
- **The text in the console's window can't be marked or copied.** To copy a message of the kernel's, print it in a pad with `logs`.
- There is one copy at a time, for all windows. It is erased when you log out.
- Nothing that you type into the login pad can be copied.
- **The character under the cursor at the end isn't copied,** as on Apollo. If you marked nothing, COPY takes the text from the cursor to the end of the line.
- The mark ends after copying, when you change the text, and when you go to the other part of the window. Escape or Control-X takes it away too.
- If a program replaces lines that you marked, the mark goes, and COPY says so and copies nothing. Mark them again.
- A pasted text never runs by itself.
- Copying between ASPIS and your Mac isn't described yet **(open)**.

**The cursor in the transcript.** A click brings it there. Without a mouse, press Alt-Up in the input line, or Control-T for the first character of the transcript and Control-B for the last.

- All four arrows move it freely. Down past the last line leads back to the input line, and so do Alt-Down, Escape and Enter. Enter does nothing else there.
- F8 (AGAIN) puts the line under the cursor into the input line, if the beginning of that line is still in the transcript. In the input line it brings the last line that you entered.
- What you type goes to the input line.

### Search (first)

You type the search on [dm's command line](#dms-command-line-first), as on Apollo: `/text/` looks forward, and `\text\` backward. In the pad, Control-R then looks forward for the same text again, and Control-U backward. Two signs with nothing between them, `//` or `\\`, go on too.

- From the input line it goes through the whole transcript. In the transcript it goes on from the cursor, and it stops at the end or the beginning. It doesn't go around.
- Any key stops a search that takes long. dm says that something isn't there only if it has looked to the end.
- Small and capital letters count as the same.
- `% $ ? * [ ] { }` need an `@` before them, and `@` is typed as `@@`. They are kept for Apollo's patterns.
- An accented letter can be stored in two ways, as one character or as two. If a program wrote it the other way, the search doesn't find it.

To search only what one command says, use `fpat`, as in `logs -last 200 | fpat storage`. Without `-last`, `logs` hands on only the newest 20 lines.

### The mouse (first)

- **The first click** into a window only gives it the focus, and brings it to the front if its input line is covered. So nothing in it changes when you change windows.
- **The next click** sets the cursor, and chooses a path or a command in a transcript.
- **Dragging over text** marks it, also with the first click. It goes on when the pointer leaves the window.
- **Pulling a title** moves the window, and pulling a side, a corner or the sign in the lower right corner sizes it ([more](#moving-sizing-and-hiding-windows-first)).
- **The wheel** scrolls the window under the pointer by three lines.
- **A click on dm's command line** goes there, as F1 does.
- **On the login pad** a click into a box goes there. The choices after F12 take no click.
- **Only the left button** clicks, marks and pulls. The arrow looks the same everywhere, also over a side that you can pull **(open)**.
- **If you click and type within the same moment,** the letter may still go to the window that you came from. The keyboard and the mouse are two devices, and nothing tells ASPIS which came first.

In QEMU the Mac's own pointer disappears over the window, and ASPIS draws its own.

### dm's command line (first)

Nearly every function key runs a command of dm, and you can type the same command yourself. Press F1, type it, and press Enter. So you can do without most keys. F1 and F12 themselves have no other way.

| Command | Does | Key |
|---|---|---|
| `tdm` | Goes to dm's command line | F1 |
| `cp` | Opens a new pad for commands. With a program's name **(later)** | Shift-F1 |
| `tn`, `tlw` | To the next window, to the one before | F2, Shift-F2 |
| `wp` | Brings a window to the front or puts it to the back. `-t`: front. `-b`: back | F3 |
| `wi` | Hides the window. `-w`: shows the one that was hidden last, or the one that you name, as in `wi -w pad0001`. `-i`: always hides | Shift-F3 |
| `wge`, `wme` | Changes the size, moves, with the arrows. Or pull the window with the mouse | F4, Shift-F4 |
| `wfull` | Fills the screen between the bar and this line, and back | F11 |
| `wh` | Holds the view. `-on`, `-off` | F9 |
| `wc` | Closes a window. `-q`: stops its program first | F10, Shift-F10 |
| `dq` | Stops what this pad runs | Shift-F8, Control-Q |
| `dr`, `xc`, `xd`, `xp`, `undo` | Mark, copy, cut, paste, undo | F5 to F7 |
| `ag` | Puts the line under the cursor into the input line, or the last one that you entered | F8 |
| `pp n`, `pv n` | Scrolls by `n` pages, by `n` lines. A negative number scrolls back: `pp -1`. Whole numbers only | |
| `ph n` | Moves the view sideways by `n` columns. A negative number moves it back | |
| `pt`, `pb` | To the top, to the bottom | |
| `aa`, `ap` | Accepts the alarm. `ap` also brings the window that called to the front | |
| `kd` | Shows all keys. `kd f5` shows F5, and `kd f5s` F5 with Shift. `kd f5s 'wp -b'` changes it until you log out. F12 can't be changed, and F1 alone stays `tdm` | |
| `help` | Lists these commands. `help wp` explains one, and `help keys` shows the function keys | Shift-F9 |
| `lo` | Logs out | |

- These commands belong on dm's line, and those of [part 3](#3-commands) in a pad. If you type a pad's command on dm's line, dm says that it belongs in a pad. A pad does the same with dm's commands. `lo` and `help` work in both, and `help` lists the commands of the place where you type it.
- A line here has the same form as in a pad, without `|`.
- **A typed command works on the window that had the focus** before you came here.
- **Escape leaves this line** without running anything, and what you typed is gone: UNDO doesn't bring it back. After Enter you are back in the window. Up brings back earlier lines, and Tab completes a command's name.
- `/text/` and `\text\` search ([Search](#search-first)).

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

1. **Press Shift-F8, or Control-Q.** This cancels the command. If it hasn't ended 2 seconds later, the shell, which is the part that takes commands, is stopped and started again. The pad and its text stay. Your working directory is `/` again.
2. **Read how it ended.** If the command was changing something, the pad says whether it happened, or that nobody knows. See [`??`](#how-a-command-ends-first).
3. A command waits at most 10 seconds for an answer in any case.

| What happens | What you see |
|---|---|
| A program writes without end | Its pad turns over quickly. Other pads go on. Stop it |
| A program crashes | Its pad stays, and the last line says how it ended |
| The shell ends | A line says so, and a new one takes the same pad by itself, at first at once. If shells keep ending, each new one starts later, up to about a minute, and the pad says in how many seconds at most. ASPIS never stops trying, but for one limit: after 4,095 starts a shell stays stopped until the node starts again. Lines that you had typed ahead aren't run, and the pad says so. If a change was under way, it says that nobody knows whether it happened |
| The login service ends | The screen locks. Press F12, and your passphrase opens it again |
| dm itself hangs or crashes | It is started again, and the login pad comes back. Your pads and what was in them are gone, and the pad says so. If a command was changing something, that may or may not have happened |

**If the screen turns black and says "The window system has stopped. This node needs a restart.",** dm has ended and hasn't come back. The black screen comes at once, and the words after 30 seconds. No key does anything then. Start the node again. In QEMU, close its window for that.

## 3. Commands

> **You can type these commands in [the trial](#try-it-first).** Each one that is marked **(first)** works there, in the *shell*, the program that takes what you type in a pad. No ordinary image of ASPIS has a shell yet.
>
> - **The trial's answers are real.** They come from ASPIS's own name service, its *node manager*, which knows what runs, and its login service.
> - **Who may do what is checked there,** with the realm's own policies. `alice` is an administrator, and `bob` isn't.
>
> The lines, tables, options and messages below are compared with what is built, so that they stay true to it. What is said in words, such as what an option does, is compared with nothing. The rows, names and times are made up.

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
| `-version` | Which version of ASPIS this is, such as `ASPIS 0.01a` |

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
| `lfont` | `family`, `weight`, `slant`, `width`, `from`, `use` | It has no `-a` |
| `lfont -disk` | `file`, `octets`, `state` | It has no `-a` |

The columns that always show never change. New ones come only with `-a` or by name. `ld` has one more, `target`, which shows with `-lt` or by name.

**`-tab`** shows on the screen exactly what a pipe would get. Use it when you write a line that you want to keep. It has no quotes, so there a text that begins a line can look like a message.

### Tab (first)

Press Tab at the end of a word to complete it. If several fit, it adds what they have in common. If it can add nothing, it shows the choices, 200 at most. A name that needs quotes gets them.

It completes command names, options after `-`, values from a list, column names after `-col`, servers' names and paths. It only looks, and never changes anything. It shows only what you may see. If the line before the cursor has a mistake, it does nothing: press Enter, and the message says what is wrong.

**It takes at most a third of a second.** If a busy node was too slow, Tab doesn't know all the names. Then it shows those that it has found, with "There may be more. Press Tab again." below them, and changes nothing in your line. While a command runs, Tab does nothing.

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

- A path that begins with one `/` starts at the node's root. One that begins with `//` starts above all nodes: `//` lists realms, and a realm's name after it leads to that realm's root **(later)**. The first commands know only your own node's names. For a path with `//` they say that one of its names isn't there.
- Any other path starts at your **working directory**, which `wd` shows and sets. After a login you start at `/`. A directory of your own comes **(later)**.
- `..` is the directory above.
- A name can have nearly any character but `/`. Quote it if it has a blank or a special character.
- The full rules are in [ADR 0078](../decisions/0078-the-realm-namespace-and-path-resolution.md).

**Directories hold names, not files.** You can make, rename and remove directories and links at first. Files with contents come **(later)**.

### What you may do (first)

Each time a command needs a part of the system, that part asks whether you have the right to it. Knowing a command gives you no right.

- **Administrators** can do everything in this part.
- **Everybody else** can see the time, the network's state, which servers run, which fonts there are and their own login, and can use what they were given. At first they can list no directory, not even `/`.
- Giving rights to others comes **(later)**.

If you lack a right, nothing happens, and the command says that you may not do it. Or it says that the thing isn't there, or that you may not see it. It doesn't say which of the two.

### Commands about names

#### `ld`: list a directory (first)

`ld [path ...]`. For something that isn't a directory, it describes the thing itself. If a path is a link, it shows what the link leads to. With several paths, each name has its path before it, as you typed it. *Name: Apollo's.*

| Option | Does |
|---|---|
| `-a` | Shows all columns |
| `-c` | Names alone, in one column. Not with `-a` or `-lt` |
| `-ent` | Shows the entry itself, not what is in it, and a link as a link |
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

What isn't a link has `-` there. The target needn't exist.

If the target has `$(` in it, as in `'/$(NODE)/lab'`, the link is a *variant link*: the name in the parentheses is replaced each time somebody follows it. No such name has a value for you yet, so for now these links lead nowhere **(later)**.

#### `obty`: show what something is (first)

`obty path ...`. Shows an object's type. `-a` adds its ID (its lasting number) and its interfaces, which say what can be done with it. *Name: Apollo's, where it could also set the type.*

```text
$ obty /lab
path   type
/lab   aspis.directory
```

Some objects can't answer at first. Then it says that the object doesn't describe itself yet, and doesn't go on to the next path.

#### `wd`: working directory (first)

`wd` shows it, and `wd path` sets it. *Name: Apollo's.*

```text
$ wd /lab
$ wd
/lab
```

It shows where you really are: if you went through a link, that is where the link led. So `wd ..` always goes to the directory above the one that `wd` shows.

### Commands about the node

#### `date`: the date and time (first)

`-d`: the date alone. `-t`: the time alone. `-a`: also how sure the node is. *Name: Apollo's. `-a` is ours.*

```text
$ date
2026-12-24 14:02:11 UTC
```

If nobody has vouched for a time, it says that the node has no date. It never shows a made-up one. If the time is too unsure to rely on, it shows it with a warning. All times are in UTC, since there are no time zones yet.

`-a` says more:

```text
$ date -a
2026-12-24 14:02:11 UTC
It may be wrong by 0.120 s.
A clock that the node trusts agreed a moment ago.
It isn't before 2026-12-23 09:00:00 UTC.
```

The third line is another one if no clock confirms the time now. The last has a date that has passed for sure, as far as the node knows. Its clock never goes back before it by itself.

#### `calendar`: vouch for the date (first)

`calendar date time`. *Name: Apollo's, where it was a tool for a machine that wasn't running normally.* You say what the time is, and the node believes you. To go back before a time that it already knew, it names that time and asks once more. Type `y` or `yes` to say yes.

```text
$ calendar 2026-12-24 14:05:00
```

The date is the year, the month and the day, and the time has 24 hours. You may leave out the seconds, as in `calendar 2026-12-24 14:05`. One word as in a pipe works too: `calendar 2026-12-24T14:05:00Z`. All of it is in UTC. Only administrators may do it.

The time is that of the moment when you press Enter, also if the line then has to wait for the one before it. If the shell didn't see you enter it, because it has just been started again, it says so and sets nothing. Type the line once more.

#### `netstat`: the network (first)

Shows the network connection, the node's addresses and its name servers. It has no options of its own at first. *Name: Apollo's, where it showed statistics.*

```text
$ netstat
what          value          state
link          up             -
address       2001:db8::52   preferred
name server   2001:db8::1    -
```

These addresses are IPv6, version 6 of the Internet Protocol. The older IPv4 comes **(later)**. `preferred` means that the address is in use. `tentative` means that the node still checks whether another machine has it.

#### `pst`: what runs (first)

Shows the processes, which are the programs that run. At first these are the node's servers. Your own programs come **(later)**. *Name: Apollo's.*

| Option | Does | Whose |
|---|---|---|
| `-s` | Servers alone | Ours |
| `-a` | All columns | Ours |
| `-r n` | Again and again, with `n` seconds between two rounds, from 1 to 3,600. Stop it with Control-Q | Apollo's |

```text
$ pst -s
name           state     since      note
storage        running   13:58:02   -
network-time   waiting   14:02:11   network
...
27 processes
```

`waiting` isn't an error. The note says what the server waits for. A time of today is shown without its date.

**`-r` may stand before a `|`,** as in `pst -r 5 | fpat -x running`. But a list that is shown again and again has no end, and `srf`, `flen` and `fpat -c` show nothing before the end. So they are refused:

```text
$ pst -s -r 5 | srf
? (shell) - srf shows nothing before the end, and with -r none comes. Leave one
  out.
  nothing happened
```

#### `logs`: the log (first)

`logs [writer]`. Shows the kernel's messages, and the servers' warnings. With a server's name, only that server's. *Ours.*

| Option | Does |
|---|---|
| `-last n` | The newest `n` lines. **20 if you leave it out,** also in a pipe. At most 10,000 |
| `-level word` | By how serious a message is. The levels are `debug`, `info`, `notice`, `warning`, `error` and `panic`. **You see that level and worse ones** |
| `-since time` | From a time on, in UTC: `14:02` or `14:02:11` for today, a date such as `2026-12-24`, or both in one word, `2026-12-24T14:02:11Z` |
| `-r n` | Again and again, with `n` seconds between, as for `pst` |

```text
$ logs network-time -last 2
time       level     writer         text
14:02:11   warning   network-time   no answer from the network
14:03:11   warning   network-time   no answer from the network
```

- **A time without a date means today.** If the node has no date, or you may not see it, write the date too.
- **If lines were overwritten** while it read them, it shows the others and says so.

**At first only what this run of the node still has in memory.** Older days, and each server's full log, come **(later)**. Only administrators may read logs, unless somebody was given the right.

#### `lusr`: who is logged in (first)

`-me`: only you. `-all`: everybody who has an account. Only administrators see others. `lusr -me` works for everybody. *Name and `-me`: Apollo's. `-all` is ours.*

```text
$ lusr
name   node                                   since
ada    01234567-89ab-4cde-8f01-23456789abcd   13:59:40
1 person
```

`node` is the node's lasting number, since nodes have no names yet. Somebody who is logged in twice has two rows, and counts as two people. A person without a name is shown by the number of the account.

#### `lfont`: the node's fonts (first)

Shows the fonts that the node can draw letters with. `-disk`: the files on the font disk instead, which `fl` can load. Everybody may look. *Ours.*

```text
$ lfont
family                weight   slant     width    from     use
"Noto Sans Mono"      400      upright   fixed    system   windows
"Noto Sans Mono"      700      upright   fixed    system   windows
"Noto Sans Math"      400      upright   varied   system   -
"Noto Sans Symbols"   400      upright   varied   system   -
"Courier Prime"       400      upright   fixed    loaded   -
```

- `width`: all letters of a `fixed` font are equally wide. Windows count in letters, so they need one of those.
- `from`: the `system` came with it, or somebody `loaded` it.
- `use`: `windows` use it. `chosen` means that windows would use it, and it isn't there: they have the system's own meanwhile, and take the chosen one again when it comes back.

If a font file on the node is damaged or can't be used, `lfont` says so at the end, and the log says why.

#### `fl`, `stfont` and `dlfont`: load, choose and take away a font (first)

Only administrators may do these, unless somebody was given the right. What they change holds for everybody on the node, and after a restart. *`fl` is Apollo's, from its Display Manager. The others are ours.*

**A font comes to the node on a disk of its own, the font disk.** On the Mac, put a file on it. It works while the node runs too, and ASPIS isn't built again:

```text
cargo xtask fonts add ~/Downloads/CourierPrime.ttf
```

That checks the file as the node will, and says the name that it has on the disk: small letters, digits, `.`, `-` and `_`. `cargo xtask fonts list` shows what is there, and `cargo xtask fonts remove courierprime.ttf` takes a file off again. What the node has loaded already stays there.

Then, in a pad:

```text
$ lfont -disk
file               octets   state
courierprime.ttf   74012    -
1 file
$ fl courierprime.ttf
$ stfont "Courier Prime"
```

- **`fl file`** loads a font from that disk, and shows its name. The whole font is checked first, which takes a few seconds, and for a large one longer. The node then has a copy of its own, and needs the font disk no more. A font of the same name, weight and slant that was loaded before is replaced. The fonts that came with the system can't be, and no font with the name of one of them can be loaded.
- **`stfont family`** has all windows use it, at once. `stfont` alone goes back to the system's own. Its regular and its bold letters all have to be equally wide, and any other font is refused here. Documents can still use it by its name.
- **`dlfont family`** takes a loaded font away, in all its weights. Whatever used it is drawn with the system's fonts from then on, and nothing is closed.

ASPIS reads TrueType and OpenType files of at most 4 MiB, each with one font in it. A node has room for 16 loaded ones, with 16 MiB together. If anything ends such a command before its answer comes, a font is there whole or not at all, and `lfont` shows which.

**What isn't right yet:** an accent that is a character of its own stands in the cell behind its letter, and text that runs from right to left isn't turned. A font that has only one weight is used for bold text as it is.

**In a trial realm that was set up before these commands came,** nobody has the right to them yet. `cargo xtask run --window --login` says so, and `--new-realm` sets up another.

#### `shut`: shut the node down (first)

`-r`: start it again afterwards. `-nq`: don't ask. *Name: Apollo's. `-r` is ours.*

It asks once more, and says that the node needs its disk's passphrase to start again. Programs are told first. Only what was completed is kept. Only administrators may do it, unless somebody was given the right. It takes a few seconds as a rule, and up to four minutes at the most. [What to do meanwhile](#lock-log-out-and-shut-down).

```text
$ shut
This node starts again only when somebody types its passphrase. Shut down?
```

Type `y` or `yes`, and press Enter. Everything else means no, and nothing happens. **Only what you enter after the question counts.** A `y` that you typed ahead is taken for the next line.

### Commands about the pad and the login

#### `help` (first)

See [Help](#help-first). *Name: Apollo's.*

#### `stcode`: explain the last error (first)

Shows everything about the last error: the command, how it ended, the interface that said it with the error's name, what that means, and the time. *Name: Apollo's, where it turned a number into words. `-u` is ours.*

```text
$ stcode
command   ld /nowhere
ended     error
error     aspis.directory/1.no_such_entry
says      One of the path's names isn't there.
time      2026-12-24 14:02:11 UTC
```

Where nobody knows whether something changed, a line says so. If the request has a number that a server may know, there is a line with it.

`-u` lists what ended with `??`, the newest last:

```text
$ stcode -u
2026-12-24 14:02:11 UTC   crd /lab/x
```

- It keeps the last 32 of them, and says how many older ones are gone.
- **It keeps no line that couldn't be read,** and no other words of a command than its options and the names that it worked on. You may have typed a passphrase at the wrong place.
- A path is written in full, so it means the same wherever you are. You can choose a command there and enter it again, if nothing is missing from it. What stands behind an option isn't kept.
- **It knows only what this shell has seen.** After a new login, or if the shell ended, it begins anew.
- Without a date it says how many seconds ago it was.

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
? (shell) - ; is kept for several commands on a line. To have it as it is, put
  an @ before it.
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
| A window could become an icon | It is hidden, and listed in the bar by its number |

### What is Apollo's, and what is ours

**Apollo's:** pads and transcripts, their colors, a command line for the screen, the short names, options with `-`, text in pipes, `@`, the words for how a command ended, the form of `? (name) - reason`, and most of the keys' labels.

**ASPIS's own:**

- the commands `logs`, `lfont`, `stfont`, `dlfont`, `wfull` and `ag`, and `help` on dm's command line;
- the options `-col` and `-tab`, `-s` and `-a` of `pst`, `-a` of `date` and `obty`, `-all` of `lusr`, `-r` of `shut`, `-num` of `srf` and `-u` of `stcode`;
- the ending `unknown`, and its `??`;
- `@:0a` for what can't be typed;
- the bar at the top, F12 as the attention key, and F11 to fill the screen;
- moving a window by its title and sizing it by its sides with the mouse, and the sign in its corner;
- the filled tip and the white outline of the pointer.

Apollo's names were looked up in its manuals of 1988: the *Aegis Command Reference*, the *Domain/OS Display Manager Command Reference*, *Using Your Aegis Environment* and *Getting Started With Domain/OS*. None of Apollo's code, fonts or icons is used.
