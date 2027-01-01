<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0105. The command language

- **Status:** Accepted
- **Date:** 2026-12-25, updated 2026-12-31

## Context

A person who is logged in to a node works in dm's pads and types commands there. [0031](0031-abnf-is-not-a-command-language.md) left open what those commands look like: whether ASPIS has an interpreter of its own beside the POSIX shell, what its language is, and how that is specified. The backlog has this as D102.

What there was before this record:

- **No command of any kind.** The POSIX layer and its shell come much later ([0012](0012-posix-compatibility-layer.md)), so until then the first commands are the only way to look at a node from its own screen.
- **Calls between programs are typed values,** and an interface's comments say what each method, field and error means ([0067](0067-the-aspis-idl.md)). A command turns a line into such calls, and their answers into lines.
- **A call can end without an answer.** The caller must then learn that nobody knows whether it happened, and nothing repeats it unasked ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 5).
- **dm has a command line of its own** ([0011](0011-dm-window-system.md)), as on Apollo.

**What the project owner decided**, on 2026-12-24, from ways that Claude offered:

- Commands are **short, as on Apollo**, with options that begin with `-`.
- **Plain text goes through pipes.** That was decided knowing the price: if a command's columns change, a line that somebody kept can break.

And on 2026-12-25, of what Claude had built:

- **A whole line is checked before any of it runs,** and either all of it runs or nothing.
- **`??` says that a call had no answer,** so that nobody knows whether it happened.
- **Characters that nobody sees are refused** in a typed line, for now.

The project owner accepted the record on 2026-12-31, after they had tried the commands.

**Everything else in this record is Claude's default.** That includes each name that isn't Apollo's, every character's meaning, every number and every message.

The ways that were compared:

- **Words**, such as `log storage last=20`, with typed values in pipes. Claude recommended this. It is easier to guess, and nothing depends on columns. It is longer to type, and people who knew Apollo wouldn't know it. Three of its ideas are in this record all the same: a whole line is checked before any of it runs, a lost answer is never hidden, and the help comes from the interfaces' comments.
- **Short names as on Apollo**, such as `logs storage -last 20` (chosen).
- **The object first**, such as `/services/log read writer=storage`. Every object would have commands from its interface, with nothing to write for each. But a person must know the interface to do anything. It may come back as a single command for calls (L33 in the backlog).
- **None before POSIX.** It saves the work, and leaves a node that nobody can look at from its screen until M7.

For the default that shapes the most others, how text passes through a pipe:

- **Fixed columns between tabs, and a choice of them by name** (chosen). It is still plain text. A line that names its columns can't silently read the wrong one.
- **A header line in the pipe**, which filters would have to know. Then a filter can't be a simple program over lines.
- **Columns by position alone**, as on Unix. A new column in the middle breaks old lines without a message.

## Decision

1. **There is one form of a line, in two places.** A pad's shell and dm's command line read lines by the same rules (2 to 5), each with a table of commands of its own. A command typed in the wrong place isn't run, and the message says where it belongs. Only `lo` and `help` are in both, and `help` lists the commands of the place where it is typed. dm's own table, and what its line has beyond this, are in [0106](0106-dm-pads-and-keys.md), rule 8, proposed.

2. **A line is a command's name, then options and arguments in any order.**
   - Blanks and tabs separate words. A name begins with a small letter, and has small letters, digits and `_`, at most 32 in all. Capitals aren't the same as small letters.
   - A plain word that begins with `-` is an option, with its full name, unless only digits come after the `-`: `-1` is a number. An option's value is the next word, whatever it looks like.
   - Nothing ends the options, so `--` is an error. A name that begins with `-` is quoted or gets an `@`: `crd '-old'` or `crd @-old`.
   - Options aren't shortened, and none stands twice.
   - A line has at most 4,096 characters, 64 words and 8 commands. One that is longer is an error.

3. **Quotes and `@` take a character as it is.**
   - `'…'` takes everything as it stands. In `"…"`, only `@` and `^` have a meaning. A quote counts at the beginning of a word only, and nothing is joined to a quoted word.
   - `@` takes the next character as it is, where that one has a meaning. Before any other it is an ordinary character. `@:0a`, with two small hexadecimal digits, is one octet. It is allowed only for what can't be typed, so that each name has one written form. The octet 0 is refused.
   - **A character that nobody can see is refused,** in quotes too, and the message says how to write it: control characters, blanks other than the space, marks of direction, and joiners. Otherwise two names could look the same. In `'…'` nothing can be written for it, so there the message has the whole word in `"…"`. U+0000 is in no name, and the message offers no way to write it. The price: names in scripts that need a joiner, such as Persian, and joined emoji are written with escapes.

4. **Characters that will mean something later are errors now.** If they were ordinary characters until then, a line that somebody kept would change its meaning on the day they begin to work.

   | Characters | Kept for |
   |---|---|
   | `;` `&` `(` `)` | Several commands, the background, groups |
   | `<` `>` | Files as input and output |
   | `*` `?` `%` `[` `]` `{` `}` `=`, and `...` as part of a path | Patterns for names |
   | `^` `!` | Variables and scripts |
   | `~` | A person's own directory |
   | `$` `\` and the backtick | Nothing yet |
   | `-` alone, `@` at the end of a line, a path as a command's name | Input, a second line, a program by its path |

5. **The whole line is checked before any of it runs:** every name, option, value, column and place in a pipe. If anything is wrong, nothing happens, and the message says what and where.
   - An unknown name never runs something near to it. The message names what is near, and for names that people bring from Unix it names ours.
   - The person's working directory is never searched for commands.

6. **The first commands are these.** The names are Apollo's where it had one for the same thing, so `ls` is `ld`. `logs` is ours, and so are `lfont`, `stfont` and `dlfont` and the options `-col`, `-tab`, `-last` and `-since`, among others.

   | For | Commands |
   |---|---|
   | Directories | `ld`, `crd`, `chn`, `dlt`, `crl`, `dll`, `obty` |
   | The node | `date`, `calendar`, `netstat`, `pst`, `logs`, `lusr`, `lfont`, `fl`, `stfont`, `dlfont`, `shut` |
   | Filters | `fpat`, `srf`, `flen` |
   | The shell | `wd`, `help`, `stcode`, `lo` |

   - **Short names, because they are typed often, and because Apollo's people know them.** What they cost is that nobody guesses them. Tab, `help`, and the message for a foreign name are the remedy.
   - `dlt` deletes one empty directory or one entry, never a tree, unlike Apollo's.
   - Every command knows `-help`, `-usage` and `-version`, each alone on its line.

7. **Text goes through a pipe as lines of columns.**
   - Each row is one line, with one tab between two fields, no header and no total. Dates are written in full, in UTC. A field without a value is `-`.
   - **A field is written in one form,** the one it has in `"…"`: `@@`, `@"`, `@^`, and `@:0a` for what can't be typed. The filters look at what it stands for.
   - **The columns that always show never change:** none is added, taken away, renamed or moved. `-a` adds more behind them, and new ones come only at its end or by name. `crates/words/columns.lock` holds them, and a test compares it. It binds from the first prerelease on, ASPIS SR β1.0 (the project owner, 2026-12-30). Until then a name and the order may still change, by an edit of this record. It is more than ASPIS promises for a beta otherwise ([0101](0101-versions-their-names-and-releases.md), rule 7).
   - **`-col name,name` takes columns by name, in that order.** A name that the table doesn't have is an error, and nothing runs. The guide tells people to use it in every line they keep. This is what is done about the known price of plain text.
   - **A list that is shown again and again, with `-r`, may go into a pipe,** as in `pst -r 5 | fpat -x running`. It has no end, so a filter that shows nothing before the end can't stand behind it: `srf`, `flen` and `fpat -c`. Such a line is an error, and nothing runs.
   - Only filters stand after a `|`: `fpat`, `srf` and `flen`. A command that changes something stands alone on its line, so no list of names is ever fed to one.
   - **A list that was cut is never taken for a whole one.** The pad says that it was cut, and `flen`, `srf` and `fpat -c` print nothing. A line over 8,192 octets is an error, and none is shortened.

8. **On the screen the same rows are a table,** with a header, aligned columns and, for some commands, a total. A name that must be quoted is shown in quotes, so it can be typed as it is seen. No text from elsewhere can pass for a second column, a line's end or a message:
   - Two columns are at least three blanks apart. A text with two blanks side by side, one that begins or ends with a blank or begins with `"`, and an empty one stand in quotes, in the last column too.
   - A text that begins its line stands in quotes also if it begins with `?`, `$` or a digit. Messages, typed lines and totals begin so.
   - `-tab` shows a table as a pipe gets it. There a text that begins a line can look like a message.
   - **A sentence that is longer than 79 columns is broken between two words:** messages, questions and the help. A pad doesn't wrap what is above its input line, so that tables stay whole. What goes on stands below the text that it belongs to, so that it never looks like another message. Names that can be chosen, and what stands in quotes or brackets, aren't broken. Rows of a table never are, and nothing that a pipe gets.

9. **Two limits stay,** and the guide and the help say them.
   - Where a field may lack a value, `-` for none can't be told from a value that is just `-`. The columns that hold a name to give back to a command never lack one, but for the target of what isn't a link.
   - A filter looks at whole lines, so a word is found in any column. `-col` first is the way around it. `fpat` finds a text only within one field.

10. **A command ends with one of eight severities.** Seven are the ones Claude noted as Apollo's (see the References): `ok`, `true`, `false`, `warning`, `error`, `output invalid` and `internal fatal`. **`unknown` is ours.**
    - On ASPIS a command is often a call to a server, perhaps on another node. If no answer comes, "error" would be a guess, and people try again after an error. `unknown` says that it may have happened. This is the outcome *indeterminate* of [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), shown to a person.
    - Its message begins with `??` and not with `?`, says "it may or may not have happened", and names the command that shows whether it did. `shut` and `lo` have none to name. Nothing is tried again by itself, but for `lo` (rule 12). No other way to end hides it: not a stop by the person, and not a later failure.
    - **It is only for a change that was sent.** If a call that only looks has no answer, nothing has changed. That is an `error` with one `?`, so `??` always means that somebody has to look.
    - An answer can say the same as none: `aspis.node/1.no_answer`, where the node manager got none from the server behind it. For a change that ends in `??` too.
    - Every other message of a command that changes something says whether anything did. With several names it lists what was done and what wasn't tried. A command that only reads has nothing to say of that.
    - A command that says nothing worked.

11. **The help comes from the interfaces.** When the interpreter is built, the first paragraph of an interface's comment becomes the text for a column or an error. So the help can't drift from the definition, and the build fails if a row names something that isn't there. What a command does, and the system's own errors, have sentences of ours, because their comments are written for programmers.

12. **The first commands are parts of the shell, and become programs later.** Starting a program for each needs a process manager that a login can use, stored programs, and their input and output. Waiting for those would put the first command much further away.
    - Each is built as if it were a program already: it gets checked words, the working directory, its rights and streams, and it returns an ending. It reads nothing of the shell's. In `crates/commands` it has one trait for all of that, and the crate doesn't know the shell.
    - `wd`, `help`, `stcode` and `lo` stay in the shell, because they are about the shell itself.
    - A command has only the rights of the person who is logged in. This record gives none. The shell asks dm for each session, and only for the interfaces and the groups of methods that the command's row names. **Beyond that it asks for the date,** with the group `time` of `aspis.node/1`: for a table that shows times, for `stcode`, and for a time without a date behind `-since`. All of them end with the line. Its one other right is its place in the pad.
    - **A change is announced before it is sent** ([0106](0106-dm-pads-and-keys.md), rule 11). If nobody takes the news, it isn't sent, and the command says so. If only dm's answer is lost, the shell says it to dm once more: that sends nothing to anybody else.
    - **No command's call is sent twice by itself,** not even one that only looks. **`lo` is the exception:** if its answer is lost, it is sent once more. The end of a login is the same however often it is asked for. A command has 10 seconds in all. They begin anew when a person has answered a question, and with each round of `-r`.
    - **A time that a person types is that of the moment when they pressed Enter.** So `calendar` counts from there if its line waited for the one before it. If the shell didn't see the line come, as after its own restart, `calendar` sets nothing and asks for the line once more.
    - **`dll` looks at a link and takes it away in one open directory,** so nobody can lead it elsewhere by a link on the path. Whoever may change that directory can still put an object in the link's place between the two calls. `aspis.directory/1`'s `unlink` can't be told to take a link alone.
    - **Tab completes only from a whole list.** If it didn't hear of all names in time, it shows what it has found, and leaves the input line alone.
    - **A stopped command that doesn't end within 2 seconds ends with its shell.** The next one takes the same pad.
    - **A person starts at `/`.** `wd` shows where the working directory really is, with no link in it, so `..` is always the directory above.
    - **The shell keeps no text of a line that it couldn't read,** since that may be a passphrase. For `stcode` it keeps the last error and the last 32 changes that nobody knows of, each with the command, its options without a value, and the names that it worked on. A path is kept whole, since the working directory may be another one later. One without room is left out and not cut, and only a command from which nothing is missing can be chosen there and typed again.

13. **This record, the table and the example list specify the language.** ABNF doesn't ([0031](0031-abnf-is-not-a-command-language.md)).
    - The table is `crates/words/src/shell.rs`: each command with its options, values, columns and calls. The check, the help, Tab and the screen all read it, so they can't disagree.
    - The example list is `crates/words/tests/lines.txt`: lines, each with what has to come of it, a message to the letter where it is an error. A change of the language shows there.
    - Where they differ, this record holds for the rules, the table for the commands, and the list for the texts.
    - A test compares the lines, tables, options and messages in part 3 of [the guide](../guide/using-aspis.md) with the crate, and the names, characters and bounds in this record. What the two say in words is compared with nothing.

## Consequences

- **All 21 commands are built, and can be typed in test images alone,** with `cargo xtask run --window --login`, and without a login with `--dm`. No production image has a shell yet. `crates/words` holds the reading and checking of a line, the pipe's text, the filters, the screen's tables, the endings, Tab and the help, tested on the host and by a fuzz target. `crates/commands` has the commands that ask a server, and `crates/shell` the shell. dm's table and its line are in `crates/dm`.
  - **The boot test `shell`** ([0036](0036-qemu-configuration-and-test-builds.md), rule 5) compares every line's answer. A test program stands in for dm, without a screen, and types `crates/commands/tests/typed.txt`, a list of lines with exactly what has to come of each. The host's tests type the same list.
  - The commands about names ask the name service there. Those about the node, and `lusr`, get fixed answers from a stand-in, so that each line and each failure can be compared to the letter.
  - **The boot test `shell-node` has the real node manager** ([0107](0107-the-node-manager.md)), and the shipped policies say who may do what. The stand-in for dm signs the tokens itself, for a guest and for an administrator. That boot doesn't have the login service, so nobody answers `lusr` there, and nobody is really logged in. **In `login-window` and `login-window-guest` people log in and type at the screen,** an administrator and somebody without rights, and every server is the real one.
  - **The boot tests of dm** have dm itself, the screen, the real node manager and the policy decision point (C46a; [0106](0106-dm-pads-and-keys.md), proposed). There a person types a few of the commands. Nobody is logged in: whoever sits at the screen acts as an administrator of a realm whose keys everybody has. Nobody answers `lusr` there, since the login service isn't in those images.
- **A change that takes longer than 10 seconds ends in `??`,** though it may still happen. The name service can take up to 50 seconds for a change of a stored directory when the disk is slow.
- **People have to learn the names.** Nobody guesses `ld` or `chn`.
- **A changed column can still break a kept line** that doesn't use `-col`. Rule 7 makes such a change a deliberate one.
- **No line can use files, variables, patterns or several commands.** Each can come later without changing what an old line does, since all of them are errors today.
- **Names from other systems can need escapes** (rule 3).
- Six commands go through the node manager ([0107](0107-the-node-manager.md)), whose interface gives their help.
- The interpreter takes two more libraries, `unicode-segmentation` and `unicode-width`, both MIT or Apache-2.0, without unsafe code and without libraries of their own. They say what a person sees as one character, and how wide it is.
- **Still open:**
  - A command that calls any method of any object (L33 in the backlog).
  - Whether the comments of interfaces are kept on a node (L32). Rule 11 uses them only when ASPIS is built.
  - A login over a production node's serial line (D44).
  - What `//` reaches. The shell has the node's own names alone, so a path that begins with `//` isn't found.
  - A person's own directory, and starting there.
  - What a variable in a link, such as `$(NODE)`, stands for in a person's shell. Until something says it, such a link leads nowhere.
  - Scripts, patterns and files, and with them what the kept characters do.

## References

- [0011, dm](0011-dm-window-system.md)
- [0012, the POSIX compatibility layer](0012-posix-compatibility-layer.md)
- [0031, ABNF specifies protocols and formats, not the command interpreter](0031-abnf-is-not-a-command-language.md)
- [0065, typed errors and minor versions on the wire](0065-typed-errors-and-minor-versions-on-the-wire.md)
- [0067, the ASPIS IDL](0067-the-aspis-idl.md)
- [0078, the realm namespace and path resolution](0078-the-realm-namespace-and-path-resolution.md)
- [Using ASPIS](../guide/using-aspis.md), part 3
- [AEGIS and Domain/OS](../research/aegis-domain-os.md), section 2.9
- Apollo, *Using Your Aegis Environment*, 011021-A00, July 1988, [PDF](https://ftp.mirrorservice.org/sites/www.bitsavers.org/pdf/apollo/SR10/011021-A00_Using_Your_Aegis_Environment_Jul88.pdf), chapter 6 and pp. 11-3 to 11-7
- Apollo, *Aegis Command Reference*, 002547-A00, July 1988, [PDF](https://ftp.mirrorservice.org/sites/www.bitsavers.org/pdf/apollo/SR10/002547-A00_Aegis_Command_Reference_Jul88.pdf). The seven severities and most commands' names come from notes that Claude took from it on 2026-12-24. They weren't compared with the manual again for this record.
