<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0113. The process manager and a login's programs

- **Status:** Proposed
- **Date:** 2026-12-31, updated 2027-01-01

## Context

A person who is logged in at a node's screen works in pads, and in each pad runs a shell ([0106](0106-dm-pads-and-keys.md)). Until now the shells were entries of the boot manifest: four of them, started with the node, whoever was logged in. A logout took away what they held, but the programs themselves went on. A shell that hung, or that a person had made do something for a long time, was still there for the next one.

[0060](0060-processes-native-spawn-and-elf.md) has a process manager that starts programs in jobs, and [0073](0073-the-root-server-and-the-boot-manifest.md), rule 7, says that until there is one, only the root server starts programs.

**What the project owner decided:**

- A logout ends all of that login's programs at once, by the process manager, before the first beta (2026-12-31). No production image gets the login before that works (2026-12-31).
- A shell that ends too often waits longer before each start, and is never given up (2026-12-30).
- Up to 256 windows and 256 shells at a time, which a node's administrator can change, and eight commands that work at once, while the next wait for their turn and the window says so (2026-12-31). **That isn't built here,** and rule 7 says what it will change.
- The shell's memory is copied after a crash, but not while it holds a passphrase (2026-12-31). That isn't built either (rule 15).

**Everything else in this record is Claude's default.** The project owner has decided none of it.

The ways that were compared for who ends the programs:

- **The root server.** It starts the shells today. But then the one process whose fault stops the node would have to know who is logged in, and start programs while people work.
- **dm.** It knows when somebody logs out. But it draws and takes every key, and would wait for starts and for memory to be cleared. And whoever takes dm over would hold every program's memory.
- **A program of its own, which has a job for programs and nothing else** (chosen). dm says what it wants, and waits for nobody.

## Decision

1. **The process manager starts and ends the programs of whoever is logged in.** Its program is `process-manager`, its entry `processes`. Who does what:

   | Who | Does |
   |---|---|
   | The root server | starts the process manager, hands it a job for programs, and ends that job with it |
   | dm | says which login it is and how many programs it wants, gives each a place, and closes what they had at the logout |
   | The process manager | starts a program for each pad that wants one, watches it, and ends it |
   | The kernel | ends a job with all that is in it, and clears its memory |

   - So far the only program is the shell, and dm's pads are the only ones who want one. Commands as programs come later, with the second half of C49a.
   - It is in test images alone so far: in the boot test's tables that have dm, and in none of production's.
2. **The root server hands it a job** ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2), which is new in each of its runs, and lies beside the run's own job.
   - **With it come five capabilities:** `programs_job`, the job; `programs_memory`, a piece of memory for kernel objects; `programs_log`, a badge of its own on the log; `programs_image`, the initial image, which can only be read; and `programs_library`, the kernel interface library, which can only be read and run.
   - **Everything in the job is reserved:** its pages, its piece and its share of a core. The memory server doesn't know it, so nobody lends a program more. A program that needs more than it has gets a fault.
   - The process manager may do with the job whatever the job's rights allow, its end included. That harms only its own programs.
   - **One entry of a node may have such a job.** The manifest's check refuses a second one, any other program than `process-manager` in production, an entry that may be debugged, one that can't run programs on their core, one whose sizes don't fit, and a share on the core that is kept for the trusted servers ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 8).
3. **Jobs lie in each other:** the job for programs, in it one job for each login, and in that one job for each program. To stop a login's job stops everything of that login, whatever a program started.
4. **The process manager has four threads, all on core 0, with 11% of it together.**

   | Thread | Share | Does |
   |---|---|---|
   | the first | 2.2% | decides, starts programs, asks them, serves |
   | dm's waker | 0.4% | waits for dm's eventcount, and wakes the first |
   | faults | 0.4% | takes the kernel's message when a program ends or crashes, and wakes the first |
   | the second | 8% | ends jobs |

   - **Jobs end on a thread of their own,** since the kernel clears their memory in the time of whoever ends them ([0058](0058-jobs-and-budgets.md)). The first thread never waits for it.
   - The other two are there because a thread can wait for one thing only.
5. **There are five rooms for four programs.** A room is what one program has: 768 pages (3 MiB), 64 KiB for its kernel objects, and 5% of core 1, which is 5 ms in each 100 ms. So the programs have 25% of core 1.
   - A room goes to a login when one of its programs needs it, and comes back when that login's job has been cleared.
   - **One login has at most four of the five,** so the next login's first shell finds a free room while the last one's are still being cleared.
   - **What it doesn't cover.** If two logouts come faster than memory is cleared, the third person's first shell waits for a room. And once a program of a login has crashed, its room is cleared before a fifth start of the same login.
6. **A program starts when a pad wants one,** and never before somebody has logged in, since it belongs to a login's job.
   - It starts in the free place that is next. While a place waits after a crash (rule 10), it is the one that fills the pad.
   - A program whose pad was closed has a second to end by itself. Then it is asked to, and a second later it is ended. That counts as an ordinary end.
   - The shell's file is checked against its digest once, when the process manager starts. Nobody can write to the initial image. If the file is damaged, every start says so.
   - **A new pad waits for its shell.** What a person types meanwhile is kept and run, but shown without the prompt in front of it.
7. **What the eight places will change.** Today a program at rest keeps its room's share of a core. So there can be only as many programs as there are rooms, and those are few. A later chunk gives the shares to the job for programs, as eight scheduling contexts that the process manager lends to whoever works, and a program at rest has none. The ninth command waits, and its window says so. Then up to 256 shells fit, and rule 5 goes. The jobs, the order of a logout and who calls whom stay as they are. The numbers of rules 4, 5 and 8 change, and the project owner's two limits come with a way to change them. (These eight places to work aren't the four places of rule 8.)
8. **dm and the process manager speak through `aspis.pad.programs/1`,** a `[local]` interface that dm serves, number `0x023b`.
   - **Each login has a number, and each logout makes a new one.** So whoever asks late still sees that there was a logout, even if somebody else has logged in by then.
   - dm says the login's number, how many programs it wants, and which places lost their pad. The answer is always the whole state, so a missed change does no harm. An eventcount says that something is different.
   - **dm never calls the process manager,** so it can't wait for it.
   - **A place** is a bind capability for `aspis.pad/1`. dm has four, mints them itself when it starts ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4), and gives one for a run of a program. When that run ends, dm cancels what the program had still asked for, ends all that was bound with it, and the place is free. The kernel keeps a stopped thread's call in the queue, so a bind of the last program would open a session in the next one's place otherwise.
   - `begin` makes a process manager the current one. An older one is refused from then on, and its programs count as ended.
   - It is unpublished until production has a process manager.
9. **The order of a logout:**
   1. dm closes the pads and all that the login had, wipes what was typed and shown, makes a new number, and shows its login pad. It waits for nobody.
   2. The process manager's first thread hears of the new number and stops the login's job. From then on none of its programs runs.
   3. It tells dm that they have ended, so their places are free.
   4. Its second thread ends each program's job, and then the login's. The kernel clears their memory, and the rooms are free.

   The next login's programs can start from step 2 on, in the free room. **No step asks a program anything,** so a program that hangs or loops delays nothing. When the last program is cleared, the log says how long that took and how many slots and sessions are left.
10. **No program is ever given up** ([0082](0082-supervision-of-system-servers.md), rule 1). After an end its place waits as the root server lets an entry wait: 0.1 s at first, twice as long after each further one, and a minute at the most. A run that has worked for a minute ends the row. dm says in the pad in how long the next one starts at the latest.
    - Each place counts for itself, and a new login begins without any wait.
    - **When a program hangs.** It is asked every 2 s whether it takes calls, and has 150 ms to answer. It is ended when it has said nothing for 20 s and has left five questions unanswered. It has 20 s to be ready. One program is asked in a turn, so a program that hangs can delay the hearing of a logout by 150 ms.
11. **When dm ends, all programs end.** The windows are gone, and nobody knows whose the programs were. The process manager ends with dm and starts with it again (`restart_with`). If nobody has ended it after 3 s, it ends itself, with its programs stopped and cleared.
12. **When the process manager ends, its programs end with it,** since the root server ends their job with the run. The windows are dm's, and keep their text. Each says that its shell has ended, and gets a new one.
    - **This is a step back in one case.** A fault in a shell still costs one window its shell. But a fault in the process manager costs every window its shell.
    - It is never given up either, and nobody may debug it: it can read the memory of its programs, and so what people type.
    - Without the entropy service it starts no program, since each gets random numbers for the IDs of its requests. What runs goes on, and it tries again.
13. **Logs.** The process manager writes fixed words and numbers alone. All programs write under one name, `programs`, and share one limit of lines, so a program that floods the log silences other programs, and not the process manager ([0096](0096-logs-crash-records-and-health-on-one-node.md), rule 4).
14. **`pst` shows the programs** after the servers, with the kind `program` ([0107](0107-the-node-manager.md), rule 10). The process manager serves `aspis.status/1` to the node manager for that. If it doesn't answer, `pst` shows the servers alone.
15. **Crash copies come with C85, through the root server.** Nothing copies memory on a node yet ([0098](0098-encrypted-copies-of-crashed-servers.md)), so nothing is lost today: a crashed program's job is ended, and cleared. **Once there is a copier, the process manager has to keep that job,** and hand it to the root server, which passes it to the copier to read only. The process manager gets no session with the copier, and holds no key. What a program was doing with a passphrase has to be known before that ([0098](0098-encrypted-copies-of-crashed-servers.md)).
16. **What a shell opened itself ends with the shell.** dm lends each shell copies of the person's sessions. A session that a shell opens on such a copy, a folder for example, ends when dm closes the copy ([0066](0066-capability-parameters-and-server-streams.md), rule 5). So nothing stays at the name service when a shell ends, whatever it did last.
    - **A program that copies its loan gains nothing by it.** With the servers whose sessions dm lends, such a copy ends with the loan too, and so does what was opened on it. All logins share dm's one account at each of them, so what one program kept would be missing for the next login's.

## Consequences

- **Measured** on the development Mac (Apple M5 Max, with Apple's hypervisor, partly beside other builds), 2026-12-31 and 2027-01-01:

  | What | Time |
  |---|---|
  | From the last key of a logout to dm's login pad on the screen | 19 to 265 ms |
  | The same with a shell that loops, by F12's third choice | 27 to 208 ms |
  | From the logout until nothing is left, with one to four programs | 1 to 213 ms |
  | From a shell's start until it is ready | 3 to 424 ms |

  Emulated on the same machine, a shell takes 1.5 to 4.5 s to start, and the clearing 0.2 to 0.8 s. Nobody has measured it on a board.
- **It was tested** with ten logouts in a row, of two people in turn: with a shell that hangs, one with an open folder, one that prints without end, four pads at once, a logout right after the login, and a shell that dies in a command. Once the clearing of four programs is held, and the next login's first shell starts all the same, in the fifth room. After each, the process manager has as many free slots and as much memory as before. The row is `logout-ends-all`, and `programs-restart` ends the process manager at six moments, one of them between a logout and the clearing of its programs ([0036](0036-qemu-configuration-and-test-builds.md), rule 5). Both run each night.
- **The memory of a login table doesn't fit in production's limits yet.** The process manager with its programs holds up to 17 MiB, which a shutdown has to clear ([0081](0081-shutdown-reboot-and-power.md), rule 4).
- **A node's trusted part has one program more.** It sees what people type, as dm and the shells do. It has no heap and no unsafe code in its logic.
- **The shell hasn't changed for it.** The process manager is to its programs what the root server is to an entry: it serves `aspis.manager/1`, takes what a program offers, and gives nobody else a grant of a program's.
- **`shell` and `shell-node`, two tables of the boot test,** still have the shell as an entry, since they have a stand-in for dm.
- **Still open:**
  - 256 shells and the eight places (rule 7), and how an administrator changes the numbers;
  - programs other than the shell, with arguments, pipes and a table of what may be started (C49a's second half);
  - the processes' own interface for starting a program ([0060](0060-processes-native-spawn-and-elf.md)), which nothing serves yet (C49b);
  - whether a first shell should be started ahead, so that the first pad doesn't wait;
  - crash copies of programs (rule 15).

## References

- [0060. Processes, native spawn and ELF](0060-processes-native-spawn-and-elf.md); [0058](0058-jobs-and-budgets.md): jobs, and who pays for the clearing
- [0073](0073-the-root-server-and-the-boot-manifest.md), rules 2, 7 and 8; [0082](0082-supervision-of-system-servers.md), rules 1 to 3 and 7; [0081](0081-shutdown-reboot-and-power.md), rule 4
- [0106. dm's windows, keys, commands and pads](0106-dm-pads-and-keys.md); [0107](0107-the-node-manager.md): `pst`
- [0066](0066-capability-parameters-and-server-streams.md), rule 5; [0072](0072-the-bind-interface-and-bootstrap-binding.md), rules 4 and 5: lent sessions, and grants of a server's own
- [0098. Encrypted copies of crashed servers' memory](0098-encrypted-copies-of-crashed-servers.md)
- The code: `crates/process-manager`, `programs/process-manager`, `programs/root-server/src/programs.rs`, `crates/boot/src/programs.rs`, `crates/dm/src/programs.rs`, and `interfaces/aspis/pad/programs/v1.idl`
