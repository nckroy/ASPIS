<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0096. Logs, crash records and health on one node

- **Status:** Proposed
- **Date:** 2026-12-23, updated 2026-12-24

## Context

Until now every server writes into the kernel's log ring ([0042](0042-log-ring-and-panic-path.md), rule 5; [0073](0073-the-root-server-and-the-boot-manifest.md), rule 12). It has 256 KiB for all of them. A noisy server turns it over in four minutes, thirty of them in about nine seconds, and each write holds the kernel lock. Nothing is stored, so a node that starts again has lost what it said before. Nobody can ask a node afterwards why it went down.

An administrator needs, on one node: what each server said, how the last boot ended, which servers crashed and why, and what a node without a screen is waiting for. Other nodes' logs, traces and status are a later chunk's, C74b.

**This record is Claude's draft, and everything in it is Claude's default.** The project owner has settled one thing next to it: crashed servers' memory is copied, encrypted ([0098](0098-encrypted-copies-of-crashed-servers.md)). A log never holds such a copy.

**It says of each rule whether it is built, planned or open.** What is built runs on the host: the front end and the ring (`crates/log`, `aspis-log`), what the log service keeps (`crates/log-service`, `aspis-log-service`), and `aspis.log/1`. **No program of a node uses any of it yet.** Its servers still log as rule 12 of 0073 has it.

**Terms.** A **ring** is memory in which new lines go over the oldest. An **entry** is a server of the boot manifest. The **log service** is the program that will read the rings and keep the lines. A **place** is a writer's own part of the kept log. The **mark** is what an orderly end leaves on the disk.

## Decision

1. **Each server has a ring of its own.** *The ring is built, its memory in the root server is planned.*
   - It has 64 slots of 512 octets, in memory that the server's job outlives with it. So a server's last lines outlive its crash, and the log service's. The root server's ring has 256 slots.
   - A line's slot is claimed with one compare-and-exchange. Nobody waits, nothing is retried, and there is no lock. If two threads meet in a slot, one line is dropped and counted.
   - The reader trusts nothing in a ring. It reads each slot once into its own memory, and decodes only that.
   - *The front end is built, a server that uses it is planned:* lines at or above an entry's serial level also go to the kernel's ring, so warnings reach the serial port even if the log service is dead. Such a copy begins with the entry's name. What a server says before its ring is there has no name in front, and a line that its own ring dropped says `(only here)`. So the log service knows which lines are no copies, and keeps them.
2. **A record says little, and nothing private.** *Built.*
   - It has the count of the node's clock, a level, the server's run and a text of at most 384 octets in a ring. It may have an event's number, a date, and the call that failed.
   - The levels are OpenTelemetry's numbers: 5 debug, 9 info, 10 notice, 13 warning, 17 error. 21, panic, is the kernel's alone.
   - **Who wrote a record is no field of it.** The log service says it, from the ring that it read.
   - A call is logged if it failed or was refused, with its action and its object's ID. Its arguments, paths and names that a person chose stay out.
3. **Secrets stay out by several means, and no test proves it.** *Built, but for what the log service stores of a panic.*
   - A server that holds secrets logs with `fixed!` alone, which takes fixed words and integers. `cargo xtask lint` holds the crates on its list to that.
   - Text from a client is cut at 64 octets and escaped. Control characters are replaced, on writing and on reading.
   - Of a panic in an entry with `never_debug`, the root server says only the file and the line, and that the entry holds secrets. If it can't read them, it says so. Of any other entry it says the panic's text. *Planned:* the log service stores no more than that.
4. **The log service keeps the lines in one object of the node,** `0xf004` ([0070](0070-the-object-id-format.md), rule 5), in the encrypted store. *The logic is built, the program is planned.*
   - The object has 775 pages, or 11,335 on a volume of 1 GiB or more. The size is chosen when it is made, and all its space is reserved then. So a disk that fills up later can't stop the log.
   - **Each writer has its place, by its name in the manifest.** It can push out its own old lines and nobody else's. There are 36 places of 16 pages, or 256, and one of 64 pages, or 1,024, for the kernel and one for the root server. A name that left the manifest keeps its place until a new name needs one.
   - **A place has two halves.** One takes a page of lines each day, or four on a large volume, and the other takes all that comes after that. A flood turns the second one over in about ten minutes, and never the first. So **the first page of each day,** some 30 to 40 lines, is there for at least seven days, or 31, however much the server logs after that. A day is one of the node's running time, added up over its boots and restarts.
   - **What a server says after that page is not safe from its own flood.** If it had filled the day's page before somebody took it over, its last honest lines are the first to go. Whoever takes it over early in a day can also use the page up. *Open:* whether the second half should take less in an hour, which would keep it for longer and drop more of an honest server's lines.
   - A writer may have 8 KiB kept at once, and 32 octets in each second after that. A quarter of the 8 KiB is for warnings alone. The kernel and the root server have four times as much. What is dropped is counted.
   - A line that is equal to the one before is counted and not kept again. A line that a server wrote into its own ring and into the kernel's is kept once.
   - What was overwritten in the kernel's ring is counted as the kernel's, whoever wrote it, since nobody can know that any more. It shows with the kernel's next line.
5. **A commit comes 10 seconds after a line, or 1 second after a warning,** and at most three in a minute come sooner for a warning. *Built.* It changes 8 pages at most. Lines of storage and of its disk's driver never make one come sooner, or a warning about a slow commit would cause the next. A commit without an answer counts as not stored, and is made again.
6. **Lines go after 30 days.** *Built.*
   - 30 days are the longest, not a promise. A log usually ends earlier, by its size.
   - A line's age comes from its boot's date. One entry alone is believed about the date, the time service. A boot without a date is no newer than the start of the next boot that has one. **If nothing says how old a line is, nothing is erased by age.**
   - Crash records, boot records and the counts of who read go by the same rule. A log that is busy all the time erases as one that is quiet does.
   - **A date that jumps is not believed at once.** If it is more than seven days further on than the boots before and the node's running time allow, it erases nothing until it has stood for a day of running time, and the log service says so. That a node was off for a month looks the same, and costs that day.
   - A clock that stays wrong for longer than that may erase lines early, or leave some for as long as it was wrong.
7. **Crash and boot records are kept apart from the lines,** 16 of them. *The logic is built, the root server's events are planned.*
   - Six are for boots, ten for servers' ends. One server has at most three of the ten, and then replaces its own oldest. So a crash loop doesn't push out the others.
   - The root server writes the events `boot`, `ended`, `ending` and `copied` into its ring, since it alone sees every end. Each event is a line with a fixed form that a person can read too.
   - A boot's record says how the boot before it ended: a kernel panic, with up to 12 KiB of the kernel's report; the root server's own words; "stopped in order", with the reason and who asked; or, **if there is none of these, "not stopped in order: a power cut, a reset or a hang".** If several are there it says all of them. If lines of the kernel's report are missing, the record says so and the report says where.
   - The panic region can't tell an orderly end from a power cut ([0082](0082-supervision-of-system-servers.md), rule 8). So the log service leaves the mark on the disk when it stops.
8. **When a node shuts down, the log service stops last of the servers in its phase.** *Its `stop` is built, its place in the manifest is planned.*
   - It reads each ring once more, and its first commit has the mark, with the root server's and the kernel's lines. Then it stores the rest, those with warnings first, and begins no commit that it might not finish in 4 seconds.
   - **Each writer may have 8 KiB kept once more, and its newest lines are kept,** with a quarter for the warnings before them. A server's last lines say how it ended. The log service says how many lines it left out, and how many writers' lines found no time.
9. **Who may read is said by two bits of a grant's role** in `aspis.log/1` (`0x0222`), and without a bit there is no call. *Built.*
   - One bit is for every server's lines. The other is for crash and boot records, the kernel's report, and who read.
   - **Every method only reads.** So who reads can't tidy up.
   - Each reader has one entry for each day, with how often it bound and how often it was refused. It is a count, so whoever reads a thousand times pushes nothing out. Who binds while the log isn't open is counted once it is: 15 by their labels, and more than that together. A session that stays open shows on the day of its bind alone.
   - Whoever follows a log gets a line again when it was repeated since, with its new count.
   - A reply has at most 8 KiB, and no call looks at more than 16 pages.
   - *Planned:* in M4 only a test client has a grant. Nobody can sign in on a node before M6. *Open:* a command that reads the logs of a node's disk on another computer, with the passphrase.
10. **Each server has 16 counters** on a page beside its ring. *Built.* Once an hour, and in its `stop`, the log service writes those that changed as one line.
11. **The root server says how the node is.** *Planned.* `aspis.status/1` (`0x0223`) and one line on the serial port say which servers run, which failed, and what the node waits for. They work without the log service, storage or a network. The screen shows none of it before M6 (0042, rule 4).
12. **The log service trusts neither its rings nor its disk.** *Built.*
    - A page that can't be read costs its own lines. A first page that is damaged, or can't be read twice, 10 seconds apart, costs the log, which is made anew, and the log service says so. It never ends its own run over that.
    - While storage gives no page at all, lines stay in the rings and are read later. Only what the rings can't hold is lost, and counted.
    - A disk without room, a storage that fails or never answers, and a node without an identity stop nobody. Servers never wait for the log.
    - After a restore the node has a new authority ([0087](0087-restores-copies-and-a-nodes-new-authority.md)), and so a new object. The old one goes after 30 days, or at once if there is no room for both.

## Consequences

- **An administrator can see afterwards why a node or a server went down,** if the disk was open by then. A boot that fails before that leaves its report on the serial port alone.
- **What is lost:** as a rule at most 10 seconds of lines at a power cut, and 1 second of a warning. The lines are on the encrypted disk, so whoever loses the passphrase loses them too.
- **A server that was taken over can lie in its own log.** It can push out its honest lines in about ten minutes, but for the first page of each day, which it can push out only after seven days, or 31. It can't touch another's, with one exception: **the time service.** If it gives a date a month ahead for a whole day of running time, all servers' lines from before go. Nothing but a second node changes that, which is C74b's.
- **A log service that was taken over** can read all lines and lie about them. It has no key, no device, and no right to write into a ring.
- **Accepted records that later steps must edit, and don't yet:** 0042, rule 5, 0073, rules 2, 5, 6 and 12, 0081, rule 4 and 0082, rule 8, since servers get their own rings; and [0050](0050-ids-for-kernel-objects.md), rule 6 and [0077](0077-the-object-store-and-the-storage-servers.md), rule 4. These two let stored objects be used only once the key service has said which authority the node has. The log service must open its object before that, or a night in which the key service fails would leave no log. It asks storage for the newest authority, and shows it to nobody else.
- **All limits are constants in one file,** `crates/log-service/src/limits.rs`. Each is easy to change until the first node has a log. The object's form isn't: an object of another form is made anew.
- **Not known yet:** how long `stop` takes on a node. On the host, with 150 ms for a commit, 38 writers with a page each take 5 commits, with full rings 11, and 12 if some write on meanwhile. On a machine four times slower the last two don't fit in 4 seconds, and lines are left out. The program's stack isn't measured either.

## References

- [0042](0042-log-ring-and-panic-path.md): the kernel's log ring; [0073](0073-the-root-server-and-the-boot-manifest.md): the root server and the manifest; [0081](0081-shutdown-reboot-and-power.md): shutdown; [0082](0082-supervision-of-system-servers.md): supervision; [0088](0088-time-on-a-node-and-between-nodes.md): the date; [0098](0098-encrypted-copies-of-crashed-servers.md): crash copies.
- `interfaces/aspis/log/v1.idl`, `crates/log`, `crates/log-service`, and the fuzz targets `log-ring` and `log-kept` ([call-language.md](../design/call-language.md)).
- OpenTelemetry, *Logs Data Model*, Stable: <https://opentelemetry.io/docs/specs/otel/logs/data-model/>, read 2026-12-23.
- W3C, *Trace Context*, Recommendation of 23 November 2021: <https://www.w3.org/TR/trace-context/>. Level 2 is a Candidate Recommendation Draft of 28 March 2024. The record has room for either.
