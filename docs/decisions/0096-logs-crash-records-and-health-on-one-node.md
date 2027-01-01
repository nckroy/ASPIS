<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0096. Logs, crash records and health on one node

- **Status:** Accepted
- **Date:** 2026-12-23, updated 2027-01-01

## Context

Until now every server writes into the kernel's log ring ([0042](0042-log-ring-and-panic-path.md), rule 5; [0073](0073-the-root-server-and-the-boot-manifest.md), rule 12). It has 256 KiB for all of them. A noisy server turns it over in four minutes, thirty of them in about nine seconds, and each write holds the kernel lock. Nothing is stored, so a node that starts again has lost what it said before. Nobody can ask a node afterwards why it went down.

An administrator needs, on one node: what each server said, how the last boot ended, which servers crashed and why, and what a node without a screen is waiting for. Other nodes' logs, traces and status are a later chunk's, C74b.

Claude drafted this record, and the project owner accepted it on 2026-12-31. **Its choices are Claude's defaults, but for these answers of the project owner's:**

- A command for another computer prints a node's logs and crash records (rule 9; 2026-12-24).
- The node manager shows the system log to people who may see it (rule 9; 2026-12-31).
- A refused try is noted with the person's object ID, and an allowed one isn't noted (rule 2; 2026-12-31).
- 30 days are the start value, and any administrator of the realm can set another, from 7 to 3,650 (rule 6; 2026-12-31).
- That number is a wish. A log takes a quarter of a node's volume at most, each node says how far that goes, and the oldest lines go first (rules 4 and 6; 2026-12-31).
- The note of a refused try stays as long as every other line (rule 2; 2026-12-31).

Next to it they have settled that crashed servers' memory is copied, encrypted ([0098](0098-encrypted-copies-of-crashed-servers.md)). A log never holds such a copy.

**It says of each rule whether it is built, planned or open.** What is built runs on the host: the front end and the ring (`crates/log`, `aspis-log`), what the log service keeps (`crates/log-service`, `aspis-log-service`), and `aspis.log/1`. **No server has a ring of its own yet, and no program runs the log service.** Several programs, such as the network server and the storage server, already log through the front end's `fixed!`. Their lines go into the kernel's ring, as rule 12 of 0073 has it.

**Terms.** A **ring** is memory in which new lines go over the oldest. An **entry** is a server of the boot manifest. The **log service** is the program that will read the rings and keep the lines. A **place** is a writer's own part of the kept log. A **stretch** is the part with the first lines of ten days, of every writer. The **mark** is what an orderly end leaves on the disk.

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
   - **A refused try is to have the object ID of the person who made it.** Such a line stays as long as every other one (rule 6), so for longer than 30 days if the administrators set that. What a person was allowed to open isn't noted. The project owner decided all three on 2026-12-31. *Decided, not built yet:* the record of `aspis.log/1` has no field for a person.
3. **Secrets stay out by several means, and no test proves it.** *Built, but for what the log service stores of a panic.*
   - A server that holds secrets logs with `fixed!` alone, which takes fixed words and integers. `cargo xtask lint` holds the crates on its list to that.
   - Text from a client is cut at 64 octets and escaped. Control characters are replaced, on writing and on reading.
   - Of a panic in an entry with `never_debug`, the root server says only the file and the line, and that the entry holds secrets. If it can't read them, it says so. Of any other entry it says the panic's text. *Planned:* the log service stores no more than that.
4. **The log service keeps the lines in one object of the node,** `0xf004` ([0070](0070-the-object-id-format.md), rule 5), in the encrypted store. *The logic is built, the program is planned.*
   - **Each writer has its place, by its name in the manifest.** It can push out its own old lines and nobody else's. There are 36 places, one more for the kernel and one for the root server. A name that left the manifest keeps its place until a new name needs one.
   - **The programs that the process manager starts are one writer,** `programs`, with one place for all of them, in the kernel's ring as here (C49a; [0113](0113-the-process-manager-and-a-logins-programs.md), rule 13, proposed). No entry of the manifest has that name, and the process manager's own is `processes`. So a program that floods the log pushes out other programs' lines and nobody else's. A line doesn't say which program wrote it.
   - **A place has two halves.** One takes a page of lines each day, or four on a volume of 1 GiB or more, and the other takes all that comes after that. The kernel and the root server have four times as much. The second half is a ring of 8 pages, or 128 on a large volume, and a flood turns it over in about ten minutes. It never touches the first. So **the first page of each day,** some 30 to 40 lines, is there for as long as rule 6 says, or as far as the room goes, however much the server logs after that. A day is one of the node's running time, added up over its boots and restarts.
   - **The first halves of all writers lie in stretches of ten days,** of 440 pages, or 1,760 on a large volume. There are as many as the days of rule 6 fill, and one more: 4 for 30 days, 38 for a year, and at most 366. If none may be added, the one with the oldest days is used again, and what is left of them counts as blank at once and is overwritten bit by bit.
   - **The object can grow, and never shrinks.** With one stretch it has 863 pages, or 7,463 on a large volume. Fewer days free no space on the disk. All space is reserved as soon as it is the log's. So a disk that fills up later can't stop the log.
   - **All logs of a node together take a quarter of the volume at most,** counted as the store reserves it (the project owner, 2026-12-31): this one, and those of the node's earlier authorities, as long as they are there (rule 12). Otherwise a full disk could keep the realm from storing the very change that lowers the number of days again. On a volume of less than about 32 MiB even one stretch is more than that, and the log is made all the same.

     | For | Stretches | Set aside on a large volume |
     |---|---|---|
     | 30 days | 4 | 110 MiB |
     | 90 days | 10 | 202 MiB |
     | 365 days | 38 | 628 MiB |

     A volume of 1 GiB has room for 120 days, and one of 64 MiB for 20, if there is no earlier log.
   - **Growing is all or nothing.** The log takes as many stretches as the days ask for and the quarter allows. If the disk has no room for them, the log stays as it is, and asks again ten minutes later. A log that took what it can get would creep up to the last free block. Only a new log, on a disk with little room, makes do with one stretch. The longer object is committed first, and its first page after that, so a power cut between them loses nothing. The log asks storage how long the object is, before the first page names more stretches than there were. If storage ended and began again in between, the object can be the shorter one again.
   - **What a server says after that page is not safe from its own flood.** If it had filled the day's page before somebody took it over, its last honest lines are the first to go. Whoever takes it over early in a day can also use the page up. *Open:* whether the second half should take less in an hour, which would keep it for longer and drop more of an honest server's lines.
   - A writer may have 8 KiB kept at once, and 32 octets in each second after that. A quarter of the 8 KiB is for warnings alone. The kernel and the root server have four times as much. What is dropped is counted.
   - A line that is equal to the one before is counted and not kept again. A line that a server wrote into its own ring and into the kernel's is kept once.
   - What was overwritten in the kernel's ring is counted as the kernel's, whoever wrote it, since nobody can know that any more. It shows with the kernel's next line.
5. **A commit comes 10 seconds after a line, or 1 second after a warning,** and at most three in a minute come sooner for a warning. *Built.* It changes 8 pages at most. Lines of storage and of its disk's driver never make one come sooner, or a warning about a slow commit would cause the next. A commit without an answer counts as not stored, and is made again.
6. **Lines go after as many days as the realm's administrators set,** 30 to begin with. *The log's part is built, and so is the setting's record. No program tells the log of it yet.*
   - **Any administrator can set from 7 to 3,650 days,** for the lines and for crash and boot records (the project owner, 2026-12-31; [0112](0112-settings-of-a-realm-and-of-a-node.md)). The encrypted copies of crashed servers' memory have a number of their own ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 7).
   - **The number is a wish, and no promise.** The room of rule 4 can end the lines sooner, the oldest first. Each node says how far its room goes: "kept for 365 days; this node has room for 120". Its own log says so too, once for each change. What a server wrote beyond its page of the day is in its ring alone, and usually goes much sooner.
   - **The log service keeps the last number that it was told,** in its object. Without one it erases nothing for its age, and makes its log for 30 days.
   - **A line may stay longer than the days that are set,** never shorter for its age alone. The log knows its last 64 boots. A line from a boot before those counts as no older than the oldest boot that is known. With many restarts and a long time set, that is the usual case, until the room ends the line.
   - A line's age comes from its boot's date. One entry alone is believed about the date, the time service. A boot without a date is no newer than the start of the next boot that has one. **If nothing says how old a line is, nothing is erased by age.**
   - Crash records, boot records and the counts of who read go by the same rule. A log that is busy all the time erases as one that is quiet does.
   - **A date that jumps is not believed at once.** If it is more than seven days further on than the boots before and the node's running time allow, it erases nothing until it has stood for a day of running time, and the log service says so. That a node was off for a month looks the same, and costs that day.
   - A clock that stays wrong for longer than that may erase lines early, or leave some for as long as it was wrong.
7. **Crash and boot records are kept apart from the lines, and their number grows with the days that are set, up to 200** (the project owner, 2027-01-01; [0112](0112-settings-of-a-realm-and-of-a-node.md), rule 9). *That it grows is decided, not built.* Until then a node keeps 16, whatever number of days is set, so more days keep them for longer only where fewer than 16 come in that time. *The logic for 16 is built, the root server's events are planned.*
   - Of the 16, six are for boots and ten for servers' ends. How up to 200 are shared is open. One server has at most three of the ten, and then replaces its own oldest. So a crash loop doesn't push out the others.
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
   - **On the node, the node manager shows the log to people** who may see it ([0107](0107-the-node-manager.md), rules 4 and 9). *Built, in test images, for the kernel's ring.* Beside it only Display SVG reads that ring, and in a test build one more program ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5). The project owner agreed to these readers on 2026-12-31.
   - *Planned:* the node manager reads the kept log too. *Open:* whether it gets one of the two bits or both, which C74a settles. Until then a test client alone is to have a grant.
   - **On another computer, a command prints a node's logs and crash records.** The node is off, its disk or a copy of it is connected, and somebody types the passphrase. The command changes nothing on the disk. *Decided by the project owner on 2026-12-24, not built yet.*
10. **Each server has 16 counters** on a page beside its ring. *Built.* Once an hour, and in its `stop`, the log service writes those that changed as one line.
11. **The root server says how the node is.** *Built in part, by C39a. The rest is C74a's third step.* It works without the log service, storage or a network. The screen shows none of it before M6 (0042, rule 4).
    - **Built:** `aspis.status/1` (`0x0223`), unpublished, with one method, `entries`. It says of each entry of the boot manifest its name, its state, since when, what it waits for or why it ended, which run it is, how often it was started again, and how its last run ended. An answer has at most 3 entries, as many as fit a message. It waits for no server: it is what the root server wrote down last.
    - **One entry of a manifest may have a session,** by the route `status` ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6). In test images that is the node manager, through which a person sees it with `pst` ([0107](0107-the-node-manager.md)). No production image gives the route to anybody.
    - **The process manager serves the same interface for its programs** (C49a; [0113](0113-the-process-manager-and-a-logins-programs.md), rule 14, proposed), to the node manager, by a grant of the manifest and not by the route.
    - **Still to come:** a summary that says at once whether the node is well, something to wait on for a change, counters, and the line on the serial port. A second holder needs an edit of that rule, and perhaps a limit on how often it may ask.
12. **The log service trusts neither its rings nor its disk.** *Built.*
    - **An object that is shorter than its first page says** keeps the stretches that it has. The log goes on with them, and says that the page was damaged.
    - A page that can't be read costs its own lines. A first page that is damaged, or can't be read twice, 10 seconds apart, costs the log, which is made anew, and the log service says so. It never ends its own run over that.
    - While storage gives no page at all, lines stay in the rings and are read later. Only what the rings can't hold is lost, and counted.
    - **`info` of `aspis.log/1` says for how many days lines are kept,** if anybody set that, and for how many there is room. With one stretch that is 0: the next ten days take its place at once.
    - A disk without room, a storage that fails or never answers, and a node without an identity stop nobody. Servers never wait for the log.
    - After a restore the node has a new authority ([0087](0087-restores-copies-and-a-nodes-new-authority.md)), and so a new object. The one before stays until its last line is as old as rule 6 says.
      - **It counts in the quarter of rule 4.** So the new log begins with what is left of that, and grows once the old one is gone. *That it counts, and the next point, are Claude's default.*
      - **It goes sooner if the new log needs its room:** at once if not even one stretch fits beside it, and later if the new log would otherwise use one of its own stretches again, whose lines are newer.
      - **The log knows four earlier ones at most,** with the dates at which they ended. The oldest goes first, and when a fifth comes. If a node gets a new authority twice and its log service didn't run in between, nobody knows of the log before, and it stays. *Open:* who erases that one.

## Consequences

- **An administrator can see afterwards why a node or a server went down,** if the disk was open by then. A boot that fails before that leaves its report on the serial port alone.
- **What is lost:** as a rule at most 10 seconds of lines at a power cut, and 1 second of a warning. The lines are on the encrypted disk, so whoever loses the passphrase loses them too.
- **A server that was taken over can lie in its own log.** It can push out its honest lines in about ten minutes, but for the first page of each day, which goes by rule 6 or by the room, and not by what the server writes. It can't touch another's, with one exception: **the time service.** If it gives a date ahead by more than rule 6's time, for a whole day of running time, all servers' lines from before go. Nothing but a second node changes that, which is C74b's.
- **A log service that was taken over** can read all lines and lie about them. It has no key, no device, and no right to write into a ring.
- **Accepted records that later steps must edit, and don't yet:** 0042, rule 5, 0073, rules 2, 5, 6 and 12, 0081, rule 4 and 0082, rule 8, since servers get their own rings; and [0050](0050-ids-for-kernel-objects.md), rule 6 and [0077](0077-the-object-store-and-the-storage-servers.md), rule 4. These two let stored objects be used only once the key service has said which authority the node has. The log service must open its object before that, or a night in which the key service fails would leave no log. It asks storage for the newest authority, and shows it to nobody else.
- **All limits are constants in one file,** `crates/log-service/src/limits.rs`. Each is easy to change until the first node has a log. The object's form, version 2 now, isn't: an object of another form is made anew.
- **Measured on 2026-12-31, on the host's model alone:** the start of the largest log, with 366 stretches, reads 526 pages, 32 in a round at most. To read a line of each day of a year takes 46 calls. The service has 231,992 octets of state.
- **Equal lines can be lost when a server's page of the day is nearly full.** One is counted in each commit then, so 64 of them need up to 640 seconds, and the server's ring may run over meanwhile. What is lost is counted. It was so before the log could grow. *Open:* whether to mend it.
- **Not known yet:** how long `stop` takes on a node. On the host, with 150 ms for a commit, 38 writers with a page each take 5 commits, with full rings 11, and 12 if some write on meanwhile. On a machine four times slower the last two don't fit in 4 seconds, and lines are left out. The program's stack isn't measured either.

## References

- [0042](0042-log-ring-and-panic-path.md): the kernel's log ring; [0073](0073-the-root-server-and-the-boot-manifest.md): the root server and the manifest; [0081](0081-shutdown-reboot-and-power.md): shutdown; [0082](0082-supervision-of-system-servers.md): supervision; [0088](0088-time-on-a-node-and-between-nodes.md): the date; [0098](0098-encrypted-copies-of-crashed-servers.md): crash copies.
- `interfaces/aspis/log/v1.idl`, `crates/log`, `crates/log-service`, and the fuzz targets `log-ring` and `log-kept` ([call-language.md](../design/call-language.md)).
- OpenTelemetry, *Logs Data Model*, Stable: <https://opentelemetry.io/docs/specs/otel/logs/data-model/>, read 2026-12-23.
- W3C, *Trace Context*, Recommendation of 23 November 2021: <https://www.w3.org/TR/trace-context/>. Level 2 is a Candidate Recommendation Draft of 28 March 2024. The record has room for either.
