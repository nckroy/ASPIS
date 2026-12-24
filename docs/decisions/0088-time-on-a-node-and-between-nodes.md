<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0088. Time on a node and between nodes

- **Status:** Proposed
- **Date:** 2026-12-22, updated 2026-12-24

## Context

Certificates and tokens have dates, so a wrong clock opens or closes access. [0015](0015-jwt-tokens-and-oidc-identity.md), rule 7 makes authenticated time a requirement. The [design backlog](../design/design-backlog.md), D77, and the call-language specification, [L34](../design/call-language.md#l34-wall-clock-times-in-messages) and [L38](../design/call-language.md#l38-clock-skew-injection), ask how it works, how a date is written in a message, and how tests make a clock wrong.

Accepted records constrain the answers:

- **The kernel knows no date.** A time service in user space tells it. Deadlines and log records use the node's count, which starts near zero at boot and never goes back ([0051](0051-scheduling-timers-and-deadlines.md), rules 5 and 6).
- **Time doesn't come from firmware.** On QEMU, the machine emulator that ASPIS runs on first, a driver reads the PL031, Arm's real-time clock part. The Raspberry Pi 4 has no such clock ([0039](0039-no-uefi-runtime-services.md), rule 4).
- **Setting the clock must not need a certificate that the node can't check yet** ([0020](0020-realm-certificate-authority.md), Consequences).
- **The first node has nobody to ask.** It makes the realm. Later nodes can ask it.

The work is in three parts. C34a is one node's own clock, which the secure transport (C29) and the realm ceremony (C35) need. C34b is time between nodes, which needs C29. C34c is the first node's time from public servers (rule 11) ([build plan](../design/build-plan.md)).

The options considered:

- **Where the first node's time comes from.** Public servers with Network Time Security (NTS, [RFC 8915](https://www.rfc-editor.org/rfc/rfc8915)) work without a person (chosen by the project owner, with a person as the backup). But outsiders see the node's address, the servers' certificates aren't safe against quantum computers, and ASPIS needs a check of public certificates for them. Public Roughtime servers ([RFC 10049](https://www.rfc-editor.org/rfc/rfc10049), experimental) have the same exposure, and their signatures aren't safe against quantum computers either, as section 9.5 of the RFC says. The administrator alone could vouch for the time: nobody outside learns anything, but a person is needed at each start of a board without a clock.
- **What a service without a time answers.** A refusal (chosen), or its best guess with a warning. A caller can forget to look at a warning.
- **How far a hardware clock may move the date.** A fixed window around what a person vouched for (chosen). A limit on each step, or a budget that fills up again every hour, can be got around in small steps.
- **Setting the hardware clock.** Its error is kept as an offset (chosen), and the clock is never written. QEMU forgets a write at its next start, and a driver that only reads needs less authority.
- **A date in a message.** Seconds and nanoseconds in two fields (chosen). One 64-bit count of nanoseconds ends in 2262 or 2554, and an unsigned one can't reach before 1970.

Claude drafted this record. **Its choices are Claude's defaults, but for two answers that the project owner gave on 2026-12-22:**

- **Where the first node gets the time (Q17):** from public servers with NTS, and from a person as the backup. The question named what that costs: it isn't safe against quantum computers, it rests on X25519 alone, accepted records need exceptions for it, and it needs working IPv6 (rule 11).
- **Which servers:** the five of rule 11. The project owner asks each operator before the first public release.

How it is done, in rules 3 and 11, is Claude's default like the rest. The edits of accepted records that this one needs are a commit of their own, so that they can be refused alone.

## Decision

**What is built.** C34a is: the interfaces in `interfaces/aspis/time/`, the logic in `crates/time` (`aspis-time`), the time service, `programs/time-service`, and the driver of the PL031, `programs/pl031`. A production image starts both, and QEMU's tests run them. **But a production node keeps no time over a restart yet.** The service's record needs a storage server, which a production node with a store has (C22). It also needs the node's UUID, which the key service is to make (C25), and no node has one so far. Until it is there, the service gets no grant on storage in production, and somebody has to vouch for the time after each start. Before M6 an ordinary image has no way to ask a person, so in practice such a node has no date. In test builds the record is stored, under the test authority.

The logic of C34c is built and tested on the host: the check of public certificates and the client for public time servers, `crates/public-cert` and `crates/nts`; its TLS, `crates/tls` (`aspis-tls`, shared with C29); its way through the IP server ([0089](0089-node-networking.md), rule 1, proposed); and all of the program `network-time` but its entry point: the library `crates/network-time` (`aspis-network-time`). On the host, that library gets the time over a modeled link from servers written for the tests, and the clock's logic takes it. **No program uses any of this yet, so no node asks a time server.** The program itself comes with the rest of C34c.

**Of C34b, the clock's side is built, and one check, and nothing asks yet.** The time service takes the realm's time (`realm_says`, rules 4 and 5), and says how far from its source a time is (`hops`, rule 2). It is the same service that production starts, but no program has the grant to call that method. The choice among a realm's sources (rule 6) and the check that leaves a certificate's dates for last (`validate_undated` in `crates/x509`, rule 4) are libraries, tested on the host. **The call between nodes isn't built: no node asks another for the time, and none answers.**

| Rule | Whose | Built | Not built |
|---|---|---|---|
| 1. The date | C34a | The type and its check, and its use in the tree's records | A program that stores a date, and a published interface that uses the type |
| 2. The time service | C34a, C34b | The interface, the states, the client, and the service, in production too; `hops` | A second node that asks, for which `hops` is there |
| 3. The first node's time | C34a, C34c | What a confirmation and an agreement do, and the service that takes them | The screen that asks a person (C35), and the program that asks servers |
| 4. The realm's time | C34b | The check that leaves the dates for last, and what the time service does with the answer (checks 3, 7 and 8 to 10) | The call, both ends of it, the other checks, and the program that asks (`node-identity`, C36) |
| 5. The floor and the window | C34a, C34b | The rules, those for the realm's time among them, the driver, and the stored record in test builds | The stored record in production: it waits for the node's UUID (C25), and for an answer for a node without a store |
| 6. Several sources | C34b | The choice, for a list of 1, 3 or 5 | Whoever uses it, and a way to set a list (C76) |
| 7. Tolerance | C34a | The leeway | Its users: C29, C36, C37 |
| 8. What waits | Each chunk in the table | The boot, which goes on without a time | The rest |
| 9. Leases | C40, C50 | | All of it |
| 10. Tests | C34a, C34b, C34c | The seeded tests, with public servers and a realm that lie; QEMU's clock at another date; the hook | Lying nodes at the other end of the call |
| 11. Public time servers | C34c | The check of certificates, the protocols, the choice, the rounds, what the time service does, TLS, the IP server's part, and the program's loop | The program itself, its entry in the boot manifest, the ceremony's wait. No real server was asked by it |

1. **One type for a date.**
   - It is `date` of `aspis.time.date/1`: `seconds`, an `i64` of seconds since 1970-01-01T00:00:00Z in Coordinated Universal Time (UTC), and `nanos`, a `u32` below 10^9. Every interface that sends or stores a date is to import it, as `aspis.tree.record` does ([0084](0084-the-authorization-trees-format.md), rule 9, proposed). One doesn't yet: `aspis.keys.record` ([0086](0086-key-records-and-the-key-service.md), proposed) has a type of its own with the same octets, which `aspis.keys.manage` uses too. It is to import this one before it is published.
   - **A date that isn't known is an absent field,** never zero.
   - **There is no field for leap seconds,** and the count leaves them out. Continuous UTC takes effect on 20 May 2027 ([CGPM 2026, Resolution 5](https://www.bipm.org/en/cgpm-2026/resolution-5), of the General Conference on Weights and Measures).
   - The type can't say every limit. `aspis_time::Date` checks a date that comes from elsewhere: from 1970 to the end of 9999, with fewer than 10^9 nanoseconds.
   - The type has a file of its own, because a published interface may import only published ones ([call-language specification](../design/call-language.md#the-lock-and-the-canonical-form)). It can be published before the time service's methods are settled.
2. **The time service says what the date is, and how sure it is.** Its interface is `aspis.time/1`.
   - **`now` answers only when there is a time that may be relied on.** Otherwise it refuses, with `no_time` and the state. `status` gives the best guess, for people and logs.

     | State | When | `now` |
     |---|---|---|
     | `unset` | No time was accepted in this run of the service | Refuses |
     | `synchronized` | A trusted clock agreed in the last 35 seconds, and the uncertainty is at most 5 seconds | Answers |
     | `holdover` | There is a time, but no clock agrees with it now, or there is none | Answers, less and less sure |
     | `unsynchronized` | The uncertainty has passed 60 seconds, the clock jumped (rule 5), or public time servers (rule 11) or the realm (rule 4) differ | Refuses |

   - `wait_points` gives an eventcount that advances at each change of state, so nobody has to ask again and again.
   - **`now` also says how far from its source the time is,** in `hops`. It is 0 if a person or public servers vouched for it last on this node, and 1 if the realm did, by a time that was taken or that agreed. Nothing else is ever given or stored. A node is to take the time only from one that says 0, so no two nodes can confirm each other's (rule 4). `clock` of `aspis.time.control/1` shows it too. `hops` is in the stored record, so a restart doesn't make a second-hand time look first-hand. When `hops` alone changes, `clock`'s count of changes stays.
   - **The uncertainty is measured against what the administrator, the public servers or the realm vouched for, not against true UTC.** A clock that a person confirmed 10 minutes wrong, and that has kept to that since, says that it is sure. On a node without a network there is nothing else to compare with. How the hardware clock drifts later isn't in the uncertainty either.
   - **Time in which the machine stood still isn't in the uncertainty until a reading shows it.** A laptop sleeps, or a virtual machine is paused or goes back to a snapshot, and the node's count stands still. `now` is then behind by all of that, and still says that it is sure: until the hardware clock is read again, up to 10 seconds later, and for as long as there is a date if no clock is read. Nothing bounds this error. A pause of 30 days gives a date that is 30 days old. So a certificate or a token that has expired meanwhile can pass in those seconds. Whether C29 waits for a fresh reading after such a gap is C29's to decide. The interface doesn't say how old the last reading is.
   - **How it grows.** The node's count is taken to drift by at most 100 parts per million, 8.6 seconds a day. That number is a guess for every machine, until C63 measures the Pi 4. A confirmed time starts with 1 second of uncertainty, one from public servers with what they leave, at most 1 second, and one from the realm with what its answer leaves, at most 60 seconds. An honest reading of a trusted clock leaves at most 3 seconds. Without a clock, `now` refuses after 6.6 to 6.8 days.
   - **A date may step back a little** from one call to the next. It is for dates. Whoever measures how long something takes uses the count ([0051](0051-scheduling-timers-and-deadlines.md), rule 6).
3. **The first node's time comes from public time servers, and from its administrator where they give none.** Rule 11 says how the servers are asked. This rule says what the time service does with a time that somebody vouches for.
   - **Nothing is believed before that.** A hardware clock that nobody vouched for changes nothing.
   - `agreed` of `aspis.time.control/1` says that public servers agree on a time. It does what a person's confirmation does, with the differences in rule 11.
   - `confirm` of `aspis.time.control/1` says that at a given count it was a given time. "Yes, the clock is right" and "no, it is …" are the same call. An answer may take up to an hour.
   - **An answer is refused as `clock_moved` if nothing says that the count has kept up since the moment it speaks of.** The machine may have slept while the person was being asked, and then their answer is behind by all of the sleep. The service holds each reading of the hardware clock, trusted or not, against all the ones before. If one doesn't fit, the clock and the count have moved apart, and an answer about an earlier moment is no longer right. The same goes for a moment before the run's first reading. The person is asked again. If the clock keeps jumping, they give the time themselves, with the count at which they gave it.
   - **It vouches for the hardware clock too,** if that was read in the last 35 seconds. The clock is trusted from then on, with the difference as its offset. The offset isn't rounded away when it is small. Its own error, at most 2.2 seconds, is kept with it and is a part of every later uncertainty.
   - **If it wasn't read in the last 35 seconds, no clock is trusted from then on,** whatever was before, and that is stored. A node whose clock had been trusted for months then has no date after its next start, until a person confirms one. This can happen when somebody confirms while the clock's driver is starting again. So whoever confirms looks at `trusted` afterwards.
   - **The offset is stored only when the next reading has agreed.** The reading beside the confirmation may have come before a pause, or may be the one time that a driver lied. A confirmation is written at once, with the floor alone, and the offset follows some 10 seconds later. `trust_stored` says that it is on the disk. If the next reading doesn't agree, nobody can tell whether the offset or the time is wrong: the clock isn't trusted any more, `now` refuses, and the person is asked again. A new run then has no date either.
   - **A confirmation below the build date is refused, and so is one below the floor (rule 5).** `go_back` lets a person lower the floor, never below the build date. Without it, a wrong year that someone confirmed would be for ever.
   - Confirmations are numbered in each run of the service, and with them agreements of public servers and times of the realm's that were taken. `by_person` is the number of the last one that a person gave. The ceremony ends only when its own number is on the disk, and with it the offset, if the node has a clock.
   - What a source is follows from its grant's role, never from what it says. Only the ceremony's grant has the group `confirm`, only the program that asks public servers is to have the group `network`, and only the one that asks the realm, `node-identity` (C36), the group `realm`. No grant has the last yet.
4. **A realm's other nodes ask the founding node, and check its certificates' dates last (C34b).** *Built are `validate_undated`, which is checks 3 and 7, and what the time service does with the answer. The rest of this rule is still to be built, the call itself first.*
   - **The call.** The node that asks opens a connection of ASPIS's own Transport Layer Security (TLS). The call has its own name in TLS's Application-Layer Protocol Negotiation ([RFC 7301](https://www.rfc-editor.org/rfc/rfc7301)), `aspis-time/1`, and such a connection carries one question, `now` of `aspis.time/1`, and its answer. The server alone shows certificates. So a stranger gets the time too. It is no secret.
   - **A certificate's dates are never held against the node's own date,** which it may not have, or which may be what is wrong. They are held against the time that came with the certificates.

     | | Check | If it fails |
     |---|---|---|
     | 1 | The server has the key of the first certificate | The connection ends |
     | 2 | The root's certificate has the realm's domain and fingerprint, as a person gave them or as stored | Another realm's. Not an answer |
     | 3 | Everything else about the three certificates, **but the dates** | The same |
     | 4 | The certificate is the founding node's, by its node ID | Not an answer. If the node doesn't know that ID yet, see below |
     | 5 | `hops` is 0, the uncertainty is at most 60 seconds, and the answer came within 10 seconds. Half of that trip is added to the time, and half to the uncertainty | Not an answer |
     | 6 | More than half of the list agrees (rule 6) | Nothing is taken |
     | 7 | **The dates.** The time lies within the lives of all three certificates. This is asked of each source alone, before check 6 | The answer is thrown away |
     | 8 | The count has run on since then | `clock_moved`, and the node asks again |
     | 9 | It isn't below the floor, and at most 400 days above it if the node has a date, or may still get one from its own clock (rule 5) | Refused |
     | 10 | No person has said otherwise in this run | The table below |

     The time service makes checks 8 to 10. Whoever calls it has made the others.
   - **Check 7 can't be forgotten by mistake.** `validate_undated` of `crates/x509` gives an answer that says nothing, neither whose certificate it is nor its key nor its dates, until it is given a time. The key that signs the authorization tree and a founding node's first certificate have no such form. The time is the middle of the answer, the best guess, as rule 7 has it for certificates: a new certificate starts only 60 seconds before it was issued.
   - **An answer from a node that isn't known to be the founding one serves to join the realm, and for nothing else.** Checks 1 to 3 let every node of the realm through, also one that was removed. Only check 4 tells which it is, and a node learns the founding node's ID with its own first certificate. Until then `node-identity` is to keep the answer to itself, for 10 minutes at most, and to check by it the dates of the certificates that it joins with. The clock, its floor and the disk hear nothing of it. Once the node has its certificate, it asks again, and that answer is the first that the time service gets.
   - **It asks again every 15 minutes, in the same way,** and sooner after a failure or without a date. One way does for both, and it works when the node's own date is wrong. *The price:* nobody asks the authorization tree about the founding node's certificate, so one that was revoked or stolen still counts for the time. By check 7 the time must lie within that certificate's life. So as long as the certificate runs, 7 days at most, it can give a date from the floor to its end. **After that it still passes checks 1 to 7,** by naming a time at which it was good. That time is below the floor of a node that has had a date since, as a rule, since the floor rises every hour. It is refused, and changes nothing. A node whose floor is older takes it.
   - **What the time service does with the realm's time.** It takes nothing that was uncertain by over 60 seconds or is older than 10 minutes. *The limit* is 400 days above the floor. *Differ* means that over 60 seconds lie between the two. The first row that fits counts:

     | The date so far | The realm's time | What happens |
     |---|---|---|
     | Any | Is below the floor | Refused, and nothing changes |
     | None, but a clock that an earlier run trusted wasn't read yet | Is over the limit | The same, for 10 minutes at most (rule 5) |
     | None | Any other | Taken, however far above the floor (rule 5) |
     | A person's, in this run | Differs from what they said, moved on by the count | Refused, and **in dispute: `now` refuses.** If the person has insisted (rule 11), theirs goes on |
     | The clock has jumped, or is in dispute | Is within the limit | **Taken.** The jump or the dispute is over |
     | The same | Is over it | Refused, and it stays as it is |
     | Any | Shares a moment with it | **The narrower of the two stays.** Nothing is taken anew |
     | Any | Shares none, and is within the limit | **Taken. The realm wins** |
     | Any | Shares none, and is over the limit | Refused. If it differs, in dispute, unless a person has insisted |

     - **A time below the floor brings no dispute.** Otherwise whoever has an old key of the founding node's, and is on the path, could stop a good clock with it for as long as they like. *The price:* if it is the node's floor that is wrong, because a source or a person once gave a date in the future, the node goes on with that date, and the honest realm can't stop it. The caller is to log each refusal, with both dates. `clock` doesn't show it.
     - **A time over the limit is a dispute, but leaves the hardware clock's offset on the disk.** The realm may be the one that is wrong. A node that lost its own date over it would take any date from the realm after its next start (rule 5). In a dispute with a person, within the limit, the offset goes, as in rule 11.
     - **The 400 days are for each answer, and not for a series.** Each time that is taken raises the floor, and the next has 400 fresh days: three answers can move a node by 1,197. So the limit stops a slip, and not a founding node that lies on purpose. Against that one there is only a person's word of the same run, and the end of the CA's certificate.
     - The person's word comes before what agrees, or the realm could walk away from it, a little with each answer. A jump comes before what agrees, since the date runs on by the count after a jump, and would agree and still refuse.
     - When a time is taken in place of a jumped, disputed or different date, the hardware clock's old offset is gone. Without a date it goes only if a reading was refused because of it.
     - **The realm's time vouches for the hardware clock only if it is sure to about 1.36 seconds** as it arrives, and an answer that only agrees does so only if no clock is trusted yet. A founding node that a person dated is seldom that sure. Then the realm's other nodes don't trust their hardware clocks, and need it after each restart.
     - `realm_says` answers with the number that the time got, and by how much the date moved. The caller logs that. The service's own log never has a number that a caller chose.
     - An answer that only agrees brings no write to the disk beside the hourly one, but for the first, which sets `hops`, and one that made the hardware clock trusted.
     - **A wide answer hides a wrong date.** One that is 55 seconds unsure can agree with a date that is up to 110 seconds off, such as one from an old offset. The seeded tests saw that.
5. **A floor, and a window.** They limit what a false time can do.
   - **The floor is a date that no answer is below.** It is the image's build date, or the last stored one if that is later. Each confirmation or agreement sets it to the earliest that it can be, and so does a time of the realm's that is taken, and an hourly write while there is a time. Only `go_back` lowers it. So a certificate that expired before the floor is refused, whatever the clock says.
   - **A date that rests on the realm's word of an earlier run raises no floor** until somebody has vouched for a time in this run: the realm, if only by agreeing, a person or public servers. Otherwise a restored disk with a wrong offset would put the floor up to 400 days ahead after an hour, and the realm's true time would be refused. *The price:* on a node that restarts while the founding node is off, the floor stands still until that is back.
   - **The window.** The *anchor* is the time that the last confirmation or agreement gave, or the realm's that was taken or made the clock trusted, or the first reading of this run, moved on by the count. A stored offset that no reading of this run has used yet is held against the surest answer of the realm's so far. A reading must lie wholly within 60 seconds of it, and 100 parts per million of the time since. Only these or a new run set a new anchor. So how often a driver reports, and in what steps, makes no difference.
   - **A reading outside the window means that the clock jumped,** in either direction, and also if the reading is below the floor. `now` refuses until a person confirms a time, public servers' or the realm's time is taken, the service starts again, or the clock is back inside the window as it was at the jump. Waiting doesn't end it.
   - **A reading inside the window and below the floor is passed over.** The clock is a little behind. `now` goes on from the last good reading, in `holdover` after 35 seconds, until the clock is above the floor again. At the start of a run there is no window yet, and every reading below the floor is passed over.
   - **The first reading of a run may be at most 400 days above the floor.** Past that, a person has to confirm. Otherwise one bad clock would raise the stored floor by years.
   - **The 400 days don't hold for the realm's time on a node that has no date.** Otherwise a node that was off for longer could never come back by itself. There the limit is the lives of the certificates that came with the time (rule 4, check 7). The founding node's own lives for 7 days. *The price:* if the founding node's date is wrong by years, such a node believes it, and only a person's `go_back` ends that.
   - **A node that has a date keeps the 400 days, also over a restart.** Its stored offset stays in the dispute (rule 4). And after a start the 400 days hold until its hardware clock was read, for 10 minutes at most: if that reading gives a date, there is one, and if it is refused, the clock was off for as long as the node or lost its time. The 10 minutes are for a clock whose driver never reports. A node that trusts no hardware clock has no date after a start, and so no such limit.
   - **What a driver that lies can still do:**
     - before anybody has vouched for its clock, nothing;
     - within a run, move the date by up to 60 seconds and 8.6 seconds for each day since the anchor, and make the uncertainty look smaller than it is;
     - around a confirmation, give an offset that is wrong by any amount. It has to tell the same lie before the question, beside the answer and after it, and the person has to confirm a time that the clock doesn't show. One false reading isn't enough. **Such an offset outlives the driver that lied:** when the clock then says the truth, that is a jump, but a new run believes it;
     - **at a start, choose any time from the floor to 400 days above it.** The floor follows, and is stored. It can do that again at the next start. On a first node only a person who looks can tell, and `go_back` undoes it.
   - **A hardware clock that stands still gives no date.** Its oscillator or its battery can fail while its control register says that it runs, and then it shows an old date that looks as good as any. The service can't tell that at a start. So the driver hands in a reading only if it shows another second than the one before, and the first one only after the clock went on to its next second. If it shows the same one for 2.2 seconds, the driver reports that it failed, and a date that there is goes on from the last good reading, in `holdover` after 35 seconds.
   - **What is stored** is the floor, in seconds, how to trust the hardware clock, by its offset and the offset's error, and `hops` (rule 2). A record with more than 1 there is refused, as anything is that the service never writes. It is attribute `0x100` of the node's own object `0xf002`, which has size 0, so no memory is mapped from it. Its manager's number in the store is `0x0218`, the interface's own.
   - **Nobody who calls the time service waits for the disk.** A second thread of the service, the *keeper*, reads and writes the record, and only it calls storage. The main thread hands it what to write, and looks once a second for what became of it. So `confirm` answers before the record is on the disk, and `durable` says when it is. The keeper keeps one session with the storage server, and makes another only when that one is gone.
   - **What the last run set is committed before it is read.** If the service ends between setting its record and committing it, the storage server still shows the next run what was set, and a power cut would lose it. So each read begins with a commit, which does nothing when there is nothing to commit. `trust_stored` is then true only of what is on the disk. If the volume has stopped, the commit fails and so does the read: the service has no date from its record until the volume is mounted again.
   - **An orderly shutdown has the record written once more** ([0081](0081-shutdown-reboot-and-power.md), rule 4), so the next run's floor is the date at which the node went down, and not up to an hour before. The service stops with the servers, before storage. It answers `stop` once the disk has the record, or after 4 seconds at most, and says `unfinished` if the disk hasn't. After a failed try it doesn't wait for the next one. Without a date, or without a place for the record, it answers at once.
   - **A record that nobody has read isn't overwritten,** since it may hold a higher floor. Only a person's confirmation, an agreement of public servers or a time of the realm's that is taken may replace one that can't be read: one that doesn't decode, or one that the store calls damaged twice. The damaged record may have held a higher floor, which is then lost. But without the part of the servers and the realm in this, a node that has nobody to confirm a time could store nothing any more. A failed try is repeated after 5 seconds, then after twice as long each time, up to 5 minutes, for as long as the service runs. During the first try, at most 120 seconds, `confirm`, `agreed` and `realm_says` are refused as `loading`.
   - **A stored record may arrive after a confirmation,** when the disk or the node's identity was late. Then the record's trust is dropped, and its floor is held against **the latest that it could be when the person confirmed, as it was then**:

     | The stored floor | What happens |
     |---|---|
     | Not later than that | The confirmation stands. The floor is the later of the two, and is written |
     | Later than that | The person gave a time below a floor that nobody could show them. The floor is the record's, there is no time, and they are asked again. The confirmation is never written |

     So a late record does what the confirmation would have done with the record there. **It isn't held against the estimate at its arrival.** That can be minutes wide by then, and a floor inside it would leave a date that is sure of itself, ahead of the trusted clock, and wrong. The seeded tests showed that with an earlier form of this rule. The present form had no honest reading refused after a late record, in 20,000 seeded runs.
     - The same goes for an agreement of public servers, and for a time of the realm's that was taken, if it came before the record.
     - A `go_back` given before the record came doesn't count. Nobody knew that floor.
     - If a lying driver has led the date below the late floor since the confirmation, the second row applies too.
   - **An old disk brings an old floor and an old offset.** The old floor makes the check weaker. **The old offset can make the date wrong, while the service says that it is sure:** if the hardware clock was corrected, set or replaced since that disk was written, the date is wrong by the difference, up to 400 days above the old floor. Nothing on the node can tell. So whoever restores a disk confirms the time again. On a node that asks its realm, the realm's next answer as a rule puts such a date right (rule 4).
6. **Several sources (C34b).** A realm's list of sources has 1, 3 or 5 entries. A second or a fourth would add a way to fail and no safety.
   - **A time is taken only if more than half of the list agrees:** 1 of 1, 2 of 3, 3 of 5. It is half of the list and not of those that answered, so whoever silences the honest ones gains nothing. Each source counts once.
   - Each answer is a span. All are moved to the moment of the oldest, and widened by the drift since. What is taken is what more than half of the list has in common. If two groups agree on different times, it covers both.
   - **Without a majority nothing is taken.** A node with a date goes on with it, less and less sure, and refuses past 60 seconds as ever. So one source that lies can't stop a good clock. A node without a date still has none.
   - **A majority that lies is believed,** within the checks of rule 4. A false date in the future then raises the floor, and only a person's `go_back` lowers it.
   - The choice is `majority` in `crates/time`, built and tested on the host. It has its arithmetic in common with that of the public servers, which counts roots too (rule 11). **In M4 the list has one entry, the founding node,** until C76 can set another.
7. **Tolerance.**
   - **A token's dates get a leeway:** the clock's uncertainty, but at least 5 seconds and at most 60. Past 60 seconds `now` refuses, so a check that needs a date fails, and work on the node goes on.
   - **A certificate's dates get none.** They are compared with the best guess. A certificate starts 60 seconds before it is issued ([0083](0083-the-certificate-profile-and-its-library.md), rule 8, proposed), and is to be renewed long before it ends. So leeway would only add risk.
8. **Everything starts without a time, and only what needs a date is refused.** The refusal is at once, and the time service has an eventcount to wait on (rule 2). Nothing in the boot waits for a person because of the time.

   | Without a time | |
   |---|---|
   | The boot, the servers, calls and deadlines on the node, storage, the entropy gate | Go on |
   | Log records | Carry the count. A reader turns it into a date once there is one |
   | The node's key and its UUID (C25) | Are made |
   | A new file (C23) | Has no creation date |
   | Signing a root of the authorization tree (C30a) | **Goes on, without a date.** So a revocation never waits for a clock ([0084](0084-the-authorization-trees-format.md), rule 11, proposed). How stale a root without a date counts is C30a's |
   | The realm ceremony (C35) | Asks the administrator for the time first, before it makes any key of the realm. Once a program asks public servers, it waits for them first, and asks only if they give none |
   | Issuing a certificate, the founding node's first one included (C25, C35, C36) | Refused |
   | Connections that need a certificate's dates (C29) | Refused, but for the first call (rule 4) |
   | Checking a token (C37, C39) | Refused |
   | Enrollment (C36) | Refused, until the realm has given a time to check its certificates by (rule 4) |

9. **Leases use durations, never dates.** A holder counts from before it asked, and the one who grants counts from when it answered, each on its own count. The only clock error that matters is then how far two counts drift apart, 2 milliseconds in 10 seconds at 100 parts per million each. The design research proposes a margin of 10 milliseconds on a lease of 10 seconds. A paused machine breaks any such margin, since its count may stand still, so a lease also needs a fencing number that grows with each holder. The lease protocol is still C40's and C50's (D87).
10. **Tests make clocks wrong in four ways.**
    - Seeded tests on the host run the clock and its record in a model of the world: clocks that drift and jump, machines that pause at any moment, also while a person is being asked, disks that fail, and drivers that lie.
    - QEMU's `-rtc base=` starts the PL031 at another date. A test counts it from the build date, never from a fixed one, which would be in the past one day.
    - A hook in the time service makes the date wrong without its knowing, or vouches for the hardware clock in a person's place. Only test builds have it. Its kernel arguments are `root.time.offset-ms`, `root.time.rate-ppm` and `root.time.trust`.
    - Servers that lie about the time. For public servers, seeded tests on the host have them: servers that are wrong by any amount, alone or two together, that stop, answer late or send anything at all, over links that lose and reorder (C34c). For the realm, seeded tests hand its time straight to the clock: right, or wrong by up to two years, beside people and public servers that are wrong too, disks that fail or come back from before, and starts after up to five years. Nodes that lie at the other end of the call come with the call.
11. **The first node asks five public servers, and believes what three agree on (C34c).** They speak NTS: a server gives out keys over TLS on TCP, and then the time over the Network Time Protocol ([RFC 5905](https://www.rfc-editor.org/rfc/rfc5905)), with a tag on every packet. **No program does this yet.** `network-time` will, a program of its own.
    - **The servers,** in `crates/public-cert/src/servers.rs`, which is the one place for the list:

      | Server | Operator | The one root that may vouch for it |
      |---|---|---|
      | `nts.netnod.se` | Netnod, Sweden | ISRG Root X1 (Let's Encrypt) |
      | `ptbtime1.ptb.de` | Physikalisch-Technische Bundesanstalt, Germany | ISRG Root X1 |
      | `any.time.nl` | SIDN Labs, Netherlands | HARICA TLS RSA Root CA 2021 |
      | `time1.mbix.ca` | Manitoba Internet Exchange, Canada | ISRG Root X1 |
      | `ntp0.cam.ac.uk` | University of Cambridge, United Kingdom | DigiCert Global Root G2 |

    - **No release that others can install goes out before each operator has agreed.** A vendor "MUST only preconfigure NTP servers that they have permission to use" ([RFC 8633](https://www.rfc-editor.org/rfc/rfc8633), section 6.2). Nobody has been asked yet.
    - **Three of the five must agree, under two roots at least.** Three of the list, not of those that answered, so whoever blocks the honest ones gains nothing. Two roots, so that no one certificate authority can set a clock. The result covers every time that lies in the answers of three such servers. It is never wider than 0.83 seconds to each side. Two servers that lie can move it by less than 1.7 seconds.
    - **A certificate is checked in full but for its dates.** That gives the span in which the whole chain is valid. **The server's own answer must lie in that span,** and the node's date is never used, whether it has one or not. If it were, a date that is a year wrong would throw out every honest server, and nobody would notice.
    - **The check takes little.** RSA keys of 2,048 to 4,096 bits with SHA-256, and no elliptic curves. The name is compared octet for octet, with no wildcards. A critical extension that it doesn't know is refused, and so are name constraints. Revocation and Certificate Transparency aren't checked.
    - **TLS 1.3 alone, with rustls, in front of which a record layer of ours looks first.** An answer that is too long is refused before rustls reads it: a certificate message may have 12 KiB of certificates, a ticket 2 KiB, any other message 1 KiB, and the greeting in the open 2 KiB. One key covers at most 16 messages. Without these bounds a server could make rustls take 2.8 MiB of memory. With them the most that was measured is 332 KiB, of the 1 MiB that the program has. The one cipher is ChaCha20-Poly1305 with SHA-256. No session is resumed.
    - **It isn't safe against quantum computers, and X25519 stands alone with all five.** The hybrid key exchange is offered, and on 2026-12-22 none of them had its post-quantum half. Their certificates have RSA signatures alone. Whoever is on the path and breaks RSA, or breaks X25519 while a server is asked, which takes at most 40 seconds, can set the clock within the limits below. The time is public, so what is recorded today is worth nothing later. [0003](0003-hybrid-post-quantum-cryptography.md), rules 1, 2 and 4, [0020](0020-realm-certificate-authority.md), rule 10, and [0069](0069-cryptography-libraries.md), rule 2 have the exception.
    - **A round** asks one server after the other, in random order, until the choice is made. It takes at most 240 seconds, and each server at most 40. The next one is 6 hours later, a tenth more or less, or sooner if the date is lost. After a failure the delay is 10 seconds, and half as long again each time, up to an hour, for each server and for the round.
    - **Two departures from RFC 8915, section 4.2.** It suggests up to 5 days for the longest delay, which would leave a node without a date long after a fault is over. And it says that a client "MUST NOT reset the retry interval" before a server has answered. The delay keeps its length here too, but **a server that showed no good certificate when it was last asked is asked once before its time** when the network changes while there is no date, or when a date comes from elsewhere. That happens once an hour at most. A node that moves from a bad network to a good one would otherwise wait up to an hour for its date.
    - **A server that wants fewer questions gets fewer** ([RFC 5905](https://www.rfc-editor.org/rfc/rfc5905), section 7.4). If its answer says `DENY` or `RSTR`, nothing more is sent to it in this run. If it says `RATE`, it is left alone for two hours, and gets one question at a time from then on instead of three. Both count only with the server's tag. If three of the five deny, the node gets no time from servers until it starts again.
    - **A fault of one server ends nothing but its own turn.** That includes an address, for the keys or for the time, to which the node has no way, and the address of a name server on the node's own link that is silent. A round is broken off only if the node itself has no address, no route or no name server.
    - **A name server that lies, or a time server, can send the node to any global address,** also to a neighbor's on the same link: to port 4460 for the keys, and to any port for the time. It can't be told by the address alone. What arrives there is a TCP connection with a TLS greeting, or three datagrams of at most 640 octets. **The IP server closes this for the node's own links** ([0089](0089-node-networking.md), rule 1, proposed): it sends nothing for this program to the node or to a neighbor, but for a name server. Behind a router, any global address is still open.
    - **What the time service does with the result.** It takes nothing below the floor, and nothing that is uncertain by over a second or older than 10 minutes. *Differ* means that over 60 seconds lie between what the servers allow and what the node's date allows, or what a person said in this run, moved on by the count. The first row that fits counts:

      | The date so far | The servers' time | What happens |
      |---|---|---|
      | None | From the floor to 400 days above it | Taken |
      | None | Outside that | Refused. There is still no date |
      | Any | Doesn't differ, and isn't below the floor | Taken |
      | Any | Doesn't differ, but is below the floor | Refused, and nothing changes. The clock is a little ahead |
      | Any | Within the limits, and differs from the date, but not from what a person said in this run, if anybody did | **Taken. The servers win** |
      | A person's who has insisted | Differs | Refused, and nothing changes |
      | Any | Differs, and is outside the limits | Refused, and **in dispute: `now` refuses** |
      | A person's, in this run | Differs | Refused, and **in dispute: `now` refuses** |

    - **So honest servers never leave a badly wrong date standing in silence.** They correct it, or `now` refuses. Only a person who has insisted is left with theirs.
    - **A person's word stands for the whole run,** also after servers have agreed with it. So servers that lie can't agree once and then name any date, and they can't walk away from the person's in steps of less than a minute. While it stands, they can move the date by a minute from there, or make `now` refuse.
    - **A dispute ends** when a person confirms a time, when the servers' or the realm's time can be taken, or with a new run. Whoever confirms in a dispute, and says something else than the servers or the realm did, has *insisted*: until the next run, those that differ change nothing. Whoever says what the servers said has corrected a slip, and hasn't insisted. While it lasts, the hardware clock's offset is off the disk, or each start would give the disputed date again. It stays there only if the realm's time was too far ahead (rule 4).
    - **A person's word ends when the hardware clock contradicts it:** when it jumps to a time that is over 60 seconds from what the person said. A jump from where servers have put the date since doesn't count. So a paused virtual machine whose clock is read gets its date back from the servers. Without a clock, the pause can't be told from a person who was wrong, and `now` refuses.
    - **An agreement that doesn't differ leaves the hardware clock's proven offset on the disk** until the next reading has proved the new one. Otherwise the disk would lack it for some 10 seconds, four times a day.
    - **What the limits leave open.** Three of the operators, if SIDN Labs or Cambridge is one of them, or ISRG and one more certificate authority with somebody on the path, or somebody on the path who can break RSA or X25519 in time, can set any date from the floor to 400 days above it. They can do it again at each round. While a person's word of the same run stands, they can only move the date by a minute from it, or make `now` refuse. After the next start it is a record's like any other. A date too far ahead raises the stored floor, and honest servers can't repair that. They make `now` refuse, and only a person's `go_back` lowers the floor.
    - **What outsiders learn.** Each server that is asked sees the node's address, when it starts, and that it asks every 6 hours. A round stops when three agree, so as a rule three of the five see it. The name server and everybody on the path see the servers' names. Nobody sees the realm's name, the node's UUID or a certificate of ours.
    - **An image keeps its list for good.** `cargo xtask time-servers` compares the roots with Mozilla's list, and asks the real servers if it is told to. It is run before each release. An image over 400 days old that never ran gets no date from servers, and needs a person.
    - **It works over IPv6 alone so far.** C89 adds IPv4 ([0089](0089-node-networking.md), rule 19, proposed), and the client then asks for both kinds of address and takes a server that is named by a public IPv4 address. Many homes have nothing else. A network that only translates to IPv4 will do, if its translator uses `64:ff9b::/96`.
    - **The program needs fresh randomness for each round** and starts none without it. If the virtual machine was restored from a snapshot, the round that runs is broken off, since its random numbers may have been used before. It is also broken off if the session with the IP server ends.
    - **If a session ends,** with the IP server, the time service or the entropy service, the program binds again after 100 milliseconds. Each try that fails doubles the wait, up to 10 seconds.
    - **Its one setting is `servers`.** With `servers=none` it asks nobody. Any other value is logged and ignored.
    - **A realm's other nodes stop asking outside as soon as they are told to join.** From then on they ask the founding node alone, also while it is off. The founding node goes on asking public servers, and never asks the realm. So one machine of a realm shows its address to the servers, and no two sorts of source can differ. This is Claude's default, and a question for the project owner. *Not built:* the program is to learn it from `node-identity` (C36) and to report `realm` through `trying`, which the time service takes already.

## Consequences

- **D77 is settled in part if this record is accepted,** and L34 and L38 with it. Of rules 4 and 6, the call between nodes is still to be built.
- **A production node keeps no time over a restart yet,** whatever its hardware clock says (Decision, "What is built"). The storage server is in production images, and the node's UUID isn't made yet (C25). What it takes, once a production image has a key service too, is the other of two rows in the boot manifest's table, and a time service that asks the key service for the UUID. The time service then starts after storage, and only if storage is ready ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 3). **So with that row as it is, a node without a store would have no time service at all,** which whoever puts it into production has to settle.
- **A realm's other nodes depend on its founding node for the date** (rules 4 and 11). One that goes on running doesn't notice when it is away for a few days, and neither does one that trusts its hardware clock. But a node without such a clock, as a Pi 4 is, that restarts while the founding node is off has no date until that is back. Taking the time from a second node is C40's, and `hops` leaves the place for it.
- **The time service has 1% of a core,** 1 ms in 100 ms. In QEMU, on a developer's machine, one call of `now` takes 0.4 to 1.5 ms, and the share holds some 25 to 35 calls in a second. If one program asks without end, everybody else's call waits up to 0.2 seconds, and on one core up to 0.4. Nobody has measured this on hardware. So a program that needs many dates, such as C29's, shouldn't ask for each one.
- **A realm on a single Pi 4 needs a person after every power cut,** for the disk's passphrase in any case ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 9). As long as no program asks public servers, or where none can be reached, that person has to give the time too. Its clock is gone when the power is, and there is no other node to ask.
- **No node can count on another that comes back by itself** to ask it for the time. Every restart of a node with a sealed disk waits for a person. In a realm whose nodes all lost power, the first one up has nobody to ask. A small add-on with a battery-backed clock helps too.
- **Before M6, an ordinary image has no way to ask a person** ([build plan](../design/build-plan.md), C46). A node that servers left with a floor in the future stays without a date until then, or until its disk is cleared.
- **A paused virtual machine uses up the window.** Its count stands still, and the hardware clock doesn't. After about 55 seconds of pauses in one run, in one piece or several, dates are refused from the next reading on, until a person confirms, public servers' time is taken or the node starts again. Until that reading they are given, and are wrong by the pause (rule 2). Each day allows 8.6 seconds more. A looser rule would let a broken driver move the date by as much.
- **After a short pause the uncertainty can be too small, even once the clock was read again.** The date is then within 6 seconds of what the clock and its offset say, by the constants, until a later reading corrects it. The seeded tests saw up to 2.9 seconds.
- **A short pause around a confirmation can go into the offset without a sign,** and stays there. What two readings can hide is about 4 seconds, if the clock was read in the hour before, and 17 seconds more for each day in which it wasn't.
- **A pause while a person is asked, on a node whose clock isn't read, is never noticed.** The date is behind by it until somebody confirms again. A round of public servers shows it, if it was over a minute. Then `now` refuses if a person confirmed the time in this run, whenever that was, and they are asked again.
- **If the hardware clock stops together with the count, no pause is ever seen.** QEMU can be told to do that, with `-rtc clock=vm`. By default its clock follows the host's.
- **A count that is wrong by more than 100 parts per million shows as a jump after days,** not as a wrong date. At 200 it takes about a week.
- **On QEMU the host tells the time,** and can lie. It can also read the guest's memory.
- **Whoever can write the disk and has its passphrase can make the hardware clock trusted,** and take the node's keys. Without the passphrase they can put back an older state of the whole disk, with its old floor and old offset (above).
- **Hard to change later:** the date's form once it is published or stored, and the stored record's place and form once a real node has one. A new form can take another attribute. The limits are constants, and the time service's two interfaces stay unpublished until C29 and C35 have used them. `aspis.time/1` waits for a second node of a realm too, which asks the founding one (C36): that is the first real use of `hops`. Whichever of C35 and C36 ends last publishes it.
- **Accepted records change with this one,** in a commit of their own:
  - [0015](0015-jwt-tokens-and-oidc-identity.md), rule 7 names this record as the design.
  - [0003](0003-hybrid-post-quantum-cryptography.md), rules 1, 2 and 4, [0020](0020-realm-certificate-authority.md), rule 10 and Consequences, [0029](0029-founding-node-self-signed-certificate.md), rule 4, and [0069](0069-cryptography-libraries.md), rules 1, 2, 6, 7 and 8, name the public time servers as an exception (rule 11). [0013](0013-abnf-for-protocols-and-calls.md), rule 2 names their protocols among those that keep their own notations. Each is a commit of its own too.
  - [0021](0021-entropy-before-keys.md), Consequences, says that the node starts without a time.
  - [0039](0039-no-uefi-runtime-services.md), rule 4 counts what the founding node's administrator vouches for as authenticated, and what its time servers agree on. Without that edit the first node can never have authenticated time.
  - [0051](0051-scheduling-timers-and-deadlines.md), rule 6 cites this record.
  - [0062](0062-core-rules-big-endian-fixed-width.md), Consequences, says where L34 is answered.

  [0070](0070-the-object-id-format.md), rule 5 got its rows with the interfaces: `0x0218`, `0x0228`, `0x0229` and the node object `0xf002`.
- **Four more were edited with the programs:** [0036](0036-qemu-configuration-and-test-builds.md), rules 2, 5, 6 and 8 (rule 10's test settings and the boots), [0073](0073-the-root-server-and-the-boot-manifest.md), Consequences (the two entries), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), rules 1 and 6 (the PL031's driver, and a clock that the tree calls disabled) and [0082](0082-supervision-of-system-servers.md), rule 2 (what happens when the service or the driver ends).
- **More edits wait for the call between nodes:** [0020](0020-realm-certificate-authority.md), rule 3 and Consequences, whose one exception for a certificate that can't be validated yet is the public time servers, and [0093](0093-the-secure-rpc-transport.md), rules 6 and 8 (the name `aspis-time/1`, and how long a stranger can hold the place of a first call).
- **More edits wait for C34c's program:** [0089](0089-node-networking.md) (TCP segments and two flows), [0082](0082-supervision-of-system-servers.md), rule 2 and [0073](0073-the-root-server-and-the-boot-manifest.md) (its entry).
- **Still open:**
  - how an administrator sets a list of sources (C76), and whom a node asks while the founding node is off (C40);
  - **a founding node with a restored disk can lock itself out** (C34c). Its record has `hops` 0, so an offset that is too far ahead raises the floor after an hour in which no server answers. Then the true time is refused as below the floor, and only a person's `go_back` helps. Tried on the host with an offset 300 days ahead;
  - **a node whose hardware clock stood still, or was set back, while it was off for over 400 days** refuses the realm's time, and only a person ends that. The clock gives a date above the floor, so the node has one, and it can't tell its own clock's fault from a founding node that is years ahead. A restart changes nothing. A clock that lost its time altogether shows a date below the floor, as a rule, and isn't in the way;
  - whether `clock` should show that the realm's time was refused as below the floor;
  - on which boards the 100 parts per million hold (C63).

## References

- [RFC 8915, Network Time Security for the Network Time Protocol](https://www.rfc-editor.org/rfc/rfc8915)
- [RFC 5905, Network Time Protocol Version 4](https://www.rfc-editor.org/rfc/rfc5905), updated by [RFC 7822](https://www.rfc-editor.org/rfc/rfc7822) for the extension fields
- [RFC 8633, Network Time Protocol Best Current Practices](https://www.rfc-editor.org/rfc/rfc8633)
- [RFC 9293, Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293); [RFC 5297, AES-SIV](https://www.rfc-editor.org/rfc/rfc5297)
- [RFC 10049, Roughtime](https://www.rfc-editor.org/rfc/rfc10049), experimental, October 2026
- [RFC 7301, TLS Application-Layer Protocol Negotiation](https://www.rfc-editor.org/rfc/rfc7301), updated by [RFC 8447](https://www.rfc-editor.org/rfc/rfc8447)
- [CGPM 2026, Resolution 5](https://www.bipm.org/en/cgpm-2026/resolution-5), on continuous UTC
- [Arm PrimeCell Real Time Clock (PL031), Technical Reference Manual](https://developer.arm.com/documentation/ddi0224/latest/), DDI 0224, and [QEMU 11.1.3's `pl031.c`](https://gitlab.com/qemu-project/qemu/-/blob/v11.1.3/hw/rtc/pl031.c)
- [0015. Security tokens](0015-jwt-tokens-and-oidc-identity.md); [0020. Realm certificate authority](0020-realm-certificate-authority.md); [0021. Entropy](0021-entropy-before-keys.md); [0039. No UEFI runtime services](0039-no-uefi-runtime-services.md); [0051. Scheduling, the timer and deadlines](0051-scheduling-timers-and-deadlines.md); [0067. The ASPIS IDL](0067-the-aspis-idl.md); [0070. The object ID format](0070-the-object-id-format.md); [0077. The object store](0077-the-object-store-and-the-storage-servers.md)
- [Design backlog](../design/design-backlog.md): D77, D87
- [Call-language specification](../design/call-language.md#open-questions): L34, L38
