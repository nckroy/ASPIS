<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0112. Settings of a realm and of a node

- **Status:** Accepted
- **Date:** 2026-12-31, updated 2027-01-02

## Context

ASPIS has many numbers that are fixed when an image is built. Administrators are to be able to change some of them while the realm runs.

**The project owner decided these things, all on 2026-12-31:**

- **A node allows 256 windows and 256 shells to begin with,** and its administrator can change both numbers ([0106](0106-dm-pads-and-keys.md), rule 14).
- **Each realm chooses how long a login lasts,** and for how long logs, crash records and copies of crashed servers are kept ([0099](0099-the-token-profile-and-login.md), rule 21; [0096](0096-logs-crash-records-and-health-on-one-node.md), rule 6; [0098](0098-encrypted-copies-of-crashed-servers.md), rule 7).
- **Any administrator can change these settings,** with a command, and it is logged who did it. The realm's root key isn't needed. Days go from 7 to 3,650, and a login from 1 hour to 30 days. Whoever asks for fewer days is asked a second time. For how long the authorization tree's audit log keeps its contents stays behind the root key.
- **The days of the logs are a wish.** A log takes at most a quarter of a node's volume. Each node says how far that goes, and the oldest lines go first.
- **The note of a refused try stays as long as every other line.** So it can stay for longer than the 30 days that were the most before. 30 days is the start value now.
- **A copy of the storage server's memory goes after 30 days at the latest,** whatever the realm chooses. All others follow the realm's number.
- **The time until a screen locks is a setting of the realm,** the longest time, from 1 to 60 minutes and 15 to begin with. Each person may choose a shorter one for themselves, with a command.

**On 2027-01-01 the project owner accepted this record, and decided two things more:**

- **Everybody who can log in may read all settings** (rule 5).
- **The number of crash and boot records grows with the days,** up to 200 (rule 9).

**All else here is Claude's default,** and open to change. Claude drafted this record.

Two settings of a realm were there before, in the realm's own record: for how many days the audit log keeps its contents, and for how long a node that is cut off goes on deciding. Only somebody with the root key's file and the recovery key can change that record ([0091](0091-the-authorization-service-and-signed-roots.md), rule 1).

Where a setting can be kept:

- **In the authorization tree, in records of its own** (chosen). The tree reaches every node already, each change is signed and logged, and a server that reads it hears of a change.
- **In the realm's own record.** Then each change would need the root key's file, which should stay in its safe. The project owner decided against that.
- **In an object on each node.** Checks, a log and a way to the other nodes would have to be built.
- **In the kernel's arguments.** They lie on the boot partition, which nobody signs, and a change needs a restart.

## Decision

1. **Settings are records of the authorization tree,** in tree 0, beside the realm's own record: one for the realm, and one for each node that has settings of its own. [0084](0084-the-authorization-trees-format.md), rules 4, 9 and 10 has their keys, fields and checks. *Built.*
2. **What a record doesn't name has its start value.** So a realm has no such record when it is founded, a new setting changes no old record, and a later version can bring a better start value to whoever never chose one. A setting is deleted, and never revoked: a revocation would leave a marker for good, and nobody could set it again. *Built.*
3. **Each setting has bounds, and the check of the record holds them.** No value outside them is stored, whoever sends it. `crates/tree/src/settings.rs` is the one place with the numbers. *Built.*

   | Setting | Of | Start | Bounds |
   |---|---|---|---|
   | How long a login lasts | the realm | 24 hours | 1 hour to 30 days |
   | Time without a key or the pointer until the lock | the realm, and a person | 15 minutes | 1 to 60 minutes |
   | Days that logs, crash records and boot records are kept | the realm | 30 | 7 to 3,650 |
   | Days that copies of crashed servers are kept | the realm | 30 | 7 to 3,650 |
   | Windows at a time | a node | 256 | 1 to 384 |
   | Shells at a time | a node | 256 | 1 to 384 |

   The bounds of windows and shells are Claude's default.
4. **A person's own time until the lock is in their own record,** and only the shorter of the two counts. A longer one is stored all the same, and counts for nothing until the realm's is longer still. So the answer to a person doesn't depend on the day on which they ask. *Built: the field, its check and the rule which one counts.*
5. **The interface is `aspis.settings/1`,** for two types of object, the realm's settings (`aspis.settings`) and a node. *The interface is built, and nothing serves it.* It stays unpublished until the commands have used it.

   | Group | Methods | For whom |
   |---|---|---|
   | `read` | `read`: each setting with its value, its start value, its bounds and whether somebody set it | every person |
   | `change` | `change`, which answers what held before | administrators |
   | `own` | `own` and `set_own`: the caller's own time until the lock | every person, for themselves alone |

   - **Everybody who can log in may read all settings,** those of the realm and of each node (the project owner, 2027-01-01). They hold no secret, and a person sees why the screen locks.
   - The provider, the realm's login service, is to serve it. A person's own time changes the record of the one who asks, and nobody can name another.
   - Servers don't use the interface. They read the records in the tree, which every node has.
   - **Two policies that ship with a realm give these rights,** `administrators-settings` and `people-settings` ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11). A realm can take either away, and give the rights otherwise. *Built.*
6. **A role of its own, `settings`, may write these records, and nothing else** ([0091](0091-the-authorization-service-and-signed-roots.md), rule 1). The bit for the login service's other records doesn't include it. The authorization service doesn't look whether the node of a record exists. Whoever serves the interface has to. *The role is built, and no program has it yet.*
7. **Each change is logged with who made it.** The audit log of the authorization tree has the new record, and the person for whom the login service says that it asked. The former numbers are in the entry before. *The log is built. The service that names the person isn't.*
8. **Fewer days are refused the first time.** The answer says from how many days to how many. The command asks the person, and calls again with the number of days that they were shown. If somebody else has set more days meanwhile, it is refused again with the new numbers. So nobody agrees to erase more than they saw. *In the interface, not built.*
9. **Days and room both hold.** What is kept goes when its days are over, or sooner if its room is full.
   - **The log takes a quarter of a node's volume at most** ([0096](0096-logs-crash-records-and-health-on-one-node.md), rule 4). After a new authority, as a restore brings one, the node's earlier logs count in that quarter too, so for some time the new one has room for fewer days. So it never keeps the authorization service from storing a change, such as the one that lowers the number again. On a volume so small that even the least log is more than a quarter, that one is made all the same.
   - **A node says how far its room goes:** "kept for 365 days; this node has room for 120". That is the room for the log's lines, and says nothing about crash and boot records or about copies of crashed servers. The answers about the setting are to have that number too. *The log service's library has it. The rest isn't built.*
   - **The number of crash and boot records grows with the days, up to 200** (the project owner, 2027-01-01; 0096, rule 7). *Decided, not built.* Until it is, a node keeps 16, whatever number of days is set: how its last 6 boots ended, and the last 10 ends of servers, of which one server has 3 at most. So more days keep them for longer only where fewer come in that time.
   - **More days bring no more room for copies of crashed servers.** Theirs is fixed when a disk is set up: 64 copies, or 16 on a smaller disk ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 7).
   - **The storage server's copies go after 30 days at the latest,** and sooner if the realm's number is lower. Such a copy opens the whole disk, with the passphrase that held when it was made. So a new passphrase doesn't protect against it.
10. **Whoever knows no number of days erases nothing for its age.** The log service and the copier of crashed servers each keep the last number that they were told, in their own place on the disk. The 30 days for the storage server's copies hold without any number. *Built in both libraries. No node runs them yet.*
11. **When a change is to count.** *Not built.*
    - The number of windows and of shells: at once. A lower number closes nothing.
    - How long a login lasts: at once, for open logins too, counted from when the passphrase was typed.
    - The time until the lock: at once.
    - Days: when old records are next erased.
12. **The realm's own record stays as it is.** The days of the audit log and the time for which a cut-off node goes on need the root key's file. So an administrator can't shorten the list of who changed rights.

## Consequences

- **What is built, on the host and in the founding of test realms:** the records with their checks, the role, the interface file, the two policies, a log that grows with its days, and the partition for copies of crashed servers, *eschatology*, with its 64 places.
- **What isn't:** the service behind the interface, the commands, the words of the pad that locks the screen, a number of crash and boot records that grows, and every use of a setting. The screen still locks after 15 minutes, and a login still lasts 24 hours. The numbers of windows and shells are still those of an image ([0106](0106-dm-pads-and-keys.md), rule 14). The log service and the copier have no program yet.
- **A realm that was founded before this has neither policy.** Nobody brings it new ones, so it would have to be founded anew. Only trial realms exist.
- **The founding has 81 changes now,** of the 96 that it may have, and up to 60,572 octets of records, of 65,536. Each further interface takes one change and up to about 1 KiB. So there is room for some five more, and the founding needs more before others come.
- **One administrator alone can shorten the logs** and lengthen the logins. The audit log says who it was, for as long as the realm keeps its contents, a year to begin with.
- **If the login service is down, nobody changes a setting.** Everything goes on with the values that are there. So does a node that is cut off from its realm.
- **30 days are long for a login.** Whoever finds an unlocked screen has it. The lock stays, and 60 minutes is the longest time for it.
- **Logs for a year set aside 628 MiB** of a large disk, by the store's own sum. Nobody has measured any of this on a node.

**Open:**

- **How the number of crash and boot records follows the days,** from today's 16 to 200 at the most, and how the 200 are shared between the ends of servers and those of boots. For each record the store sets aside some 35 KiB, so 200 take about 7 MiB, and the form of the log's object changes.
- The names of the three commands: to show settings, to change one, and for a person's own lock. `lset` and `chset` are working names.
- Who deletes a node's settings once the node is removed. They do no harm.
- How somebody gets a node back whose numbers of windows or shells keep it from a login.
- A rule that joins two settings of a node. There is none yet, and `OfNode::of` is the place for it.
- Further settings: shares of the processor and memory for windows and programs, settings for a group of nodes, and a person's own, such as the size of the letters ([0106](0106-dm-pads-and-keys.md), rule 1).

## References

- [0070, the object ID format](0070-the-object-id-format.md), for the numbers of the interface and the type
- [0084, the authorization tree's format](0084-the-authorization-trees-format.md), [0091, the authorization service](0091-the-authorization-service-and-signed-roots.md) and [0092, the policy decision point and the policy service](0092-the-node-pdp-and-the-policy-service.md)
- [0096, logs and crash records](0096-logs-crash-records-and-health-on-one-node.md) and [0098, encrypted copies of crashed servers](0098-encrypted-copies-of-crashed-servers.md)
- [0099, the token profile and login](0099-the-token-profile-and-login.md) and [0106, dm's pads and keys](0106-dm-pads-and-keys.md)
- The interface, [`interfaces/aspis/settings/v1.idl`](../../interfaces/aspis/settings/v1.idl)
