\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

------------------------------- MODULE PagerShare -------------------------------
(***************************************************************************)
(* Snapshot clones and their shares (ADR 0057, rules 4 and 8; kernel      *)
(* specification, "Copy-on-write clones", "Decommit", K47; ADR 0068, rule *)
(* 10): an anonymous original A, of job J1, and S, a snapshot clone of all *)
(* of A, of J2, a descendant of J1.  Snapshot pages never meet a pager, so *)
(* they are checked apart from Pager.tla's protocol.                       *)
(*                                                                         *)
(* Sharing is flat: page p's shared frame, if any, is one share record's,  *)
(* charged to J1, the job of the object that made the page; its count is   *)
(* the number of sides whose entry is "shared".  Clone is a long op on A:  *)
(* first A's writable entries are made read-only, one a step, then A's     *)
(* entries copied, one a step; a fault on A helps it first.  A write to a  *)
(* shared page copies it into the writer's object, from the writer's job,  *)
(* or, for the last sharer of the frame's own job, takes the frame back;   *)
(* the break clears the writer's object's other entries for the page at    *)
(* once.  Decommit drops one side's entries.  Destroying A kills S: S's    *)
(* entries are cleared, then its pages and shares released, then A's.      *)
(*                                                                         *)
(* Threads TA map A and TS map S, each all of it in a space of its own.    *)
(* An entry is "none", or maps a frame: its object's own page ("own"), or  *)
(* the shared one ("sh"), read-only ("ro") or writable ("rw").            *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    TA,           \* the threads that map A
    TS,           \* the threads that map S
    NP,           \* the pages
    Pool1,        \* J1's frames
    Pool2,        \* J2's frames
    WithDestroy   \* whether A is destroyed, killing S

ASSUME TA \cap TS = {}

Threads == TA \cup TS
Pages == 1..NP
Entries == {"absent", "own", "shared"}
Ptes == {"none", "own-ro", "own-rw", "sh-ro"}

VARIABLE s

InitState ==
    [ aidx   |-> [p \in Pages |-> "absent"],
      sidx   |-> [p \in Pages |-> "absent"],
      pte    |-> [t \in Threads |-> [p \in Pages |-> "none"]],
      free1  |-> Pool1,
      free2  |-> Pool2,
      clone  |-> "none",      \* the Clone op: none, protect, copy, done
      cursor |-> 1,           \* the copy's next page
      st     |-> [t \in Threads |-> "run"],
      dead   |-> FALSE,       \* A's drain has begun, and S is killed
      mapped |-> [t \in Threads |-> TRUE] ]

Init == s = InitState

Count(r, p) == (IF r.aidx[p] = "shared" THEN 1 ELSE 0) + (IF r.sidx[p] = "shared" THEN 1 ELSE 0)

IdxOf(r, t) == IF t \in TA THEN r.aidx ELSE r.sidx
SetIdx(r, t, p, e) ==
    IF t \in TA THEN [r EXCEPT !.aidx[p] = e] ELSE [r EXCEPT !.sidx[p] = e]
FreeOf(r, t) == IF t \in TA THEN r.free1 ELSE r.free2
Take(r, t) == IF t \in TA THEN [r EXCEPT !.free1 = @ - 1] ELSE [r EXCEPT !.free2 = @ - 1]
Give(r, t) == IF t \in TA THEN [r EXCEPT !.free1 = @ + 1] ELSE [r EXCEPT !.free2 = @ + 1]
Same(t) == IF t \in TA THEN TA ELSE TS

\* One side leaves the shared frame of page p, whose entry the caller set:
\* at count 0 the frame goes back to J1, its maker's job.
Unshare(r, p) == IF Count(r, p) = 0 THEN [r EXCEPT !.free1 = @ + 1] ELSE r

\* Clears the entries of page p of every thread in `ts`.
ClearPage(r, ts, p) ==
    [r EXCEPT !.pte = [u \in Threads |-> IF u \in ts THEN [@[u] EXCEPT ![p] = "none"] ELSE @[u]]]

Live(t) == /\ s.mapped[t]
           /\ (t \in TS => s.clone = "done" /\ ~s.dead)
           /\ (t \in TA => ~s.dead)

(***************************************************************************)
(* The Clone op's steps, which a fault on A in its range helps first.      *)
(***************************************************************************)
CloneSteps(r) ==
    (IF r.clone = "protect"
     THEN { [r EXCEPT !.pte[t][p] = "own-ro"] :
              <<t, p>> \in {<<u, q>> \in TA \X Pages : r.pte[u][q] = "own-rw"} }
          \cup (IF \A t \in TA, p \in Pages : r.pte[t][p] # "own-rw"
                THEN {[r EXCEPT !.clone = "copy", !.cursor = 1]} ELSE {})
     ELSE {})
    \cup (IF r.clone = "copy" /\ r.cursor <= NP
          THEN LET p == r.cursor
                   r1 == [r EXCEPT !.cursor = @ + 1]
               IN { CASE r.aidx[p] = "own" ->
                         \* Shared through a record of J1's: A's frame stays
                         \* charged to J1, and A's entries were made read-only.
                         [r1 EXCEPT !.aidx[p] = "shared", !.sidx[p] = "shared",
                                    !.pte = [u \in Threads |->
                                               IF u \in TA THEN [@[u] EXCEPT ![p] =
                                                   IF @ = "own-ro" THEN "sh-ro" ELSE @]
                                               ELSE @[u]]]
                      [] OTHER -> r1 }
          ELSE {})
    \cup (IF r.clone = "copy" /\ r.cursor > NP THEN {[r EXCEPT !.clone = "done"]} ELSE {})

CloneStart ==
    /\ s.clone = "none" /\ ~s.dead
    /\ s' = [s EXCEPT !.clone = "protect"]

CloneStep ==
    /\ s.clone \in {"protect", "copy"}
    /\ s' \in CloneSteps(s)

(***************************************************************************)
(* A thread's access, a write if w.                                       *)
(***************************************************************************)
TouchEffects(r, t, p, w) ==
    LET e == IdxOf(r, t)[p]
        fault(k) == {[r EXCEPT !.st[t] = k]}
        \* Its own page maps with the mapping's rights, read-write.
        own(r2) == [r2 EXCEPT !.pte[t][p] = "own-rw"]
    IN
    IF t \in TA /\ r.clone \in {"protect", "copy"} THEN CloneSteps(r)
    ELSE IF e = "own" THEN {own(r)}
    ELSE IF e = "absent" THEN
        (IF FreeOf(r, t) = 0 THEN fault("memfault")
         ELSE {own(SetIdx(Take(r, t), t, p, "own"))})
    ELSE IF ~w THEN {[r EXCEPT !.pte[t][p] = "sh-ro"]}
    \* A write to a shared page: the last sharer, of J1, the frame's job,
    \* takes the frame back; otherwise a copy from the writer's job, and the
    \* writer's object's other entries for the page go.
    ELSE IF Count(r, p) = 1 /\ t \in TA THEN
        {own(SetIdx(ClearPage(r, Same(t), p), t, p, "own"))}
    ELSE IF FreeOf(r, t) = 0 THEN fault("memfault")
    ELSE {own(Unshare(SetIdx(Take(ClearPage(r, Same(t), p), t), t, p, "own"), p))}

Touch(t, p) ==
    /\ s.st[t] = "run" /\ Live(t)
    /\ \E w \in BOOLEAN : s' \in TouchEffects(s, t, p, w)

Handle(t) ==
    /\ s.st[t] # "run"
    /\ s' = [s EXCEPT !.st[t] = "run"]

\* Decommit of page p of A or S: its entries for it go, then its own page
\* goes back to its job, or its share is dropped (K47).  It waits for a
\* Clone op on A, as every op on A does.
Decommit(ts, p) ==
    /\ \E t \in ts : Live(t)
    /\ ts = TA => s.clone \notin {"protect", "copy"}
    /\ LET t == CHOOSE u \in ts : TRUE
           e == IdxOf(s, t)[p]
           r1 == SetIdx(ClearPage(s, ts, p), t, p, "absent")
       IN s' = CASE e = "own" -> Give(r1, t)
                 [] e = "shared" -> Unshare(r1, p)
                 [] OTHER -> r1

(***************************************************************************)
(* Destroying A: its mappings go, then its drain kills S: S's entries are *)
(* cleared one a step, then S's pages released, then A's.                 *)
(***************************************************************************)
UnmapA(t) ==
    /\ WithDestroy /\ t \in TA /\ s.mapped[t]
    /\ s' = [s EXCEPT !.mapped[t] = FALSE, !.pte[t] = [p \in Pages |-> "none"]]

DestroyStart ==
    /\ WithDestroy /\ ~s.dead
    /\ \A t \in TA : ~s.mapped[t]
    /\ s' = [s EXCEPT !.dead = TRUE,
                      !.clone = IF @ = "none" THEN @ ELSE "done"]

KillClear(t, p) ==
    /\ s.dead /\ t \in TS /\ s.pte[t][p] # "none"
    /\ s' = [s EXCEPT !.pte[t][p] = "none"]

KillRelease(p) ==
    /\ s.dead /\ s.sidx[p] # "absent"
    /\ \A t \in TS : s.pte[t][p] = "none"
    /\ LET r1 == [s EXCEPT !.sidx[p] = "absent"]
       IN s' = IF s.sidx[p] = "own" THEN [r1 EXCEPT !.free2 = @ + 1] ELSE Unshare(r1, p)

DestroyRelease(p) ==
    /\ s.dead /\ s.aidx[p] # "absent"
    /\ LET r1 == [s EXCEPT !.aidx[p] = "absent"]
       IN s' = IF s.aidx[p] = "own" THEN [r1 EXCEPT !.free1 = @ + 1] ELSE Unshare(r1, p)

Next ==
    \/ \E t \in Threads, p \in Pages : Touch(t, p)
    \/ \E t \in Threads : Handle(t) \/ UnmapA(t)
    \/ \E p \in Pages : Decommit(TA, p) \/ Decommit(TS, p) \/ KillRelease(p) \/ DestroyRelease(p)
    \/ \E t \in Threads, p \in Pages : KillClear(t, p)
    \/ CloneStart \/ CloneStep \/ DestroyStart

Spec == Init /\ [][Next]_s

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
TypeOK ==
    /\ s.aidx \in [Pages -> Entries]
    /\ s.sidx \in [Pages -> Entries]
    /\ s.pte \in [Threads -> [Pages -> Ptes]]
    /\ s.free1 \in 0..Pool1
    /\ s.free2 \in 0..Pool2
    /\ s.clone \in {"none", "protect", "copy", "done"}

\* S shares only once it is made, and only what A made.
SharesAreSnapshots ==
    \A p \in Pages :
        /\ s.sidx[p] = "shared" => s.clone \in {"copy", "done"}
        /\ (s.clone = "none") => s.sidx[p] = "absent"

\* Every frame is charged to one job until it is freed, once: A's own pages
\* and every shared frame to J1, the maker's; S's own pages to J2 (K47).  So
\* no step spends one job's frame for another job's object.
Conserved ==
    /\ s.free1 + Cardinality({p \in Pages : s.aidx[p] = "own"})
               + Cardinality({p \in Pages : Count(s, p) > 0}) = Pool1
    /\ s.free2 + Cardinality({p \in Pages : s.sidx[p] = "own"}) = Pool2

\* Every entry maps the frame its object holds for the page: its own page,
\* or the shared frame, which no entry maps writable.
NoStaleEntry ==
    \A t \in Threads, p \in Pages :
        /\ s.pte[t][p] \in {"own-ro", "own-rw"} => IdxOf(s, t)[p] = "own"
        /\ s.pte[t][p] = "sh-ro" => IdxOf(s, t)[p] = "shared"

\* Once the copy has begun, A has no writable entry for a page S may share,
\* so the snapshot is of A's pages as they were.
ProtectedWhileCopying ==
    s.clone = "copy" => \A t \in TA, p \in Pages : s.pte[t][p] # "own-rw"

\* A killed S has no entry; and none is made after A's death.
KilledMapsNothing ==
    [][\A t \in TS, p \in Pages : (s.dead /\ s.pte[t][p] = "none") => s'.pte[t][p] = "none"]_s

\* A write copies only into the writer's object, from the writer's job.
NoWriterSpendsAnotherJob ==
    [][\A p \in Pages :
        /\ (s.sidx[p] # "own" /\ s'.sidx[p] = "own") => s'.free1 >= s.free1
        /\ (s.aidx[p] # "own" /\ s'.aidx[p] = "own") => s'.free2 = s.free2]_s

\* A memory fault takes nothing.
MemFaultTakesNothing ==
    [][\A t \in Threads : (s.st[t] # "memfault" /\ s'.st[t] = "memfault")
                            => (s'.free1 = s.free1 /\ s'.free2 = s.free2)]_s

Invariants == TypeOK /\ SharesAreSnapshots /\ Conserved /\ NoStaleEntry /\ ProtectedWhileCopying

=============================================================================
