\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

---------------------------------- MODULE Pager ----------------------------------
(***************************************************************************)
(* The pager protocol (ADR 0057, rules 5 to 8; ADR 0056, rules 3 and 4;   *)
(* kernel specification, "The pager protocol", "Waiting for a page", K17, *)
(* K43 to K45, K74; ADR 0068, rule 10): page requests carried by faulting  *)
(* threads, joins, fetch timeouts and cancels, Supply and Fail decided at  *)
(* the call and resumed or faulted from the work list, Read-ahead, Evict   *)
(* as a long operation that faults help first, unsetting the pager         *)
(* endpoint, canceling the endpoint's sends under the object's badge,      *)
(* cutting a read-through clone's link, and destroying the object.  The    *)
(* properties are the kernel specification's                               *)
(* "Model checking" bullets for C15; specs/README.md maps each to its      *)
(* operator.                                                               *)
(*                                                                         *)
(* One pager-backed object R, of one job, whose free frames are a count:   *)
(* frames are interchangeable, so a page holds one exactly when its entry  *)
(* is pending or resident.  Threads 1..NT each map all of R's pages 1..NP *)
(* in an address space of their own, with fetch timeout T ticks.  Time is  *)
(* each thread's fault attempt, a countdown: armed[t] is 0 for none, else  *)
(* 1 plus the ticks left, so 1 is a deadline that has passed.  A tick      *)
(* counts every attempt down, and puts the waiters whose deadline it       *)
(* reached in due; the next tick waits until due is empty, as a core's     *)
(* batch ends every wait it found due.  So the state stays finite.         *)
(*                                                                         *)
(* A waiter of an undecided request waits with dec = "none" on its page's  *)
(* record; Supply and Fail decide every such waiter's end at once, dec     *)
(* "resume" or "failed", and the work list ends each wait in its own step.  *)
(* The whole state is one record, s, so a trace from the Rust (crates/kvm, *)
(* module pager) is one expression.  act names the step that made the     *)
(* state: a thread's touch or cancel, a decommit of C's page, or another.  *)
(* The action properties read it, so a step that changes s as another     *)
(* action would is still told apart; the safety models leave it out of    *)
(* their VIEW, so it adds no states there.                                 *)
(*                                                                         *)
(* A read-through clone C of all of R (ADR 0057, rule 4; K46), of a second *)
(* job with CPool frames, is mapped by the threads in CT instead of R.  A  *)
(* page C hasn't written reads R's page: a fault joins or sends R's        *)
(* request, charged to R's job; a write copies R's resident page into a    *)
(* frame of C's job, and the copy-on-write break clears C's other entries  *)
(* for the page at once (the Rust does it in one step when C has one       *)
(* mapping, and through a long operation otherwise, which faults help).   *)
(* Evict frees clean pages only, and keeps dirty ones resident (K45); the *)
(* model keeps no dirty bit, so its second phase may end with any resident *)
(* page left.                                                              *)
(* C holds a copy of one of R's capabilities (K78), whose revocation cuts  *)
(* C's read-through in steps that interleave with every other action:     *)
(* CutStart marks R destroyed for C alone (cdead), CutClear clears one of *)
(* C's entries of R's frames, and CutEnd takes C off R's readers (cgone)  *)
(* once none is left.  From the mark, a fault on a page C hasn't written  *)
(* is a page-unavailable fault (original_destroyed), which helps nothing *)
(* of R's and sends no request, and C keeps the pages it wrote.  R lives  *)
(* on after the cut.  The copy keeps R alive, so R is destroyed only once *)
(* C is cut; Evict clears C's entries of R's frames too, and a page of R  *)
(* is freed only once none maps it.  Snapshot clones and their shares are *)
(* PagerShare.tla's: they never meet a pager.                              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    NT,           \* threads
    NP,           \* R's pages
    Pool,         \* the frames R's job may hold
    T,            \* the fetch timeout, in ticks, at least 1
    WithEvict,    \* whether the pager evicts (K45)
    WithDestroy,  \* whether the mappings go and R is destroyed
    WithUnset,    \* whether the pager endpoint is unset, or its sends canceled
    CT,           \* the threads that map the read-through clone C, not R
    CPool,        \* the frames C's job may hold
    WithCut       \* whether C's copy of R's capability is revoked (K78)

ASSUME T >= 1 /\ CT \subseteq 1..NT

Threads == 1..NT
Pages == 1..NP
Nil == 0

VARIABLE s, act

vars == <<s, act>>

(***************************************************************************)
(* idx: R's index entry of each page.  rec: the state of its record while *)
(* it is pending; carrier: the thread whose request is queued.  st: a      *)
(* thread's state: run, waiting on a page, or the fault it took (unavail, *)
(* deadline, memfault, unmapped) until its handler resumes it.  pg: the    *)
(* page of its access.  dec: a waiter's decided end.  pte: the entries of  *)
(* its address space; mapped: whether its mapping lives.  free: the job's *)
(* free frames.  op: Evict's phase.  ep: whether R has its pager endpoint. *)
(* cidx: C's own entry of each page; cfree: C's job's free frames.  cdead: *)
(* R is destroyed for C, its copy's unbind having begun; cgone: C has left *)
(* R's readers, and its copy is gone (K78).                                *)
(***************************************************************************)
InitState ==
    [ idx     |-> [p \in Pages |-> "absent"],
      rec     |-> [p \in Pages |-> "none"],
      carrier |-> [p \in Pages |-> Nil],
      st      |-> [t \in Threads |-> "run"],
      pg      |-> [t \in Threads |-> 1],
      dec     |-> [t \in Threads |-> "none"],
      armed   |-> [t \in Threads |-> 0],
      pte     |-> [t \in Threads |-> [p \in Pages |-> FALSE]],
      mapped  |-> [t \in Threads |-> TRUE],
      free    |-> Pool,
      due     |-> {},
      op      |-> "none",
      dead    |-> FALSE,
      ep      |-> TRUE,
      cidx    |-> [p \in Pages |-> "absent"],
      cfree   |-> CPool,
      cdead   |-> FALSE,
      cgone   |-> FALSE ]

Init == s = InitState /\ act = <<"other", 0>>

Faulted == {"unavail", "deadline", "memfault", "unmapped"}

\* Thread t's entry for page p maps one of R's frames: an R thread's
\* always, a C thread's while C reads the page through.
MapsR(r, t, p) == r.pte[t][p] /\ (t \notin CT \/ r.cidx[p] = "absent")
NoneMapsR(r, p) == \A t \in Threads : ~MapsR(r, t, p)

\* The threads waiting on page p's undecided record.
Waiters(r, p) == {t \in Threads : r.st[t] = "wait" /\ r.dec[t] = "none" /\ r.pg[t] = p}

\* Page p's record is decided: it leaves the index as `entry` says, and its
\* waiters are to end as `d` says.
Decide(r, p, entry, d) ==
    [r EXCEPT !.idx[p] = entry,
              !.rec[p] = "none",
              !.carrier[p] = Nil,
              !.free = IF entry = "absent" THEN @ + 1 ELSE @,
              !.dec = [t \in Threads |-> IF t \in Waiters(r, p) THEN d ELSE r.dec[t]]]

\* A pending page's request is dropped: its frame goes back, its mark
\* leaves the index, and its waiters repeat their access (K45).
Drop(r, p) == Decide(r, p, "absent", "resume")

\* The page frees: a resident page's frame goes back; a pending one drops.
Free(r, p) ==
    IF r.idx[p] = "pending" THEN Drop(r, p)
    ELSE [r EXCEPT !.idx[p] = "absent", !.free = @ + 1]

(***************************************************************************)
(* Evict's steps, which anyone may take: a fault in its range helps first. *)
(***************************************************************************)
EvictSteps(r) ==
    UNION { { [r EXCEPT !.pte[t][p] = FALSE] : p \in {q \in Pages : MapsR(r, t, q)} } :
            t \in {u \in Threads : r.op = "unmap"} }
    \cup (IF r.op = "unmap" /\ \A p \in Pages : NoneMapsR(r, p)
          THEN {[r EXCEPT !.op = "pages"]} ELSE {})
    \cup { Free(r, p) : p \in {q \in Pages : r.op = "pages" /\ r.idx[q] # "absent"} }
    \* Every pending page is dropped; a resident one may be dirty, and stay.
    \cup (IF r.op = "pages" /\ \A p \in Pages : r.idx[p] # "pending"
          THEN {[r EXCEPT !.op = "none"]} ELSE {})

(***************************************************************************)
(* Touch(t, p): thread t accesses page p: a fault, or no fault if the page *)
(* is mapped.  A first attempt arms the fetch timeout; a repeated access,  *)
(* after a help or a resume, keeps it, and touches the same page.  A       *)
(* resume whose page is resident ends the attempt (the Rust's supplied     *)
(* resume), so the thread's next access may be any page's.                 *)
(***************************************************************************)
TouchEffects(r, t, p) ==
    LET a == IF r.armed[t] = 0 THEN T + 1 ELSE r.armed[t]
        r1 == [r EXCEPT !.pg[t] = p, !.armed[t] = a]
        fault(k) == {[r1 EXCEPT !.st[t] = k, !.armed[t] = 0]}
    IN
    IF ~r.mapped[t] THEN fault("unmapped")
    \* Help first; past its deadline, a page-deadline fault instead.
    ELSE IF r.op # "none" THEN
        (IF a = 1 THEN fault("deadline") ELSE EvictSteps(r1) \cup {r1})
    ELSE IF r.idx[p] = "resident" THEN
        {[r1 EXCEPT !.pte[t][p] = TRUE, !.armed[t] = 0]}
    ELSE IF a = 1 THEN fault("deadline")
    ELSE IF r.idx[p] = "pending" THEN
        {[r1 EXCEPT !.st[t] = "wait", !.dec[t] = "none"]}
    ELSE IF ~r.ep THEN fault("unavail")
    ELSE IF r.free = 0 THEN fault("memfault")
    ELSE {[r1 EXCEPT !.st[t] = "wait", !.dec[t] = "none", !.free = @ - 1,
                     !.idx[p] = "pending", !.rec[p] = "queued", !.carrier[p] = t]}

\* A C thread's access, a write if w: its own page, read through to R, or
\* the copy-on-write break of a write, from C's job.
CTouchEffects(r, t, p, w) ==
    LET a == IF r.armed[t] = 0 THEN T + 1 ELSE r.armed[t]
        r1 == [r EXCEPT !.pg[t] = p, !.armed[t] = a]
        fault(k) == {[r1 EXCEPT !.st[t] = k, !.armed[t] = 0]}
        done(r2) == {[r2 EXCEPT !.armed[t] = 0]}
        cow == IF r.cfree = 0 THEN fault("memfault")
               ELSE done([r1 EXCEPT !.cidx[p] = "own", !.cfree = @ - 1,
                                    !.pte = [u \in Threads |->
                                               IF u \in CT THEN [@[u] EXCEPT ![p] = (u = t)]
                                               ELSE @[u]]])
    IN
    IF ~r.mapped[t] THEN fault("unmapped")
    ELSE IF r.cidx[p] = "own" THEN done([r1 EXCEPT !.pte[t][p] = TRUE])
    \* R is destroyed for C (K78), which R's death implies: a write to an
    \* entry of R's frame clears it, and the access is retried; no entry, a
    \* page-unavailable fault (K46).  Checked before help: the clone's
    \* fault then reads nothing of R's, so it helps no op of R's.
    ELSE IF r.cdead THEN
        (IF r.pte[t][p] /\ w THEN done([r1 EXCEPT !.pte[t][p] = FALSE])
         ELSE IF r.pte[t][p] THEN done(r1) \cup done([r1 EXCEPT !.pte[t][p] = FALSE])
         ELSE fault("unavail"))
    \* Help first: R's op, on a page C reads through.
    ELSE IF r.op # "none" THEN
        (IF a = 1 THEN fault("deadline") ELSE EvictSteps(r1) \cup {r1})
    ELSE IF r.idx[p] = "resident" THEN
        (IF w THEN cow ELSE done([r1 EXCEPT !.pte[t][p] = TRUE]))
    ELSE IF a = 1 THEN fault("deadline")
    ELSE IF r.idx[p] = "pending" THEN
        {[r1 EXCEPT !.st[t] = "wait", !.dec[t] = "none"]}
    ELSE IF ~r.ep THEN fault("unavail")
    ELSE IF r.free = 0 THEN fault("memfault")
    ELSE {[r1 EXCEPT !.st[t] = "wait", !.dec[t] = "none", !.free = @ - 1,
                     !.idx[p] = "pending", !.rec[p] = "queued", !.carrier[p] = t]}

Touch(t, p) ==
    /\ s.st[t] = "run"
    /\ s.armed[t] = 0 \/ p = s.pg[t]
    /\ IF t \in CT THEN \E w \in BOOLEAN : s' \in CTouchEffects(s, t, p, w)
       ELSE s' \in TouchEffects(s, t, p)

\* The pager receives a queued request; its carrier waits on.
Receive(p) ==
    /\ s.rec[p] = "queued"
    /\ s' = [s EXCEPT !.rec[p] = "received", !.carrier[p] = Nil]

\* Read-ahead: an absent page is marked pending with no request; with no
\* free frame it is skipped, which changes nothing.
ReadAhead(p) ==
    /\ ~s.dead /\ s.op = "none" /\ s.idx[p] = "absent" /\ s.free > 0
    /\ s' = [s EXCEPT !.idx[p] = "pending", !.rec[p] = "readahead", !.free = @ - 1]

\* Supply fills the frame and maps nothing; Fail frees it.  Both decide.
Supply(p) ==
    /\ ~s.dead /\ s.op = "none" /\ s.rec[p] # "none"
    /\ s' = Decide(s, p, "resident", "resume")

Fail(p) ==
    /\ ~s.dead /\ s.op = "none" /\ s.rec[p] # "none"
    /\ s' = Decide(s, p, "absent", "failed")

\* A resumed waiter's attempt: kept, unless its page is resident, as a
\* Supply left it: then the fetch was done, and the attempt ends.
ResumedArmed(r, t) == IF r.idx[r.pg[t]] = "resident" THEN 0 ELSE r.armed[t]

\* The work list ends one decided waiter's wait.
WorkUnit(t) ==
    /\ s.st[t] = "wait" /\ s.dec[t] # "none"
    /\ s' = [s EXCEPT !.st[t] = IF s.dec[t] = "resume" THEN "run" ELSE "unavail",
                      !.armed[t] = IF s.dec[t] = "resume" THEN ResumedArmed(s, t) ELSE 0,
                      !.dec[t] = "none",
                      !.due = @ \ {t}]

\* A fetch timeout or a cancel detaches a waiter: a decided one ends as
\* decided; an undecided one takes a page-deadline fault, and as the carrier
\* passes its request to another waiter or, the last, drops it.
Detached(r, t) ==
    LET p == r.pg[t]
        r1 == [r EXCEPT !.st[t] = "deadline", !.armed[t] = 0, !.due = @ \ {t}]
        others == Waiters(r, p) \ {t}
    IN
    IF r.dec[t] = "resume" THEN
        {[r EXCEPT !.st[t] = "run", !.armed[t] = ResumedArmed(r, t), !.dec[t] = "none",
                   !.due = @ \ {t}]}
    ELSE IF r.dec[t] = "failed" THEN
        {[r EXCEPT !.st[t] = "unavail", !.armed[t] = 0, !.dec[t] = "none", !.due = @ \ {t}]}
    ELSE IF r.carrier[p] # t THEN {r1}
    ELSE IF others = {} THEN {Drop(r1, p)}
    ELSE {[r1 EXCEPT !.carrier[p] = u] : u \in others}

Expire(t) ==
    /\ t \in s.due /\ s.st[t] = "wait"
    /\ s' \in Detached(s, t)

\* A cancel ends the thread's fault attempt too, as the kernel's cancel
\* clears it before it ends the wait (kernel specification, "When the
\* attempt ends"): a resumed waiter repeats its access with a fresh one.
Cancel(t) ==
    /\ s.st[t] = "wait"
    /\ s' \in {[r EXCEPT !.armed[t] = 0] : r \in Detached(s, t)}

\* A tick, once the last one's batch is done.
Tick ==
    /\ s.due = {}
    /\ LET armed2 == [t \in Threads |-> IF s.armed[t] > 1 THEN s.armed[t] - 1 ELSE s.armed[t]]
       IN s' = [s EXCEPT !.armed = armed2,
                         !.due = {t \in Threads : s.st[t] = "wait" /\ armed2[t] = 1}]

\* A handler resumes the thread, which goes on to its next access.
Handle(t) ==
    /\ s.st[t] \in Faulted
    /\ s' = [s EXCEPT !.st[t] = "run"]

EvictStart ==
    /\ WithEvict /\ ~s.dead /\ s.op = "none"
    /\ s' = [s EXCEPT !.op = "unmap"]

EvictStep ==
    /\ s.op # "none"
    /\ s' \in EvictSteps(s)

\* A mapping goes: its unbind's first step marks it dying and may clear
\* some of its entries; its later steps clear the rest.  With every mapping
\* gone, R's last capability goes, and its drain frees its pages, dropping
\* pending ones.
ClearSome(r, t) ==
    { [r EXCEPT !.pte[t] = [p \in Pages |-> @[p] /\ p \notin S]] :
        S \in SUBSET {p \in Pages : r.pte[t][p]} }

UnmapStart(t) ==
    /\ WithDestroy /\ t \notin CT /\ s.mapped[t]
    /\ s' \in ClearSome([s EXCEPT !.mapped[t] = FALSE], t)

UnmapStep(t) ==
    /\ t \notin CT /\ ~s.mapped[t]
    /\ s' \in ClearSome(s, t)

\* R's mappings are gone, and C is cut: C's copy of R's capability keeps R
\* alive until then (K78).  C's mappings stay.
DestroyStart ==
    /\ WithDestroy /\ ~s.dead
    /\ \A t \in Threads \ CT : ~s.mapped[t] /\ \A p \in Pages : ~s.pte[t][p]
    /\ CT = {} \/ s.cgone
    /\ s' = [s EXCEPT !.dead = TRUE, !.op = "none"]

\* Revoking C's copy of R's capability cuts C's read-through, its unbind's
\* units interleaved with every other action (K78): the mark, then each
\* entry of C's that maps one of R's frames cleared, one a step, then C
\* leaves R's readers once none is left.
CutStart ==
    /\ WithCut /\ CT # {} /\ ~s.cdead
    /\ s' = [s EXCEPT !.cdead = TRUE]

CutClear(t, p) ==
    /\ s.cdead /\ ~s.cgone /\ t \in CT /\ MapsR(s, t, p)
    /\ s' = [s EXCEPT !.pte[t][p] = FALSE]

CutEnd ==
    /\ s.cdead /\ ~s.cgone /\ \A t \in CT, p \in Pages : ~MapsR(s, t, p)
    /\ s' = [s EXCEPT !.cgone = TRUE]

DestroyFree(p) ==
    /\ s.dead /\ s.idx[p] # "absent" /\ NoneMapsR(s, p)
    /\ s' = Free(s, p)

\* Decommit of page p of C: C's entries for it go, and its own frame goes
\* back to C's job; R's request and frame stay (K45).
DecommitC(p) ==
    /\ CT # {}
    /\ s' = [s EXCEPT !.pte = [u \in Threads |-> IF u \in CT THEN [@[u] EXCEPT ![p] = FALSE]
                                                ELSE @[u]],
                      !.cidx[p] = "absent",
                      !.cfree = IF s.cidx[p] = "own" THEN @ + 1 ELSE @]

\* Unsetting the pager endpoint: no request is sent from then on, and its
\* unbind drops each request not yet received.  Canceling the endpoint's
\* sends under R's badge drops a queued request the same way.
UnsetStart ==
    /\ WithUnset /\ s.ep
    /\ s' = [s EXCEPT !.ep = FALSE]

UnsetDrop(p) ==
    /\ ~s.ep /\ s.rec[p] = "queued"
    /\ s' = Drop(s, p)

BadgeCancel(p) ==
    /\ WithUnset /\ s.rec[p] = "queued"
    /\ s' = Drop(s, p)

\* A step that the action properties don't tell apart.
Other(A) == A /\ act' = <<"other", 0>>

Next ==
    \/ \E t \in Threads, p \in Pages : Touch(t, p) /\ act' = <<"touch", t>>
    \/ \E t \in Threads : Cancel(t) /\ act' = <<"cancel", t>>
    \/ \E p \in Pages : DecommitC(p) /\ act' = <<"decommit", p>>
    \/ \E p \in Pages : Other(Receive(p) \/ ReadAhead(p) \/ Supply(p) \/ Fail(p)
                              \/ DestroyFree(p) \/ UnsetDrop(p) \/ BadgeCancel(p))
    \/ \E t \in Threads : Other(WorkUnit(t) \/ Expire(t) \/ Handle(t)
                                \/ UnmapStart(t) \/ UnmapStep(t))
    \/ \E t \in Threads, p \in Pages : Other(CutClear(t, p))
    \/ Other(Tick \/ EvictStart \/ EvictStep \/ DestroyStart \/ UnsetStart
             \/ CutStart \/ CutEnd)

Spec == Init /\ [][Next]_vars

\* The per-change models' VIEW: act names a step, not a state.
View == s

\* Liveness: time passes, every due timeout fires, and the work list runs.
Fairness ==
    /\ WF_vars(Other(Tick))
    /\ \A t \in Threads : WF_vars(Other(Expire(t))) /\ WF_vars(Other(WorkUnit(t)))

LiveSpec == Spec /\ Fairness

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
TypeOK ==
    /\ s.idx \in [Pages -> {"absent", "pending", "resident"}]
    /\ s.rec \in [Pages -> {"none", "queued", "received", "readahead"}]
    /\ s.carrier \in [Pages -> 0..NT]
    /\ s.st \in [Threads -> {"run", "wait"} \cup Faulted]
    /\ s.pg \in [Threads -> Pages]
    /\ s.dec \in [Threads -> {"none", "resume", "failed"}]
    /\ s.armed \in [Threads -> 0..(T + 1)]
    /\ s.free \in 0..Pool
    /\ s.due \subseteq Threads
    /\ s.op \in {"none", "unmap", "pages"}
    /\ s.cidx \in [Pages -> {"absent", "own"}]
    /\ s.cfree \in 0..CPool
    /\ s.cdead \in BOOLEAN /\ s.cgone \in BOOLEAN
    /\ s.cgone => s.cdead

\* A pending page has one record, and at most one request; a queued
\* request has one carrier, waiting on it; a received or read-ahead one has
\* none.
OneRequest ==
    \A p \in Pages :
        /\ (s.rec[p] # "none") <=> (s.idx[p] = "pending")
        /\ (s.rec[p] = "queued") <=> (s.carrier[p] # Nil)
        /\ s.carrier[p] # Nil => s.carrier[p] \in Waiters(s, p)

\* No entry maps a frame that isn't its page's resident frame: none maps a
\* pending frame, which only Supply fills, and none outlives its frame.  A
\* C thread's entry maps C's own page, or R's resident one.
NoWritableFill ==
    \A t \in Threads, p \in Pages :
        s.pte[t][p] => (s.idx[p] = "resident" \/ (t \in CT /\ s.cidx[p] = "own"))

\* Every frame not free is charged to its object's job until it is freed,
\* once: R's to R's job, C's own pages to C's.
Conserved ==
    /\ s.free + Cardinality({p \in Pages : s.idx[p] # "absent"}) = Pool
    /\ s.cfree + Cardinality({p \in Pages : s.cidx[p] = "own"}) = CPool

\* No waiter refers to a record that is gone, and only waiters are decided.
NoDangling ==
    \A t \in Threads :
        /\ s.dec[t] # "none" => s.st[t] = "wait"
        /\ (s.st[t] = "wait" /\ s.dec[t] = "none") => s.idx[s.pg[t]] = "pending"
        /\ s.st[t] = "wait" => s.armed[t] >= 1

\* No waiter is past its deadline without its expiry due, and only waiters
\* are due: so a timeout that comes due always has its Expire step.
NoWaitPastTimeout == \A t \in Threads : (s.st[t] = "wait" /\ s.armed[t] = 1) => t \in s.due
DueExpires == \A t \in s.due : s.st[t] = "wait"

\* Once C has left R's readers, no entry of C's maps R's frames; and R is
\* destroyed only once C is cut, since C's copy keeps it alive (K78).
CutClean == s.cgone => \A t \in CT, p \in Pages : ~MapsR(s, t, p)
RootOutlivesReader == s.dead => (CT = {} \/ s.cgone)

Invariants ==
    /\ TypeOK /\ OneRequest /\ NoWritableFill /\ Conserved /\ NoDangling
    /\ NoWaitPastTimeout /\ DueExpires /\ CutClean /\ RootOutlivesReader

\* Supply maps nothing: a page that becomes resident changes no entry.
SupplyMapsNothing ==
    [][\A p \in Pages : (s.idx[p] = "pending" /\ s'.idx[p] = "resident") => s'.pte = s.pte]_s

\* A memory fault takes nothing.
MemFaultTakesNothing ==
    [][\A t \in Threads : (s.st[t] # "memfault" /\ s'.st[t] = "memfault")
                            => (s'.free = s.free /\ s'.cfree = s.cfree)]_s

\* A write copies only into the writer's own object, charged to its own
\* job, never R's (ADR 0057, rule 4).
NoWriterSpendsAnotherJob ==
    [][\A p \in Pages : (s.cidx[p] = "absent" /\ s'.cidx[p] = "own")
                         => (s'.cfree = s.cfree - 1 /\ s'.free = s.free)]_s

\* From the cut's mark on, and so once R is dead, a C thread maps only the
\* pages C has written (K46, K78), and those stay until C decommits them: a
\* page leaves C only by its decommit, never by the cut, R's destruction or
\* any other step, and its frame goes back to C's job.
CutMapsNothing ==
    [][\A t \in CT, p \in Pages :
        (s.cdead /\ ~s.pte[t][p] /\ s'.pte[t][p]) => s'.cidx[p] = "own"]_s
WrittenPagesStay ==
    [][\A p \in Pages : (s.cidx[p] = "own" /\ s'.cidx[p] # "own")
                         => (act' = <<"decommit", p>> /\ s'.cfree = s.cfree + 1)]_vars

\* From the cut's mark on, C sends no page request: no request is queued
\* with a C thread its new carrier.  A request a C thread sent before the
\* mark stays R's, and passing it to another waiter keeps it queued.
NoRequestAfterCut ==
    [][\A p \in Pages : (s.rec[p] # "queued" /\ s'.rec[p] = "queued")
                         => ~(s.cdead /\ s'.carrier[p] \in CT)]_s

\* A fault past its first attempt's deadline never waits; and an access
\* past it while an operation is in progress takes a page-deadline fault
\* instead of helping, so a stream of operations can't keep it from timing
\* out.  (A C thread's access to a page C wrote helps nothing, and nor does
\* one once C is cut: it takes a page-unavailable fault instead.)
HelpBounded ==
    [][\A t \in Threads :
        /\ ~(s.st[t] = "run" /\ s.armed[t] = 1 /\ s'.st[t] = "wait")
        /\ (/\ act' = <<"touch", t>> /\ s.armed[t] = 1 /\ s.op # "none" /\ s.mapped[t]
            /\ ~(t \in CT /\ (s.cidx[s.pg[t]] = "own" \/ s.cdead)))
           => s'.st[t] = "deadline"]_vars

\* A thread resumed from a page wait repeats the same access, with the
\* same attempt, unless its page is resident: then the attempt ended.  A
\* canceled one repeats it with a fresh attempt.
ResumeRepeats ==
    [][\A t \in Threads :
        (s.st[t] = "wait" /\ s'.st[t] = "run")
            => /\ s'.pg[t] = s.pg[t]
               /\ s'.armed[t] = IF act' = <<"cancel", t>> \/ s.idx[s.pg[t]] = "resident"
                                THEN 0 ELSE s.armed[t]]_vars

\* A failed page's waiters take a page-unavailable fault, whatever ends
\* their wait first; a supplied page's resume.
FailedWaitersGetKey ==
    [][\A t \in Threads : (s.dec[t] = "failed" /\ s'.st[t] # "wait") => s'.st[t] = "unavail"]_s
SuppliedWaitersResume ==
    [][\A t \in Threads : (s.dec[t] = "resume" /\ s'.st[t] # "wait") => s'.st[t] = "run"]_s

\* Every page wait ends.
WaitsEnd == \A t \in Threads : s.st[t] = "wait" ~> s.st[t] # "wait"

=============================================================================
