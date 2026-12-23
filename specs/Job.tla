\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

------------------------------- MODULE Job -------------------------------
(***************************************************************************)
(* Jobs and budgets (C16; ADR 0058, rules 1 to 4 and 9; ADR 0061, rule 3; *)
(* kernel specification, "Job memory", "Ending a job", "Suspending a       *)
(* thread", K23; ADR 0068, rule 10): the memory accounts of a small tree   *)
(* of jobs and the long operations that stop, resume and end them.         *)
(*                                                                         *)
(* The root job R holds the pages given to it, "gv" of them, G at the      *)
(* start, as its reservation and its free pages, the pool.  GiveStore, the *)
(* give-to-store call (WithGive; C19a; ADR 0074, rule 3), moves a page of  *)
(* its untyped memory that no piece binds there for good: gv only grows.   *)
(* The reset of a used page before its give changes no count, so it isn't  *)
(* modeled: crates/kcap has it and its tests, and crates/kjob a give       *)
(* stopped inside it.  Nor is a give that finds the store's slots full,    *)
(* past 128 originals: its first page becomes the next slot page, so gv    *)
(* would grow by one page less than ru shrinks, and Conserved and          *)
(* UntypedConserved would need a count of slot pages.  crates/kjob's       *)
(* store::check and its host tests cover that give.                        *)
(*                                                                         *)
(* J1 and K are R's children, J2 is J1's.  A job's pages are counts: free  *)
(* pages, pages charged to its objects, and pages in its object pieces,    *)
(* reserved ("pr") or borrowed ("pb"), each piece one page here; "pbu"     *)
(* counts the borrowed pieces an object lies in.  Pieces are made from     *)
(* their givers' untyped memory, as seL4 copies untyped memory (ADR 0047,  *)
(* rule 3): "ru" counts the root job's untyped pages, U of them at the     *)
(* start, that no piece binds and the store doesn't hold: the root         *)
(* server's and the memory server's.  A root child's reserved piece and    *)
(* every borrowed piece come from ru; a reserved piece of J2 comes from    *)
(* one of J1's, so pr is a job's net count, its reserved pieces less those *)
(* it gave on.                                                             *)
(* Carving pages moves free reserved pages of the parent into the child's  *)
(* reservation; lending pages moves pool pages, counted as borrowed,       *)
(* within the limit of the job and every ancestor; taking back moves only  *)
(* free borrowed pages to the pool, or an empty borrowed piece to ru.      *)
(*                                                                         *)
(* Every piece leaves its job by its binding's unbind, UnbindRes or        *)
(* UnbindBor, back to its giver's job: a take-back, the job's end, or a    *)
(* raw revoke by a holder of its giver or an ancestor (WithRevoke), which  *)
(* a running job's reserved pieces are trusted never to meet (ADR 0058,    *)
(* rule 3) but which the kernel handles.  A raw revoke of J1's piece       *)
(* reaches J2's pieces made from it first, deepest first: the net counts   *)
(* make that order implicit, since J1's page is revocable only once J2's   *)
(* has come back.  Threads, and objects in reserved pieces, aren't tied to *)
(* pieces here: a raw revoke empties at most one object from a borrowed    *)
(* piece, and the trace harness revokes only pieces that hold no thread    *)
(* and no charged frame, but in a job whose own end has begun, where what  *)
(* the revoke deletes before the unbind is a Teardown step of that end.    *)
(*                                                                         *)
(* Stop and resume set or clear a job's mark, then walk its subtree's      *)
(* threads one a step, setting each thread's job-stopped flag to the OR of *)
(* the marks of its job and every ancestor.  A debugger's suspend is the   *)
(* thread's own flag, which no job operation touches.  An end marks the    *)
(* job dying, which refuses gives, retypes and new threads in its subtree, *)
(* walks the subtree as a stop does, then ends each job deepest first: its *)
(* objects are torn down and its threads killed, in any order, its pieces  *)
(* unbind, one a step, each to its giver's job (a take-back of an empty    *)
(* borrowed piece that was already removing it finishes first, by          *)
(* FinishTakeBack), and its counts move in one step, borrowed pages to the *)
(* pool and its reservation to its parent's.                               *)
(* A retype actor in K holds J1's untyped memory, and races J1's end.      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    G,           \* the pages given to the root job at the start
    U,           \* the root job's untyped pages at the start, one-page
                 \* pieces' givers
    Lim0,        \* each job's first limit
    LimMax,      \* the largest limit SetLimit chooses
    NT,          \* the threads: 1 and 2 of J1, 3 of J2, 4 of K
    WithAccounts, \* whether the accounts' actions run
    WithStop,    \* whether stops and resumes run
    WithDebug,   \* whether a debugger suspends and resumes threads
    WithEnd,     \* whether ends run
    WithRevoke,  \* whether holders of givers revoke pieces raw
    WithGive     \* whether the store is given more pages

Jobs == {"J1", "J2", "K"}
AllJobs == Jobs \cup {"R"}
Par == [j \in Jobs |-> IF j = "J2" THEN "J1" ELSE "R"]

\* The job and its ancestors below R, and above it.
Up(j) == IF j = "J2" THEN {"J2", "J1"} ELSE {j}
Sub(j) == IF j = "J1" THEN {"J1", "J2"} ELSE {j}
Kids(j) == IF j = "J1" THEN {"J2"} ELSE {}

\* Numbered in the order a walk of J1's subtree visits them.
Threads == 1..NT
TJ == [t \in Threads |-> CASE t <= 2 -> "J1" [] t = 3 -> "J2" [] OTHER -> "K"]

VARIABLE s

InitState ==
    [ free  |-> [j \in AllJobs |-> IF j = "R" THEN G ELSE 0],
      res   |-> [j \in AllJobs |-> IF j = "R" THEN G ELSE 0],
      bor   |-> [j \in Jobs |-> 0],
      chg   |-> [j \in Jobs |-> 0],
      pr    |-> [j \in Jobs |-> 0],
      pb    |-> [j \in Jobs |-> 0],
      pbu   |-> [j \in Jobs |-> 0],
      ru    |-> U,                           \* root-job untyped, unbound
      gv    |-> G,                           \* pages given to the store
      lim   |-> [j \in Jobs |-> Lim0],
      st    |-> [j \in Jobs |-> "live"],     \* live, dying, ended
      own   |-> [j \in Jobs |-> FALSE],      \* its own end has begun
      mark  |-> [j \in Jobs |-> FALSE],      \* stopped
      op    |-> [j \in Jobs |-> "none"],     \* none, stop, resume, end, ending
      todo  |-> [j \in Jobs |-> {}],         \* threads a walk still visits
      th    |-> [t \in Threads |-> "unborn"],
      tflag |-> [t \in Threads |-> FALSE],   \* job-stopped
      dbg   |-> [t \in Threads |-> FALSE] ]  \* a debugger's suspend

Init == s = InitState

Sum(f, S) ==
    LET F[T \in SUBSET S] == IF T = {} THEN 0 ELSE LET x == CHOOSE x \in T : TRUE IN f[x] + F[T \ {x}]
    IN F[S]

Holding(r, j) == r.free[j] + IF j = "R" THEN 0 ELSE r.chg[j] + r.pr[j] + r.pb[j]
Subtree(r, j) == Holding(r, j) + IF j = "J1" THEN Holding(r, "J2") ELSE 0
SubRes(r, j) == r.res[j] + IF j = "J1" THEN r.res["J2"] ELSE 0

Dying(r, j) == \E a \in Up(j) : r.st[a] # "live"
Stopped(r, j) == \E a \in Up(j) : r.mark[a]
Fits(r, j, n) == \A a \in Up(j) : Subtree(r, a) + n <= r.lim[a]
LiveThreads(r, S) == {t \in Threads : r.th[t] = "live" /\ TJ[t] \in S}

(***************************************************************************)
(* Accounts.                                                               *)
(***************************************************************************)
PR(r, j) == IF j = "R" THEN 0 ELSE r.pr[j]

\* The only ways a piece leaves job j: its binding unbinds, back to its
\* giver's job (kjob::piece::unbind).  A reserved piece of a root child
\* and every borrowed piece go back to the root job's untyped memory; a
\* reserved piece of J2 to J1's reserved pieces and reservation.
UnbindRes(r, j) ==
    IF Par[j] = "R"
    THEN [r EXCEPT !.pr[j] = @ - 1, !.res[j] = @ - 1, !.ru = @ + 1]
    ELSE [r EXCEPT !.pr[j] = @ - 1, !.res[j] = @ - 1,
                   !.pr[Par[j]] = @ + 1, !.res[Par[j]] = @ + 1]

UnbindBor(r, j) == [r EXCEPT !.pb[j] = @ - 1, !.bor[j] = @ - 1, !.ru = @ + 1]

\* Pages: from the parent's free pages and its reservation outside its
\* reserved pieces, so no reservation is backed by borrowed memory.  A
\* piece: made from root-job untyped memory for a root child, else from
\* untyped memory inside one of the parent's reserved pieces, which moves
\* that page from the parent's net pieces and reservation to the child's.
Carve(j, piece) ==
    /\ WithAccounts
    /\ ~Dying(s, j)
    /\ Subtree(s, j) + 1 <= s.lim[j]
    /\ IF piece
       THEN IF Par[j] = "R"
            THEN /\ s.ru >= 1
                 /\ s' = [s EXCEPT !.ru = @ - 1, !.res[j] = @ + 1, !.pr[j] = @ + 1]
            ELSE /\ s.pr[Par[j]] >= 1
                 /\ s' = [s EXCEPT !.pr[Par[j]] = @ - 1, !.res[Par[j]] = @ - 1,
                                   !.res[j] = @ + 1, !.pr[j] = @ + 1]
       ELSE /\ s.free[Par[j]] >= 1 /\ s.res[Par[j]] - PR(s, Par[j]) >= 1
            /\ s' = [s EXCEPT !.free[Par[j]] = @ - 1, !.res[Par[j]] = @ - 1,
                              !.res[j] = @ + 1, !.free[j] = @ + 1]

\* Pages from the pool's free pages, or a piece from root-job untyped
\* memory, counted as borrowed within every limit up the tree.
Lend(j, piece) ==
    /\ WithAccounts
    /\ ~Dying(s, j)
    /\ Fits(s, j, 1)
    /\ IF piece
       THEN /\ s.ru >= 1
            /\ s' = [s EXCEPT !.ru = @ - 1, !.bor[j] = @ + 1, !.pb[j] = @ + 1]
       ELSE /\ s.free["R"] >= 1
            /\ s' = [s EXCEPT !.free["R"] = @ - 1, !.bor[j] = @ + 1, !.free[j] = @ + 1]

\* A free borrowed page that no lent piece holds, even from a dying job,
\* until it has ended.
TakeBack(j) ==
    /\ WithAccounts
    /\ s.st[j] # "ended"
    /\ s.free[j] >= 1 /\ s.bor[j] - s.pb[j] >= 1
    /\ s' = [s EXCEPT !.free[j] = @ - 1, !.bor[j] = @ - 1, !.free["R"] = @ + 1]

\* An empty borrowed piece, back to the pool's untyped memory.
TakeBackPiece(j) ==
    /\ WithAccounts
    /\ ~Dying(s, j)
    /\ s.pb[j] > s.pbu[j]
    /\ s' = UnbindBor(s, j)

\* A holder of a piece's giver, or of an ancestor, revokes it, whether
\* the job is live or dying: a reserved piece, or a borrowed one with at
\* most one object in it, which the revoke deletes first.  The job runs on.
RawRevoke(j) ==
    /\ WithRevoke
    /\ s.st[j] # "ended"
    /\ \/ /\ s.pr[j] >= 1
          /\ s' = UnbindRes(s, j)
       \/ /\ s.pb[j] >= 1
          /\ \E k \in 0..1 :
              /\ k <= s.pbu[j] /\ s.pb[j] - 1 >= s.pbu[j] - k
              /\ s' = [UnbindBor(s, j) EXCEPT !.pbu[j] = @ - k]

\* The root job's job memory, or its write capability, gives the store a
\* page of root-job untyped memory with nothing made from it (ADR 0074,
\* rule 3): it joins the root job's reservation and the pool, and no step
\* takes it back out.
GiveStore ==
    /\ WithAccounts
    /\ WithGive
    /\ s.ru >= 1
    /\ s' = [s EXCEPT !.ru = @ - 1, !.gv = @ + 1, !.free["R"] = @ + 1, !.res["R"] = @ + 1]

\* A fault, or a record, takes a free page; a teardown elsewhere gives one
\* back.  Charges stop once the job's own end begins.
Charge(j) ==
    /\ WithAccounts
    /\ ~s.own[j] /\ s.st[j] # "ended"
    /\ s.free[j] >= 1
    /\ s' = [s EXCEPT !.free[j] = @ - 1, !.chg[j] = @ + 1]

Uncharge(j) ==
    /\ WithAccounts
    /\ ~s.own[j]
    /\ s.chg[j] >= 1
    /\ s' = [s EXCEPT !.free[j] = @ + 1, !.chg[j] = @ - 1]

\* An object retyped into a lent piece, by anyone holding the job's
\* untyped memory: the retype actor in K for J1's.
Retype(j) ==
    /\ ~Dying(s, j)
    /\ s.pb[j] > s.pbu[j]
    /\ s' = [s EXCEPT !.pbu[j] = @ + 1]

SetLimit(j) ==
    /\ WithAccounts
    /\ ~Dying(s, j)
    /\ \E l \in 0..LimMax :
        /\ l # s.lim[j]
        /\ l >= Subtree(s, j)
        /\ Par[j] # "R" => l <= s.lim[Par[j]]
        /\ \A c \in Kids(j) : s.st[c] # "ended" => l >= s.lim[c]
        /\ s' = [s EXCEPT !.lim[j] = l]

\* A thread retyped in its job, perhaps into an empty lent piece.  A walk in
\* progress over its job visits it if its cursor hasn't passed the job.
MakeThread(t) ==
    /\ s.th[t] = "unborn"
    /\ ~Dying(s, TJ[t])
    /\ \E k \in 0..1, A \in SUBSET {j \in Jobs : s.op[j] \in {"stop", "resume", "end"} /\ TJ[t] \in Sub(j)} :
        /\ k = 1 => s.pb[TJ[t]] > s.pbu[TJ[t]]
        /\ s' = [s EXCEPT !.th[t] = "live", !.tflag[t] = Stopped(s, TJ[t]),
                          !.pbu[TJ[t]] = @ + k,
                          !.todo = [j \in Jobs |-> IF j \in A THEN @[j] \cup {t} ELSE @[j]]]

Debug(t) ==
    /\ WithDebug
    /\ s.th[t] = "live"
    /\ s' = [s EXCEPT !.dbg[t] = ~@]

(***************************************************************************)
(* Stop, resume and end.                                                   *)
(***************************************************************************)
StartWalk(j, stop) ==
    /\ WithStop
    /\ s.op[j] = "none"
    /\ ~Dying(s, j)
    /\ s' = [s EXCEPT !.mark[j] = stop, !.op[j] = IF stop THEN "stop" ELSE "resume",
                      !.todo[j] = LiveThreads(s, Sub(j))]

\* One thread a step, smallest first: the Rust's pre-order, by join number.
WalkStep(j) ==
    /\ s.op[j] \in {"stop", "resume", "end"}
    /\ LET left == {t \in s.todo[j] : s.th[t] = "live"} IN
       IF left = {} THEN
           s' = [s EXCEPT !.op[j] = IF @ = "end" THEN "ending" ELSE "none", !.todo[j] = {}]
       ELSE LET t == CHOOSE t \in left : \A u \in left : t <= u IN
           s' = [s EXCEPT !.tflag[t] = Stopped(s, TJ[t]), !.todo[j] = left \ {t}]

StartEnd(j) ==
    /\ WithEnd
    /\ s.op[j] = "none"
    /\ s.st[j] = "live"
    /\ s' = [s EXCEPT !.st[j] = "dying", !.mark[j] = TRUE, !.op[j] = "end",
                      !.todo[j] = LiveThreads(s, Sub(j))]

\* The deepest job of j's subtree whose end hasn't run.
Deepest(j) == {c \in Sub(j) : s.st[c] # "ended" /\ \A k \in Kids(c) : s.st[k] = "ended"}

BeginOwn(j) ==
    /\ s.op[j] = "ending"
    /\ \E c \in Deepest(j) :
        /\ ~s.own[c]
        /\ s' = [s EXCEPT !.own[c] = TRUE, !.st[c] = "dying"]

\* One teardown of c's objects: frames back to its free pages, threads
\* killed, lent pieces emptied, in any amounts, at least one.
Teardown(j) ==
    /\ s.op[j] = "ending"
    /\ \E c \in Deepest(j) :
        /\ s.own[c]
        /\ \E n \in 0..s.chg[c], k \in 0..s.pbu[c], D \in SUBSET LiveThreads(s, {c}) :
            /\ n + k + Cardinality(D) > 0
            /\ s' = [s EXCEPT !.chg[c] = @ - n, !.free[c] = @ + n, !.pbu[c] = @ - k,
                              !.th = [t \in Threads |-> IF t \in D THEN "dead" ELSE @[t]],
                              !.todo = [x \in Jobs |-> @[x] \ D]]

\* One empty piece's binding unbinds, back to its giver's job.
ReturnPiece(j) ==
    /\ s.op[j] = "ending"
    /\ \E c \in Deepest(j) :
        /\ s.own[c]
        /\ \/ /\ s.pr[c] >= 1
              /\ s' = UnbindRes(s, c)
           \/ /\ s.pb[c] > s.pbu[c]
              /\ s' = UnbindBor(s, c)

\* A take-back of one of c's empty borrowed pieces, already removing it
\* when an end reached c, runs to its end before c's own end begins: the
\* end, which refuses c's own calls, helps it (crates/kjob's op.rs, rule
\* (c)).  The spec keeps no take-back in progress, so it lets the end
\* take any empty borrowed piece of c before c's own end, as ReturnPiece
\* does after it begins.
FinishTakeBack(j) ==
    /\ s.op[j] = "ending"
    /\ \E c \in Deepest(j) :
        /\ ~s.own[c]
        /\ s.pb[c] > s.pbu[c]
        /\ s' = UnbindBor(s, c)

\* c holds only free pages: they move, and c has ended.
Release(j) ==
    /\ s.op[j] = "ending"
    /\ \E c \in Deepest(j) :
        /\ s.own[c]
        /\ s.chg[c] = 0 /\ s.pr[c] = 0 /\ s.pb[c] = 0 /\ s.pbu[c] = 0
        /\ LiveThreads(s, {c}) = {}
        /\ s' = [s EXCEPT !.free["R"] = @ + s.bor[c],
                          !.free[Par[c]] = @ + s.res[c],
                          !.res[Par[c]] = @ + s.res[c],
                          !.free[c] = 0, !.res[c] = 0, !.bor[c] = 0,
                          !.st[c] = "ended",
                          \* An operation of c's own, overtaken, ends with it.
                          !.op[c] = IF c = j THEN @ ELSE "none",
                          !.todo[c] = IF c = j THEN @ ELSE {}]

EndDone(j) ==
    /\ s.op[j] = "ending"
    /\ s.st[j] = "ended"
    /\ s' = [s EXCEPT !.op[j] = "none"]

\* One unit of the operation on j.
OpStep(j) ==
    \/ WalkStep(j) \/ BeginOwn(j) \/ FinishTakeBack(j) \/ Teardown(j) \/ ReturnPiece(j)
    \/ Release(j) \/ EndDone(j)

\* Every step but a raw revoke: the steps of kjob's own operations, and of
\* the processes and debugger around them.  JobTrace holds each step of
\* the Rust that isn't a raw revoke to these.
KernelNext ==
    \/ \E j \in Jobs :
        \/ Carve(j, FALSE) \/ Carve(j, TRUE) \/ Lend(j, FALSE) \/ Lend(j, TRUE)
        \/ TakeBack(j) \/ TakeBackPiece(j)
        \/ Charge(j) \/ Uncharge(j) \/ Retype(j)
        \/ SetLimit(j) \/ StartWalk(j, TRUE) \/ StartWalk(j, FALSE) \/ StartEnd(j)
        \/ OpStep(j)
    \/ \E t \in Threads : MakeThread(t) \/ Debug(t)
    \/ GiveStore

Next == KernelNext \/ \E j \in Jobs : RawRevoke(j)

Spec == Init /\ [][Next]_s

\* Every unit of a long operation runs eventually.
Fairness == \A j \in Jobs : WF_s(OpStep(j))
LiveSpec == Spec /\ Fairness

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
TypeOK ==
    /\ s.free \in [AllJobs -> 0..(G + U)]
    /\ s.res \in [AllJobs -> 0..(G + U)]
    /\ s.bor \in [Jobs -> 0..(G + U)] /\ s.chg \in [Jobs -> 0..(G + U)]
    /\ s.pr \in [Jobs -> 0..(G + U)] /\ s.pb \in [Jobs -> 0..(G + U)]
    /\ s.pbu \in [Jobs -> 0..(G + U)]
    /\ s.ru \in 0..U
    /\ s.gv \in G..(G + U)
    /\ s.st \in [Jobs -> {"live", "dying", "ended"}]
    /\ s.op \in [Jobs -> {"none", "stop", "resume", "end", "ending"}]
    /\ s.th \in [Threads -> {"unborn", "live", "dead"}]

\* Invariants 1 and 2 of crates/kjob's accounts: every page is held once,
\* the root job's untyped pages that no piece binds with them.
Conserved == Sum([j \in AllJobs |-> Holding(s, j)], AllJobs) + s.ru = G + U

\* Invariant 5: the root job's untyped pages are unbound, in exactly one
\* job's net pieces, or in the store since a give.
UntypedConserved == s.ru + Sum(s.pr, Jobs) + Sum(s.pb, Jobs) = G + U - s.gv

\* Invariant 3: a job holds exactly its reservation and what it borrowed.
HoldingMatches == \A j \in Jobs : s.st[j] # "ended" => Holding(s, j) = s.res[j] + s.bor[j]

\* Invariant 4: the reservations sum to the pages given to the store and
\* the root-job untyped memory bound as reserved pieces, the net reserved
\* pieces' sum.
ReservationsWithinRAM == Sum(s.res, AllJobs) = s.gv + Sum(s.pr, Jobs)

\* A lent piece holds an object only while it is lent; reserved pieces are
\* within the reservation and lent pieces within the loan (invariant 7).
PiecesInUse == \A j \in Jobs : s.pbu[j] <= s.pb[j]
PiecesBacked == \A j \in Jobs : s.pr[j] <= s.res[j] /\ s.pb[j] <= s.bor[j]

\* Invariant 6: limits hold, and a child's is within its parent's.
LimitsHold == \A j \in Jobs : s.st[j] # "ended" => Subtree(s, j) <= s.lim[j]
ChildLimitWithinParent == s.st["J2"] # "ended" => s.lim["J2"] <= s.lim["J1"]

\* Once no walk is pending, every live thread's job-stopped flag is the OR
\* of its job's and ancestors' marks.
NoWalk == \A j \in Jobs : s.op[j] \notin {"stop", "resume", "end"}
StopFlagsMatch ==
    NoWalk => \A t \in Threads : s.th[t] = "live" => s.tflag[t] = Stopped(s, TJ[t])

\* An ended job holds nothing, and its threads are gone.
EndReturnsAll ==
    \A j \in Jobs : s.st[j] = "ended" =>
        /\ s.free[j] = 0 /\ s.res[j] = 0 /\ s.bor[j] = 0 /\ s.chg[j] = 0
        /\ s.pr[j] = 0 /\ s.pb[j] = 0
        /\ LiveThreads(s, {j}) = {}

Invariants ==
    /\ TypeOK /\ Conserved /\ UntypedConserved /\ HoldingMatches /\ ReservationsWithinRAM
    /\ PiecesInUse /\ PiecesBacked
    /\ LimitsHold /\ ChildLimitWithinParent /\ StopFlagsMatch /\ EndReturnsAll

\* A subtree's reserved total never falls while its top job is live (ADR
\* 0058, rule 3), but by a raw revoke, which trusted managers don't make
\* while it runs.
ReservationKept ==
    [][(~\E j \in Jobs : RawRevoke(j)) =>
          \A j \in Jobs : s.st[j] = "live" => SubRes(s', j) >= SubRes(s, j)]_s

\* A live job's reservation falls only by a carve into its own child, or a
\* raw revoke of one of its own reserved pieces: the kernel takes none.
OnlyManagersTakeReservations ==
    [][\A j \in Jobs : (s.st[j] = "live" /\ s'.res[j] < s.res[j]) =>
          \/ \E c \in Kids(j) : Carve(c, FALSE) \/ Carve(c, TRUE)
          \/ RawRevoke(j)]_s

\* Taking back, pages or a piece, never touches a reservation, nor does an
\* end that finishes a take-back.
TakeBackSparesReservation ==
    [][\A j \in Jobs : (TakeBack(j) \/ TakeBackPiece(j) \/ FinishTakeBack(j)) => s'.res = s.res]_s

\* What the store was given stays given (ADR 0074, rule 1): no step takes a
\* page of it back to untyped memory.
StoreOnlyGrows == [][s'.gv >= s.gv]_s

\* No job operation touches a debugger's suspend: on every step, a thread's
\* suspend changes only by the debugger's own toggle, which changes nothing
\* else.  The scheduler runs a thread only when its job-stopped flag and
\* its suspend are both clear, so a job's resume never resumes a thread a
\* debugger suspended.
DebuggerSuspendKept ==
    [][\A t \in Threads : s'.dbg[t] # s.dbg[t] => s' = [s EXCEPT !.dbg[t] = s'.dbg[t]]]_s

\* A dying job gets no new reservation, loan, object or thread, but the
\* pieces its children return as their bindings unbind and its children's
\* reservations as they end.
DyingRefuses ==
    [][\A j \in Jobs : (Dying(s, j) /\ s'.st = s.st) =>
          /\ s'.res[j] <= s.res[j] \/ \E c \in Kids(j) : s'.pr[c] < s.pr[c]
          /\ s'.bor[j] <= s.bor[j] /\ s'.pbu[j] <= s.pbu[j]
          /\ \A t \in Threads : (TJ[t] = j /\ s.th[t] = "unborn") => s'.th[t] # "live"]_s

\* Liveness: every end ends, and every walk ends.
EndEnds == \A j \in Jobs : (s.op[j] = "end") ~> (s.st[j] = "ended")
WalksEnd == \A j \in Jobs : (s.op[j] \in {"stop", "resume"}) ~> (s.op[j] = "none")

=============================================================================
