\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

---------------------------- MODULE JobTraceSteps ----------------------------
(***************************************************************************)
(* The steps of JobTrace's trace validation (C16), written once so  *)
(* that JobTrace.tla and its negative test, JobTraceReject.tla, check the  *)
(* same TraceNext.  Each instantiates this module with its own Traces and  *)
(* Raw: JobTrace with the generated JobTraces', JobTraceReject with its    *)
(* hand-made trace.  Traces[k] is a trace of Job's states, and Raw[k][n]   *)
(* says whether a raw revoke by a holder of a giver made its n-th state.   *)
(* A raw revoke's step must be RawRevoke, and every other step             *)
(* KernelNext's or a stutter, so a kjob step that only a raw revoke may    *)
(* take, such as a take-back of a piece in use, isn't excused as one.  A   *)
(* step that isn't the spec's leaves TraceNext disabled.                   *)
(***************************************************************************)
EXTENDS Job, Sequences

CONSTANTS Traces, Raw

VARIABLES k, i

TraceInit ==
    /\ k \in 1..Len(Traces)
    /\ i = 1
    /\ s = Traces[k][1]
    /\ s = InitState

\* The step comes first, so it gives s' its value, and the trace's state is
\* then compared with that (SchedDonationTrace.tla says why).
TraceNext ==
    \/ /\ i < Len(Traces[k])
       /\ i' = i + 1
       /\ UNCHANGED k
       /\ IF Raw[k][i + 1]
          THEN \E j \in Jobs : RawRevoke(j)
          ELSE KernelNext \/ UNCHANGED s
       /\ s' = Traces[k][i + 1]
    \/ /\ i = Len(Traces[k])
       /\ UNCHANGED <<s, k, i>>

\* A step of the Rust's kernel, not a raw revoke's.
KernelStep == i' = i + 1 /\ ~Raw[k][i']

=============================================================================
