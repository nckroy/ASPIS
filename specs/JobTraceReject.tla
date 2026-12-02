\* SPDX-FileCopyrightText: 2026 Nicole Roy
\* SPDX-License-Identifier: MPL-2.0

---------------------------- MODULE JobTraceReject ----------------------------
(***************************************************************************)
(* A negative test of JobTrace's labels (C16): a hand-made trace in *)
(* which J1, live, borrows a piece, retypes an object in it, and then the  *)
(* piece and its object go.  Labeled a kernel step, as a take-back of a    *)
(* piece in use would be, the last step must be refused: TraceNext as      *)
(* JobTrace's deadlocks there, so the trace never reaches its end          *)
(* (Rejected).  Labeled a raw revoke, the same step must be accepted       *)
(* (RawAccepted), so the test isn't passed by a TraceNext that refuses     *)
(* everything.  TraceNext is JobTraceSteps', which JobTrace instantiates   *)
(* with the generated traces, so the test checks the steps JobTrace uses.  *)
(***************************************************************************)
EXTENDS Job, Sequences

S1 == InitState
S2 == [S1 EXCEPT !.ru = @ - 1, !.bor["J1"] = @ + 1, !.pb["J1"] = @ + 1]
S3 == [S2 EXCEPT !.pbu["J1"] = 1]
S4 == [S3 EXCEPT !.ru = @ + 1, !.bor["J1"] = 0, !.pb["J1"] = 0, !.pbu["J1"] = 0]

Traces == << <<S1, S2, S3, S4>>, <<S1, S2, S3, S4>> >>
Raw == << <<FALSE, FALSE, FALSE, FALSE>>, <<FALSE, FALSE, FALSE, TRUE>> >>

VARIABLES k, i

\* JobTrace's own steps, the module it instantiates too.
T == INSTANCE JobTraceSteps

RejectSpec == T!TraceInit /\ [][T!TraceNext]_<<s, k, i>> /\ WF_<<s, k, i>>(T!TraceNext)

\* The kernel-labeled trace stops before its last state.
Rejected == k = 1 => i < Len(Traces[1])

\* The raw-labeled trace reaches its end.
RawAccepted == <>(k = 2 => i = Len(Traces[2]))

=============================================================================
