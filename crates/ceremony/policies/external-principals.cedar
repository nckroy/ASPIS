// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// Principals of other realms and providers may do nothing yet, whatever else
// allows it: no policy, no grant and no group. C59 says what they may do.
forbid (principal, action, resource)
when { principal.kind == "external" };
