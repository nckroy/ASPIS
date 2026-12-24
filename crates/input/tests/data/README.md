<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Test data of aspis-input

`linux-usb.csv` says which USB usage each of Linux's key codes has. `tests/evdev.rs` holds our own table against it, and names each difference.

It comes from [keycodemapdb](https://gitlab.com/keycodemap/keycodemapdb), a database of key codes that is under the GNU General Public License, version 2 or later, or the 3-clause BSD License. We take it under the second one. Nothing here reaches a program.

- **From:** `data/keymaps.csv`, with the SHA-256 checksum `527727ef96d7103a8d7725a6ed9738812660b5a3f4aec086dd7b587b1ba9fcca`, on 2026-12-24.
- **What was taken:** the columns `Linux Keycode` and `USB Keycodes`, both decimal, of the rows that have both, in their order. A pair that comes more than once is there once.
