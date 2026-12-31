#!/bin/sh
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

# Builds aspis.efi, initfs.img, the kernel interface library, the user
# programs, and the Raspberry Pi 4's loader and initfs.img twice, in
# different directories and as different users, and fails if the bytes
# differ (ADR 0038, rule 1). It also compares the kernel's ELF, its panic
# symbol table and its build ID, the files a release keeps for `cargo xtask
# symbolize` (ADR 0061, rule 2). And the policy decision point (C26a), which
# is in no production image yet.
#
# Run from the repository root, on a host with sudo (a CI runner).

set -eu
root=$(pwd)
other=/tmp/aspis-elsewhere
user=aspisrepro

# The commit's time, for both builds: the copy has no .git to read it from.
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH

cargo xtask build --rpi4
cargo xtask std-programs

sudo rm -rf "$other"
sudo mkdir -p "$other"
# The checkout's files, without .git: cargo reads git's ignore files when
# it fingerprints packages, and the other user may not be able to read the
# ones the runner's git configuration names.
tar -C "$root" --exclude=./target --exclude=./build --exclude=./.git -cf - . | sudo tar -C "$other" -xf -
id "$user" >/dev/null 2>&1 || sudo useradd --create-home "$user"
sudo chown -R "$user" "$other"
sudo -u "$user" -H env SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" sh -c "
    set -eu
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
    . \"\$HOME/.cargo/env\"
    cd '$other'
    cargo xtask build --rpi4
    cargo xtask std-programs
"

status=0
for f in production/aspis.efi production/initfs.img production/kernel.elf production/kernel.syms production/kernel.build-id production/aspis-kernel-interface.bin production/programs/root-server.elf production/rpi4/loader.bin production/rpi4/initfs.img production/programs/pdp.elf; do
    a=$(sha256sum "$root/build/$f" | cut -d' ' -f1)
    b=$(sudo sha256sum "$other/build/$f" | cut -d' ' -f1)
    echo "$f: $a"
    if [ "$a" != "$b" ]; then
        echo "$f differs between the two builds: $b"
        status=1
    fi
done
if [ "$status" -ne 0 ]; then
    # Report the difference with diffoscope (ADR 0038, rule 1).
    sudo apt-get update -qq
    sudo apt-get install -y -qq diffoscope-minimal >/dev/null
    for f in production/aspis.efi production/initfs.img production/kernel.elf production/kernel.syms production/kernel.build-id production/aspis-kernel-interface.elf production/programs/root-server.elf production/rpi4/loader.bin production/rpi4/initfs.img production/programs/pdp.debug.elf; do
        sudo diffoscope --max-report-size 200000 "$root/build/$f" "$other/build/$f" || true
    done
fi
[ "$status" -eq 0 ] && echo "both builds are identical"
exit "$status"
