// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

// The partition table of a card for ASPIS: a GUID Partition Table (UEFI Specification 2.11, chapter 5)
// with one partition, ASPIS's store. Every octet is as ASPIS's own crate writes it (crates/gpt),
// compared for this card's size on 2026-12-28.
#include "bench.h"

// The store starts at 1 MiB and has 16 GiB, the most that ASPIS takes (crates/storage/src/volume.rs).
#define FIRST 2048u
#define LENGTH (16u << 21)
#define ENTRIES 32u // sectors: 128 entries of 128 octets

// In the order of the disk, where the first three fields are little-endian. The kind is ASPIS's; the
// other two are ours, made with uuidgen.
static const uint8_t kind[16] = {0xed, 0xb5, 0x91, 0xa5, 0x1b, 0x95, 0x8d, 0x4b, 0xb6, 0x31, 0x92, 0x6a, 0x12, 0x81, 0xe4, 0xea};
static const uint8_t disk[16] = {0x36, 0xe0, 0x8a, 0xbd, 0x7f, 0xa7, 0x54, 0x49, 0x9a, 0x50, 0xa6, 0x17, 0x9d, 0xa7, 0x3f, 0x3e};
static const uint8_t own[16] = {0x5a, 0x01, 0x22, 0xb8, 0xd3, 0x78, 0x7d, 0x4e, 0x9c, 0x30, 0x20, 0xf7, 0x19, 0x3b, 0xd4, 0x0a};
static const char name[] = "ASPIS store";

static void le(uint8_t *to, uint64_t v, int octets) {
	for (int i = 0; i < octets; i++)
		to[i] = (uint8_t)(v >> 8 * i);
}

static void copy(uint8_t *to, const uint8_t *from) {
	for (int i = 0; i < 16; i++)
		to[i] = from[i];
}

static uint32_t crc(uint32_t so_far, const uint8_t *from, uint32_t octets) {
	while (octets--) {
		so_far ^= *from++;
		for (int i = 0; i < 8; i++)
			so_far = so_far >> 1 ^ (so_far & 1 ? 0xedb88320u : 0);
	}
	return so_far;
}

// Sector `n` of the entries: all of them empty but the first one.
static void entries(uint32_t n, uint8_t *out) {
	for (uint32_t i = 0; i < 512; i++)
		out[i] = 0;
	if (n)
		return;
	copy(out, kind);
	copy(out + 16, own);
	le(out + 32, FIRST, 8);
	le(out + 40, FIRST + LENGTH - 1, 8);
	for (uint32_t i = 0; name[i]; i++)
		out[56 + 2 * i] = (uint8_t)name[i];
}

int gpt_has(uint32_t sectors, uint32_t n) {
	return sectors > FIRST + LENGTH + ENTRIES + 1 &&
		(n < ENTRIES + 2 || (n < sectors && n >= sectors - ENTRIES - 1));
}

void gpt_sector(uint32_t sectors, uint32_t n, uint8_t *out) {
	uint32_t last = sectors - 1;
	if (n >= 2 && n != last)
		return entries(n < ENTRIES + 2 ? n - 2 : n - (last - ENTRIES), out);
	uint32_t sum = ~0u;
	for (uint32_t i = 0; n && i < ENTRIES; i++) {
		entries(i, out);
		sum = crc(sum, out, 512);
	}
	for (uint32_t i = 0; i < 512; i++)
		out[i] = 0;
	if (!n) { // one old-style partition over the whole disk, so that no tool takes it for free
		out[448] = 2;
		out[450] = 0xee;
		out[451] = out[452] = out[453] = 0xff;
		le(out + 454, 1, 4);
		le(out + 458, last, 4);
		out[510] = 0x55;
		out[511] = 0xaa;
		return;
	}
	for (int i = 0; i < 8; i++)
		out[i] = (uint8_t)"EFI PART"[i];
	le(out + 8, 0x10000, 4); // revision 1.0
	le(out + 12, 92, 4);     // this header's length
	le(out + 24, n, 8);
	le(out + 32, n == 1 ? last : 1, 8);
	le(out + 40, ENTRIES + 2, 8);
	le(out + 48, last - ENTRIES - 1, 8);
	copy(out + 56, disk);
	le(out + 72, n == 1 ? 2 : last - ENTRIES, 8);
	le(out + 80, 128, 4);
	le(out + 84, 128, 4);
	le(out + 88, ~sum, 4);
	le(out + 16, ~crc(~0u, out, 92), 4);
}
