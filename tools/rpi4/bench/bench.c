// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

// The bench program, for a Pi 4 or 400: it runs in place of ASPIS, to learn a device before its driver is
// written and to get the board ready. Nothing that ships uses it.
//
// It prints a line a second on the serial port (GPIO 14/15, PL011, 115200) and on the USB-C port, and blinks
// GPIO 42 (a Pi 400's power light, a Pi 4's green one). It runs under Trusted Firmware-A, and tries what
// ASPIS needs of it: prints the device tree's psci node, starts a second core, and resets the board. What
// the keys do is in its first line. The MMU is off throughout, so the two cores see each other's writes
// without cache maintenance.
#include "bench.h"

#define GPIO 0xfe200000u
#define UART 0xfe201000u

void put(char c) {
	while (REG(UART + 0x18) & (1 << 5)) // FR.TXFF
		usb_poll();
	REG(UART) = (uint32_t)c;
	usb_put(c);
}

void puts_(const char *s) {
	for (; *s; s++) {
		if (*s == '\n')
			put('\r');
		put(*s);
	}
}

void hex(uint64_t v) {
	for (int i = 60; i >= 0; i -= 4)
		if (v >> i || i == 0)
			put("0123456789abcdef"[(v >> i) & 15]);
}

static void function(int pin, uint32_t alt) {
	uint32_t r = GPIO + 4 * (uint32_t)(pin / 10), s = 3 * (uint32_t)(pin % 10);
	REG(r) = (REG(r) & ~(7u << s)) | alt << s;
}

// A PSCI call: Trusted Firmware-A answers it at EL3.
static int64_t psci(uint32_t function, uint64_t a, uint64_t b, uint64_t c) {
	register uint64_t x0 __asm__("x0") = function;
	register uint64_t x1 __asm__("x1") = a;
	register uint64_t x2 __asm__("x2") = b;
	register uint64_t x3 __asm__("x3") = c;
	__asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
		:: "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16",
		"x17", "cc", "memory");
	return (int64_t)x0;
}

static void drain(void) {
	while (REG(UART + 0x18) & (1 << 3)) // FR.BUSY
		;
}

static uint32_t sd_wanted; // the key

// The power management's reset status, whose bits 0, 2, 4, 6, 8 and 10 tell the bootloader a partition. 62 is
// none: our bootloader's settings (README.md beside this folder) then start over USB, though a card is there that boots.
// They stay over a reset, so what starts has to clear them.
#define RSTS REG(0xfe100020)
#define RSTS_PARTITION 0x555u
#define RSTS_USB 62u
#define PM_PASSWORD 0x5a000000u

static void next_partition(uint32_t n) {
	uint32_t bits = 0;
	for (uint32_t i = 0; i < 6; i++)
		bits |= (n >> i & 1) << 2 * i;
	RSTS = PM_PASSWORD | (RSTS & 0xffffffu & ~RSTS_PARTITION) | bits;
}

// Serves a key: r resets, u too, but to wait on USB, a digit to start from that partition, and t with the
// firmware's flag that has the bootloader try the other system once. s asks for a look at the SD card, E for its erasure, P for
// its partition, W for the system that came with bench, and N for the other system as the normal one; all is
// echoed.
static void typed(uint32_t c) {
	puts_("typed 0x");
	hex(c);
	if (c == 'r' || c == 'u' || c == 't' || (c >= '1' && c <= '9')) {
		next_partition(c == 'u' ? RSTS_USB : c <= '9' ? c - '0' : 0);
		if (c == 't') { // SET_REBOOT_FLAGS, bit 0, as Linux does for "tryboot", and NOTIFY_REBOOT
			puts_(" flag 0x");
			hex(firmware(0x00038064, 1, 0));
			puts_(", told 0x");
			hex(firmware(0x00030048, 0, 0));
		}
		puts_(": SYSTEM_RESET\n");
		drain();
		usb_stop();
		psci(0x84000009, 0, 0, 0);
		puts_("SYSTEM_RESET came back");
	}
	if (c == 's' || c == 'E' || c == 'P' || c == 'W' || c == 'N')
		sd_wanted = c;
	puts_("\n");
}

// Waits, and serves what is typed on either port.
static void wait_ms(uint64_t ms) {
	uint64_t f, t, now;
	__asm__ volatile("mrs %0, cntfrq_el0; isb; mrs %1, cntpct_el0" : "=r"(f), "=r"(t));
	do {
		int key = usb_key();
		if (key >= 0)
			typed((uint32_t)key);
		if (!(REG(UART + 0x18) & (1 << 4))) // FR.RXFE
			typed(REG(UART) & 0xff);
		__asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(now));
	} while (now - t < f / 1000 * ms);
}

static uint32_t be32(uint64_t at) {
	uint32_t v = 0;
	for (int i = 0; i < 4; i++)
		v = v << 8 | *(const volatile uint8_t *)(at + (uint64_t)i);
	return v;
}

static int same(const char *a, const char *b) {
	while (*a && *a == *b)
		a++, b++;
	return *a == *b;
}

// Prints the properties of the node `name` in the device tree at `dtb`, which is `level` below the root: text as
// text, anything else as hex words.
static void show_node(uint64_t dtb, const char *name, int level) {
	if (be32(dtb) != 0xd00dfeed) {
		puts_("no device tree\n");
		return;
	}
	uint64_t at = dtb + be32(dtb + 8), end = at + be32(dtb + 36), strings = dtb + be32(dtb + 12);
	int depth = 0, in = 0, found = 0;
	while (at < end) {
		uint32_t token = be32(at);
		at += 4;
		if (token == 1) { // FDT_BEGIN_NODE
			const char *node = (const char *)at;
			if (++depth == level + 1 && same(node, name)) {
				in = found = 1;
				puts_("/");
				puts_(name);
				puts_("\n");
			}
			while (*(const volatile char *)at++)
				;
			at = (at + 3) & ~3ull;
		} else if (token == 2) { // FDT_END_NODE
			if (--depth == level)
				in = 0;
		} else if (token == 3) { // FDT_PROP
			uint32_t len = be32(at);
			const char *value = (const char *)at + 8;
			if (in && depth == level + 1) {
				puts_("  ");
				puts_((const char *)strings + be32(at + 4));
				puts_(" =");
				int text = len && !value[len - 1] && value[0];
				for (uint32_t i = 0; i < len; i++)
					text &= !value[i] || (value[i] >= ' ' && value[i] < 0x7f);
				if (text)
					for (uint32_t i = 0; i < len; i++) {
						if (!i || !value[i - 1])
							put(' ');
						if (value[i])
							put(value[i]);
					}
				else
					for (uint32_t i = 0; i + 4 <= len; i += 4) {
						puts_(" 0x");
						hex(be32((uint64_t)value + i));
					}
				puts_("\n");
			}
			at += 8 + ((len + 3) & ~3u);
		} else if (token != 4) { // FDT_NOP; else FDT_END, or a tree we can't read
			break;
		}
	}
	if (!found) {
		puts_("no node /");
		puts_(name);
		puts_("\n");
	}
}

// What the second core says of itself: 1, its EL and its number.
static volatile uint64_t second_up, second_el, second_mpidr;
// Hidden, so that their addresses are taken from where the program runs, not from where it was linked.
extern char second_core[] __attribute__((visibility("hidden")));
extern char second_stack_top[] __attribute__((visibility("hidden")));

void second(void) {
	uint64_t el, mpidr;
	__asm__ volatile("mrs %0, CurrentEL; mrs %1, mpidr_el1" : "=r"(el), "=r"(mpidr));
	second_el = el >> 2 & 3;
	second_mpidr = mpidr;
	__asm__ volatile("dmb sy");
	second_up = 1;
}

static void start_second(void) {
	puts_("PSCI_VERSION 0x");
	hex((uint64_t)psci(0x84000000, 0, 0, 0));
	puts_("\nCPU_ON core 1: ");
	int32_t r = (int32_t)psci(0xc4000003, 1, (uint64_t)second_core, (uint64_t)second_stack_top);
	if (r) {
		puts_("refused, -0x");
		hex((uint64_t)-(int64_t)r);
		puts_("\n");
		return;
	}
	for (int i = 0; i < 1000 && !second_up; i++)
		wait_ms(1);
	if (!second_up) {
		puts_("accepted, but nothing heard from it in a second\n");
		return;
	}
	__asm__ volatile("dmb sy");
	puts_("it runs, at EL");
	hex(second_el);
	puts_(", MPIDR 0x");
	hex(second_mpidr);
	puts_("\n");
}

void bench(uint64_t dtb) {
	uint64_t el, here;
	__asm__ volatile("mrs %0, CurrentEL; adr %1, _start" : "=r"(el), "=r"(here));
	drain();                                    // Trusted Firmware-A's last words
	REG(UART + 0x30) = 0;                       // CR: off
	function(14, 4);                            // ALT0: PL011
	function(15, 4);
	function(42, 1);                            // output
	REG(UART + 0x24) = 26;                      // 48 MHz / (16 * 115200)
	REG(UART + 0x28) = 3;
	REG(UART + 0x2c) = 3 << 5 | 1 << 4;         // LCRH: 8n1, FIFOs
	REG(UART + 0x30) = 1 << 9 | 1 << 8 | 1;     // CR: receive, transmit, on
	puts_("aspis-pi bench: type r to reset, u to do so and wait on USB, 1 to 9 to start from that partition, t to try the "
		"other system once, s to look at the SD card, E to erase it, "
		"P to give a blank one ASPIS's partition, W to write the system that came with this, N to make the other system the normal one\n");
	puts_("reset status 0x");
	hex(RSTS);
	puts_("\n");
	next_partition(0); // so that whatever goes wrong now is followed by a start as usual
	show_node(dtb, "psci", 1);
	show_node(dtb, "bootloader", 2);
	start_second();
	usb_start();
	for (uint64_t n = 0;; n++) {
		puts_("aspis-pi bench ");
		hex(n);
		puts_(": EL");
		put((char)('0' + (el >> 2 & 3)));
		puts_(", loaded at 0x");
		hex(here);
		puts_(", device tree at 0x");
		hex(dtb);
		puts_("\n");
		REG(GPIO + (n & 1 ? 0x20 : 0x2c)) = 1 << 10; // GPSET1, GPCLR1
		wait_ms(1000);
		if (sd_wanted == 's')
			sd_probe();
		if (sd_wanted == 'E')
			sd_erase();
		if (sd_wanted == 'P')
			sd_partition();
		if (sd_wanted == 'W')
			sd_install();
		if (sd_wanted == 'N')
			sd_swap();
		sd_wanted = 0;
	}
}
