// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

// Looks at the SD card and its controller, EMMC2 of the BCM2711: what the controller says of itself,
// which card there is, what is on it, and how fast the processor can read it by copying each word
// itself, as ASPIS's driver is to (no DMA). That only reads: command() refuses every command that isn't
// on its list. Three may write: sd_erase(), and nothing but zeros, over the two ends of the card;
// sd_partition(), and nothing but a partition table, on a card whose two ends are zeros; and sd_install(),
// and nothing but what came with bench, into the area for the bootloader of a card that has one, and a
// partition table that leaves the store where it is.
//
// The controller is an "SD Host Controller" 3.0 (SD Association, Part A2), the card is started as the
// Physical Layer Specification says (Part 1, 4.2.3). What is this chip's own, from Raspberry Pi's
// Linux (sdhci-iproc.c): registers take 32-bit accesses alone, two writes to one register need a few
// card clocks between them, and a card clock under 200 kHz can hang the controller. No code is from there.
#include "bench.h"

#define SD 0xfe340000u
#define BLOCKS 0x04   // the block count, and the block size
#define ARGUMENT 0x08
#define COMMAND 0x0c  // the command, and the transfer mode
#define RESPONSE 0x10
#define DATA 0x20
#define PRESENT 0x24
#define CONTROL 0x28  // power, bus width and speed
#define CLOCK 0x2c    // resets, the data timeout and the clock
#define STATUS 0x30
#define STATUS_ON 0x34
#define INTERRUPT_ON 0x38

// STATUS
#define COMMAND_DONE 1u
#define TRANSFER_DONE 2u
#define WRITE_READY (1u << 4)
#define READ_READY (1u << 5)
#define FAILED 0xffff8000u
#define NO_ANSWER (1u << 16)

// Kinds of answer, as the command register has them.
#define R0 0x00u
#define R1 0x1au // also R6 and R7
#define R1B 0x1bu
#define R2 0x09u
#define R3 0x02u
#define DATA_TOO 0x20u

// Transfer modes: from the card; and many blocks, counted, with a stop command by the controller. The
// last is the same to the card.
#define ONE 0x10u
#define MANY 0x36u
#define MANY_OUT 0x26u

// What sd_erase() writes over, in sectors: the first 64 MiB, and the last one, where a second partition
// table may be.
#define FRONT 131072u
#define BACK 2048u

// The interrupt controller: whether it looks at devices at all, which Trusted Firmware-A leaves off for
// all but its own interrupts, and which are pending, 32 a word. The device tree says that the card
// controller has SPI 126, which is interrupt 158.
#define GIC_ON REG(0xff841000u)
#define GIC_PENDING(word) REG(0xff841200u + 4 * (word))
#define GIC_WORDS 8

static uint64_t per_ms; // of the counter
static uint64_t gap;    // after a write, in counts: four card clocks
static uint32_t rca;    // the card's address, in the upper half
static uint32_t card;   // how many sectors it has, or 0
static int erasing;     // whether zeros may be written
static int partitioning; // whether a partition table may be written
static int installing;   // whether the boot area and the partition table may be written
static uint32_t failure; // STATUS of the last command that failed
static int watch_interrupt;
static uint32_t pending[GIC_WORDS]; // at the end of the command that is watched
static uint32_t buffer[128];

static uint64_t now(void) {
	uint64_t t;
	__asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(t));
	return t;
}

static void spin(uint64_t counts) {
	for (uint64_t t = now(); now() - t < counts;)
		;
}

static uint32_t get(uint32_t at) {
	return REG(SD + at);
}

static void set(uint32_t at, uint32_t v) {
	REG(SD + at) = v;
	spin(gap);
}

static void number(uint64_t v) {
	char digits[20];
	int n = 0;
	do
		digits[n++] = (char)('0' + v % 10);
	while (v /= 10);
	while (n)
		put(digits[--n]);
}

static void say(const char *what, uint64_t v) {
	puts_("  ");
	puts_(what);
	puts_(" 0x");
	hex(v);
	puts_("\n");
}

// Waits for `bits` of a register to be all clear or all set. 0 if that takes longer than `ms`.
static int until(uint32_t at, uint32_t bits, uint32_t want, uint64_t ms) {
	for (uint64_t t = now(); (get(at) & bits) != want;)
		if (now() - t > ms * per_ms)
			return 0;
	return 1;
}

// Waits for `bit` of STATUS and clears it. 0 if the controller reports a failure, or nothing in time.
static int event(uint32_t bit, uint64_t ms) {
	uint64_t t = now();
	for (;;) {
		uint32_t s = get(STATUS);
		if (s & FAILED || now() - t > ms * per_ms) {
			failure = s;
			return 0;
		}
		if (s & bit) {
			if (watch_interrupt) {
				spin(per_ms);
				for (uint32_t i = 0; i < GIC_WORDS; i++)
					pending[i] = GIC_PENDING(i);
			}
			set(STATUS, bit);
			return 1;
		}
	}
}

// After a failure: the controller's command and data parts start anew.
static void recover(void) {
	set(CLOCK, get(CLOCK) | 3u << 25);
	if (!until(CLOCK, 3u << 25, 0, 100))
		puts_("  the controller's command and data parts don't come back from a reset\n");
	set(STATUS, ~0u);
}

// Only these, but for writing many blocks while erasing or installing and one while partitioning: nothing else can
// change what the card holds. 6 is two commands: after 55 it sets the bus width, and by itself the speed,
// both until the card loses power.
static int harmless(uint32_t index) {
	return index == 0 || index == 2 || index == 3 || index == 6 || index == 7 || index == 8 ||
		index == 9 || index == 13 || index == 17 || index == 18 || index == 41 || index == 51 ||
		index == 55 || (index == 25 && (erasing || installing)) || (index == 24 && partitioning);
}

// Sends a command, and waits for its answer. For one with data, `count` blocks of `size` octets.
static int command(uint32_t index, uint32_t argument, uint32_t kind, uint32_t mode, uint32_t count,
	uint32_t size) {
	if (!harmless(index)) {
		puts_("  refused: a command that isn't on the list\n");
		return 0;
	}
	failure = 0;
	if (!until(PRESENT, 3, 0, 1000)) {
		puts_("  the controller is still busy\n");
		recover();
		return 0;
	}
	set(STATUS, ~0u);
	if (kind & DATA_TOO)
		set(BLOCKS, count << 16 | size);
	set(ARGUMENT, argument);
	set(COMMAND, index << 24 | kind << 16 | mode);
	if (event(COMMAND_DONE, 1000))
		return 1;
	recover();
	return 0;
}

static int application(uint32_t index, uint32_t argument, uint32_t kind, uint32_t mode,
	uint32_t count, uint32_t size) {
	return command(55, rca, R1, 0, 0, 0) && command(index, argument, kind, mode, count, size);
}

static int wrong(const char *what) {
	puts_("  ");
	puts_(what);
	puts_(failure & NO_ANSWER ? ": no answer" : ": failed");
	puts_(", STATUS 0x");
	hex(failure);
	puts_(", PRESENT 0x");
	hex(get(PRESENT));
	puts_("\n");
	return 0;
}

// Takes `count` blocks of `size` octets after a command that reads. The last one stays in `buffer`.
// `copying` gets the time spent on the words alone, `sum` a checksum of them all.
static int take(uint32_t count, uint32_t size, uint64_t *copying, uint64_t *sum) {
	while (count--) {
		if (!event(READ_READY, 1000)) {
			recover();
			return 0;
		}
		uint64_t t = now(), s = *sum;
		for (uint32_t i = 0; i < size / 4; i++) {
			uint32_t word = get(DATA);
			buffer[i] = word;
			s = (s ^ word) * 0x100000001b3ull;
		}
		*sum = s;
		*copying += now() - t;
	}
	if (event(TRANSFER_DONE, 1000))
		return 1;
	recover();
	return 0;
}

static int sectors(uint32_t first, uint32_t count, uint64_t *copying, uint64_t *sum) {
	if (count == 1 ? !command(17, first, R1 | DATA_TOO, ONE, 1, 512)
		       : !command(18, first, R1 | DATA_TOO, MANY, count, 512))
		return 0;
	return take(count, 512, copying, sum);
}

// The card's clock: at most `hz`. `base` is the controller's own.
static int clock(uint32_t base, uint32_t hz) {
	uint32_t n = (base + 2 * hz - 1) / (2 * hz); // it divides by 2n
	uint32_t rest = 0xeu << 16;                  // the longest data timeout
	set(CLOCK, rest);
	uint32_t v = rest | (n & 0xff) << 8 | (n >> 8 & 3) << 6 | 1;
	set(CLOCK, v);
	if (!until(CLOCK, 2, 2, 100)) {
		puts_("  the clock doesn't get stable\n");
		return 0;
	}
	gap = 4 * per_ms * 1000 / (base / (2 * n)) + 1;
	set(CLOCK, v | 4);
	puts_("  card clock ");
	number(base / (2 * n) / 1000);
	puts_(" kHz\n");
	return 1;
}

static uint8_t octet(uint32_t at) {
	return (uint8_t)(buffer[at / 4] >> 8 * (at % 4));
}

static uint32_t le32(uint32_t at) {
	return (uint32_t)octet(at) | (uint32_t)octet(at + 1) << 8 | (uint32_t)octet(at + 2) << 16 |
		(uint32_t)octet(at + 3) << 24;
}

static void text(uint32_t at, uint32_t len) {
	for (uint32_t i = 0; i < len; i++)
		put(octet(at + i) >= ' ' && octet(at + i) < 0x7f ? (char)octet(at + i) : '.');
}

// What is on the card, as far as its first two sectors say.
static int contents(void) {
	uint64_t copying = 0, sum = 0;
	if (!sectors(0, 1, &copying, &sum))
		return wrong("sector 0");
	puts_("  sector 0: ");
	if (octet(510) != 0x55 || octet(511) != 0xaa) {
		puts_("no partition table, octets ");
		for (uint32_t i = 0; i < 16; i++) {
			hex(octet(i));
			put(' ');
		}
		puts_("\n");
	} else {
		puts_("name \"");
		text(3, 8);
		puts_("\"\n");
		for (uint32_t p = 446; p < 510; p += 16)
			if (octet(p + 4)) {
				puts_("    partition of type 0x");
				hex(octet(p + 4));
				puts_(", from sector ");
				number(le32(p + 8));
				puts_(", ");
				number(le32(p + 12) / 2048);
				puts_(" MiB\n");
			}
	}
	if (!sectors(1, 1, &copying, &sum))
		return wrong("sector 1");
	puts_("  sector 1: \"");
	text(0, 8);
	puts_("\"\n");
	return 1;
}

// Reads `total` sectors from `first` in requests of `each`, and says how long it took.
static int timed(uint32_t first, uint32_t total, uint32_t each, uint64_t *sum) {
	uint64_t copying = 0, t = now();
	*sum = 0xcbf29ce484222325ull;
	for (uint32_t n = 0; n < total; n += each)
		if (!sectors(first + n, each, &copying, sum))
			return wrong("a timed read");
	t = now() - t;
	uint64_t requests = total / each;
	puts_("  ");
	number(requests);
	puts_(" reads of ");
	number(each / 2);
	puts_(" KiB: ");
	number(t * 1000 / per_ms / requests);
	puts_(" us each, ");
	number(copying * 1000 / per_ms / requests);
	puts_(" us of it copying; ");
	number((uint64_t)total * 512 * per_ms / t); // octets a millisecond
	puts_(" kB/s\n");
	return 1;
}

static int speeds(uint32_t first) {
	uint64_t a, b, c;
	// The same 2 MiB each time, so the checksums must agree.
	if (!timed(first, 4096, 8, &a) || !timed(first, 4096, 512, &b) || !timed(first, 4096, 512, &c))
		return 0;
	puts_(a == b && b == c ? "  the same data each time\n" : "  THE DATA DIFFERS\n");
	return 1;
}

static int fast(uint32_t base) {
	uint64_t copying = 0, sum = 0;
	// Function 1 of group 1 is the high speed: first the question, then the switch.
	if (!command(6, 0x00fffff1, R1 | DATA_TOO, ONE, 1, 64) || !take(1, 64, &copying, &sum))
		return wrong("the question for high speed");
	if (!(octet(13) & 2)) {
		puts_("  the card has no high speed\n");
		return 1;
	}
	if (!command(6, 0x80fffff1, R1 | DATA_TOO, ONE, 1, 64) || !take(1, 64, &copying, &sum))
		return wrong("the switch to high speed");
	if ((octet(16) & 15) != 1) {
		puts_("  the card didn't take high speed\n");
		return 1;
	}
	set(CONTROL, get(CONTROL) | 4);
	return clock(base, 50000000) && speeds(1u << 20);
}

// Which interrupts are pending while the controller says that a command has ended, and weren't before
// or aren't after.
static int interrupt(void) {
	uint32_t before[GIC_WORDS], was = GIC_ON;
	GIC_ON = was | 1; // no core takes any: this program has them masked, and none is enabled
	for (uint32_t i = 0; i < GIC_WORDS; i++)
		before[i] = GIC_PENDING(i);
	set(INTERRUPT_ON, COMMAND_DONE);
	say("interrupts on", get(INTERRUPT_ON));
	watch_interrupt = 1;
	int asked = command(13, rca, R1, 0, 0, 0);
	watch_interrupt = 0;
	if (!asked) {
		GIC_ON = was;
		return wrong("its state");
	}
	say("state", get(RESPONSE));
	puts_("  interrupts pending at a command's end alone, 158 by the device tree:");
	for (uint32_t i = 0; i < 32 * GIC_WORDS; i++) {
		uint32_t bit = 1u << i % 32;
		if (pending[i / 32] & ~(before[i / 32] & GIC_PENDING(i / 32)) & bit) {
			put(' ');
			number(i);
		}
	}
	puts_("\n");
	set(INTERRUPT_ON, 0);
	GIC_ON = was;
	return 1;
}

static int probe(void) {
	__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(per_ms));
	per_ms /= 1000;
	gap = per_ms / 50; // 20 us, four clocks of 200 kHz
	rca = card = 0;
	puts_("the controller, as the firmware left it:\n");
	uint32_t can = get(0x40);
	say("version     ", get(0xfc) >> 16);
	say("capabilities", (uint64_t)get(0x44) << 32 | can);
	say("PRESENT     ", get(PRESENT));
	say("CONTROL     ", get(CONTROL));
	say("CLOCK       ", get(CLOCK));
	say("CONTROL2    ", get(0x3c));

	// It says 100 MHz, and the time of long reads agrees. The bootloader's log says 200.
	uint32_t base = (can >> 8 & 0xff) * 1000000;
	if (!base) {
		puts_("  it doesn't say its clock\n");
		return 0;
	}

	set(CLOCK, 1u << 24);
	if (!until(CLOCK, 1u << 24, 0, 100)) {
		puts_("  it doesn't come back from a reset\n");
		return 0;
	}
	say("reset; PRESENT", get(PRESENT));
	set(CONTROL, 0xf00); // 3.3 V, on
	spin(10 * per_ms);
	set(STATUS_ON, ~0u);
	set(INTERRUPT_ON, 0);
	if (!clock(base, 400000))
		return 0;
	spin(2 * per_ms); // 74 card clocks at least

	puts_("the card:\n");
	if (!command(0, 0, R0, 0, 0, 0))
		return wrong("the reset");
	int second = command(8, 0x1aa, R1, 0, 0, 0);
	if (second && (get(RESPONSE) & 0xfff) != 0x1aa) {
		say("it answers the voltage check with", get(RESPONSE));
		return 0;
	}
	if (!second && !(failure & NO_ANSWER))
		return wrong("the voltage check");
	uint32_t ocr;
	uint64_t t = now();
	do {
		if (now() - t > 1500 * per_ms) {
			puts_("  it doesn't get ready\n");
			return 0;
		}
		// 3.2 to 3.4 V and more, high capacity, full power. No 1.8 V.
		if (!application(41, second ? 0x50ff8000 : 0x00ff8000, R3, 0, 0, 0))
			return wrong("no card, or none that starts");
		ocr = get(RESPONSE);
	} while (!(ocr >> 31));
	puts_("  ready after ");
	number((now() - t) / per_ms);
	puts_(" ms, OCR 0x");
	hex(ocr);
	puts_("\n");

	if (!command(2, 0, R2, 0, 0, 0))
		return wrong("its identity");
	// The answer lies 8 bits lower than the specification numbers it.
	uint32_t id[4];
	for (uint32_t i = 0; i < 4; i++)
		id[i] = get(RESPONSE + 4 * i);
	puts_("  maker 0x");
	hex(id[3] >> 16 & 0xff);
	puts_(", name \"");
	put((char)(id[2] >> 24));
	put((char)(id[2] >> 16));
	put((char)(id[2] >> 8));
	put((char)id[2]);
	put((char)(id[1] >> 24));
	puts_("\"\n");

	if (!command(3, 0, R1, 0, 0, 0))
		return wrong("its address");
	rca = get(RESPONSE) & 0xffff0000;
	if (!command(9, rca, R2, 0, 0, 0))
		return wrong("its size");
	uint32_t c1 = get(RESPONSE + 4), c3 = get(RESPONSE + 12);
	if ((c3 >> 22 & 3) != 1 || !(ocr >> 30 & 1)) {
		puts_("  an old card, of less than 4 GB: this program knows only newer ones\n");
		return 0;
	}
	card = ((c1 >> 8 & 0x3fffff) + 1) * 1024;
	puts_("  ");
	number(card);
	puts_(" sectors of 512 octets\n");

	if (!command(7, rca, R1B, 0, 0, 0) || !until(PRESENT, 3, 0, 1000))
		return wrong("its selection");
	uint64_t copying = 0, sum = 0;
	if (!application(51, 0, R1 | DATA_TOO, ONE, 1, 8) || !take(1, 8, &copying, &sum))
		return wrong("its configuration");
	puts_("  configuration 0x");
	for (uint32_t i = 0; i < 8; i++) {
		put("0123456789abcdef"[octet(i) >> 4]);
		put("0123456789abcdef"[octet(i) & 15]);
	}
	puts_("\n");
	if (!application(6, 2, R1, 0, 0, 0))
		return wrong("a bus of 4 bits");
	set(CONTROL, get(CONTROL) | 2);

	return interrupt() && clock(base, 25000000) && contents() && speeds(1u << 20) && fast(base);
}

void sd_probe(void) {
	puts_(probe() ? "sd probe: done\n" : "sd probe: stopped\n");
}

// Whether the card has finished what it was given to write, and found no error in it.
static int finished(void) {
	for (uint64_t t = now(); now() - t < 1000 * per_ms;) {
		if (!command(13, rca, R1, 0, 0, 0))
			return 0;
		uint32_t s = get(RESPONSE);
		if (s & 0xfdf90008) { // its error bits
			say("the card reports an error, state", s);
			return 0;
		}
		if ((s >> 9 & 15) == 4 && s >> 8 & 1)
			return 1;
	}
	return 0;
}

// Writes `count` sectors of zeros, and waits until the card has them.
static int zeros(uint32_t first, uint32_t count) {
	if (first + count > FRONT && first < card - BACK) {
		puts_("  refused: a place that isn't to be erased\n");
		return 0;
	}
	if (!command(25, first, R1 | DATA_TOO, MANY_OUT, count, 512))
		return 0;
	while (count--) {
		if (!event(WRITE_READY, 1000)) {
			recover();
			return 0;
		}
		for (uint32_t i = 0; i < 128; i++)
			REG(SD + DATA) = 0;
	}
	if (!event(TRANSFER_DONE, 1000)) {
		recover();
		return 0;
	}
	return finished();
}

// Writes zeros over `total` sectors in requests of `each`, and says how long that took, and the longest.
static int blank(uint32_t first, uint32_t total, uint32_t each) {
	uint64_t t = now(), longest = 0;
	for (uint32_t n = 0; n < total; n += each) {
		uint64_t one = now();
		if (!zeros(first + n, each))
			return wrong("a write");
		one = now() - one;
		longest = one > longest ? one : longest;
	}
	t = now() - t;
	puts_("  ");
	number(total / each);
	puts_(" writes of ");
	number(each / 2);
	puts_(" KiB: ");
	number(t * 1000 / per_ms / (total / each));
	puts_(" us each, the longest ");
	number(longest * 1000 / per_ms);
	puts_("; ");
	number((uint64_t)total * 512 * per_ms / t);
	puts_(" kB/s\n");
	return 1;
}

// Whether `total` sectors read as zeros.
static int is_blank(uint32_t first, uint32_t total) {
	for (uint32_t n = 0; n < total; n += 512) {
		uint32_t any = 0;
		if (!command(18, first + n, R1 | DATA_TOO, MANY, 512, 512))
			return wrong("a read");
		for (uint32_t block = 0; block < 512; block++) {
			if (!event(READ_READY, 1000)) {
				recover();
				return wrong("a read");
			}
			for (uint32_t i = 0; i < 128; i++)
				any |= get(DATA);
		}
		if (!event(TRANSFER_DONE, 1000)) {
			recover();
			return wrong("a read");
		}
		if (any) {
			puts_("  NOT ZERO, in the 256 KiB from sector ");
			number(first + n);
			puts_("\n");
			return 0;
		}
	}
	return 1;
}

static int erase(void) {
	if (!probe())
		return 0;
	if (card < 2 * (FRONT + BACK)) {
		puts_("  the card is too small\n");
		return 0;
	}
	puts_("erasing its two ends:\n");
	erasing = 1;
	int done = blank(0, FRONT, 512) && blank(card - BACK, BACK, 512) && blank(0, 4096, 8);
	erasing = 0;
	if (!done || !is_blank(0, FRONT) || !is_blank(card - BACK, BACK))
		return 0;
	puts_("  all of it reads as zeros\n");
	return 1;
}

void sd_erase(void) {
	puts_(erase() ? "sd erase: done\n" : "sd erase: stopped\n");
}

// Writes sector `n` of the partition table, waits until the card has it, and reads it back.
static int table_sector(uint32_t n) {
	static uint32_t sector[128]; // words, as the controller takes them
	uint64_t copying = 0, sum = 0;
	gpt_sector(card, n, (uint8_t *)sector);
	if (!command(24, n, R1 | DATA_TOO, 0, 1, 512))
		return 0;
	if (!event(WRITE_READY, 1000)) {
		recover();
		return 0;
	}
	for (uint32_t i = 0; i < 128; i++)
		REG(SD + DATA) = sector[i];
	if (!event(TRANSFER_DONE, 1000)) {
		recover();
		return 0;
	}
	if (!finished() || !command(17, n, R1 | DATA_TOO, ONE, 1, 512) || !take(1, 512, &copying, &sum))
		return 0;
	for (uint32_t i = 0; i < 128; i++)
		if (buffer[i] != sector[i]) {
			puts_("  a sector doesn't read back as written\n");
			return 0;
		}
	return 1;
}

static int partition(void) {
	if (!probe())
		return 0;
	if (!gpt_has(card, 0)) {
		puts_("  the card is too small\n");
		return 0;
	}
	puts_("looking whether its two ends are blank:\n");
	if (!is_blank(0, FRONT) || !is_blank(card - BACK, BACK)) {
		puts_("  it isn't a blank card, so nothing is written: E erases it\n");
		return 0;
	}
	puts_("writing the partition table:\n");
	partitioning = 1;
	uint32_t written = 0;
	int done = 1;
	// The end first: until sector 0 is there, nobody takes the card for a partitioned one.
	for (uint32_t n = card - 1; done && n >= card - BACK; n--)
		if (gpt_has(card, n))
			done = table_sector(n), written++;
	for (uint32_t n = BACK; done && n--;)
		if (gpt_has(card, n))
			done = table_sector(n), written++;
	partitioning = 0;
	if (!done)
		return wrong("a write");
	puts_("  ");
	number(written);
	puts_(" sectors written, and they read back so\n");
	return 1;
}

void sd_partition(void) {
	puts_(partition() ? "sd partition: done\n" : "sd partition: stopped\n");
}

// What tools/card.py puts into bench's boot.img, and the firmware then into RAM: a sector with the name below, the
// count of the pieces, and for each its first sector on the card and how many; then the pieces. A piece at sector 0
// is a system, for whichever of the two partitions isn't the normal one.
#define SYSTEM 0x8000000u
#define PIECES 32u
#define SYSTEM_MOST (160u << 11) // sectors: a boot.img has 180 MB at most
// The boot area, in which the bootloader's partitions are, as tools/card.py lays it out. The store is behind it.
#define BOOT_FIRST 2048u
#define BOOT_LAST (BOOT_FIRST + (512u << 11) - 1)
#define TABLE 33u // sectors of a partition table with its entries, at each end of the card
#define STORE_ENTRY 128u // in the first sector of the entries: the second one

// The two systems' partitions, and autoboot.txt, which says which one is the normal one: 2 or 3, as the bootloader
// counts them. It is one sector, and has this text at first, then the number, more text, and the other number.
#define SYSTEM_A (65u << 11)
#define SYSTEM_B (289u << 11)
#define SYSTEM_SECTORS (224u << 11)
#define CHOICE 4099u
#define CHOICE_NORMAL 35u
#define CHOICE_OTHER 62u

static const volatile uint32_t *const system = (const volatile uint32_t *)(uintptr_t)SYSTEM;

// Whether a piece is one of the two copies of the partition table, whole.
static int is_table(uint32_t first, uint32_t count) {
	return count == TABLE && (first == 1 || first == card - TABLE);
}

// Whether the card has ASPIS's store right behind the boot area, as the second entry of its partition table.
// Its first sector of entries is in `buffer` then.
static int has_store(void) {
	static const uint32_t kind[4] = {0xa591b5ed, 0x4b8d951b, 0x6a9231b6, 0xeae48112};
	uint64_t copying = 0, sum = 0;
	if (!sectors(1, 1, &copying, &sum) || le32(0) != 0x20494645 || le32(4) != 0x54524150 || le32(72) != 2) // EFI PART
		return 0;
	if (!sectors(2, 1, &copying, &sum))
		return 0;
	for (uint32_t i = 0; i < 4; i++)
		if (le32(STORE_ENTRY + 4 * i) != kind[i])
			return 0;
	return le32(STORE_ENTRY + 32) == BOOT_LAST + 1 && !le32(STORE_ENTRY + 36);
}

// The number of the normal system, with autoboot.txt in `buffer`, or 0 if that isn't as tools/card.py makes it.
static uint32_t normal(void) {
	static const char text[] = "[all]\ntryboot_a_b=1\nboot_partition=?\n[tryboot]\nboot_partition=?\n";
	uint64_t copying = 0, sum = 0;
	if (!sectors(CHOICE, 1, &copying, &sum))
		return 0;
	for (uint32_t i = 0; i < sizeof(text) - 1; i++)
		if (text[i] != '?' && octet(i) != (uint8_t)text[i])
			return 0;
	uint32_t is = octet(CHOICE_NORMAL) - '0', other = octet(CHOICE_OTHER) - '0';
	return (is == 2 || is == 3) && other == 5 - is ? is : 0;
}

// Whether all pieces may be written: into the boot area, or a table that has the store as the card has it.
static int is_allowed(uint32_t pieces, uint32_t idle) {
	const volatile uint32_t *from = system + 128;
	uint32_t total = 0;
	for (uint32_t p = 0; p < pieces; p++) {
		uint32_t first = system[3 + 2 * p], count = system[4 + 2 * p];
		if (!count || count > SYSTEM_MOST || (total += count) > SYSTEM_MOST)
			return 0;
		if (!first) {
			if (!idle || count > SYSTEM_SECTORS)
				return 0;
		} else if (is_table(first, count)) {
			// At the front the header is first, and at the back the entries are.
			const volatile uint32_t *entries = from + (first == 1 ? 128 : 0);
			for (uint32_t i = STORE_ENTRY / 4; i < STORE_ENTRY / 4 + 32; i++)
				if (entries[i] != buffer[i])
					return 0;
		} else if (first < BOOT_FIRST || first > BOOT_LAST || count > BOOT_LAST - first + 1) {
			return 0;
		}
		from += 128ull * count;
	}
	return 1;
}

// Writes `count` sectors from RAM, and waits until the card has them.
static int install_some(uint32_t first, uint32_t count, const volatile uint32_t *from) {
	if (!command(25, first, R1 | DATA_TOO, MANY_OUT, count, 512))
		return 0;
	while (count--) {
		if (!event(WRITE_READY, 1000)) {
			recover();
			return 0;
		}
		for (uint32_t i = 0; i < 128; i++)
			REG(SD + DATA) = *from++;
	}
	if (!event(TRANSFER_DONE, 1000)) {
		recover();
		return 0;
	}
	return finished();
}

// Whether `count` sectors read back as they are in RAM.
static int is_installed(uint32_t first, uint32_t count, const volatile uint32_t *from) {
	uint32_t other = 0;
	if (!command(18, first, R1 | DATA_TOO, MANY, count, 512))
		return 0;
	while (count--) {
		if (!event(READ_READY, 1000)) {
			recover();
			return 0;
		}
		for (uint32_t i = 0; i < 128; i++)
			other |= get(DATA) ^ *from++;
	}
	if (!event(TRANSFER_DONE, 1000)) {
		recover();
		return 0;
	}
	return !other;
}

// Does one of the two with a piece, 256 KiB at a time.
static int each(int (*does)(uint32_t, uint32_t, const volatile uint32_t *), uint32_t first, uint32_t count,
	const volatile uint32_t *from) {
	while (count) {
		uint32_t some = count < 512 ? count : 512;
		if (!does(first, some, from))
			return 0;
		first += some;
		count -= some;
		from += 128ull * some;
	}
	return 1;
}

static int install(void) {
	uint32_t pieces = system[2];
	if (system[0] != 0x49505341 || system[1] != 0x32524353 || !pieces || pieces > PIECES) { // ASPISCR2
		puts_("  this bench came without a system: tools/card.py makes one that has it\n");
		return 0;
	}
	if (!probe())
		return 0;
	if (card <= BOOT_LAST || !has_store()) {
		puts_("  refused: the card hasn't ASPIS's store behind a boot area; tools/card.py makes such a card\n");
		return 0;
	}
	// `has_store` leaves the table's entries in `buffer`, which `normal` takes for its own sector.
	uint32_t is = normal(), idle = is == 2 ? SYSTEM_B : is == 3 ? SYSTEM_A : 0;
	if (!has_store() || !is_allowed(pieces, idle)) {
		puts_("  refused: it would write outside the boot area, or move the store, or the card has no two systems\n");
		return 0;
	}
	const volatile uint32_t *from = system + 128;
	for (uint32_t p = 0; p < pieces; p++) {
		uint32_t first = system[3 + 2 * p], count = system[4 + 2 * p];
		if (!first) {
			first = idle;
			puts_(is == 2 ? "  b is the idle system\n" : "  a is the idle system\n");
		}
		uint64_t t = now();
		installing = 1;
		int done = each(install_some, first, count, from);
		installing = 0;
		if (!done)
			return wrong("a write");
		if (!each(is_installed, first, count, from)) {
			puts_("  it doesn't read back as written\n");
			return 0;
		}
		puts_("  written at sector ");
		number(first);
		puts_(": ");
		number(count);
		puts_(" sectors, and read back the same, in ");
		number((now() - t) / per_ms);
		puts_(" ms\n");
		from += 128ull * count;
	}
	return 1;
}

// Makes the other system the normal one, with one write.
static int swap(void) {
	if (!probe())
		return 0;
	uint32_t is = card > BOOT_LAST && has_store() ? normal() : 0;
	if (!is) {
		puts_("  refused: the card has no two systems\n");
		return 0;
	}
	static uint32_t sector[128];
	for (uint32_t i = 0; i < 128; i++)
		sector[i] = buffer[i];
	((uint8_t *)sector)[CHOICE_NORMAL] = (uint8_t)('0' + 5 - is);
	((uint8_t *)sector)[CHOICE_OTHER] = (uint8_t)('0' + is);
	installing = 1;
	int done = install_some(CHOICE, 1, sector);
	installing = 0;
	if (!done || !is_installed(CHOICE, 1, sector))
		return wrong("a write");
	puts_(is == 2 ? "  b is the normal system now\n" : "  a is the normal system now\n");
	return 1;
}

void sd_swap(void) {
	puts_(swap() ? "sd swap: done\n" : "sd swap: stopped\n");
}

void sd_install(void) {
	puts_(install() ? "sd install: done\n" : "sd install: stopped\n");
}
