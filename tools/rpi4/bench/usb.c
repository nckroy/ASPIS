// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

// Makes the Pi's USB-C port a serial port of the computer it is plugged into, beside the PL011: what
// bench prints goes to both, and keys come from either.
//
// The controller is Synopsys's DWC2, which has no public manual. Its registers, their bits and the order
// of its start are from TinyUSB (src/portable/synopsys/dwc2, MIT), which runs on this chip: facts alone, and no code. The serial
// port is a "CDC ACM" device (USB CDC 1.2, PSTN 1.2), for which every system has a driver.
//
// The processor copies each word to and from the controller's FIFOs, and the controller's own access to
// memory (DMA) stays off. There are no interrupts: usb_poll() looks, and has to be called every few
// milliseconds. While something else keeps the processor, such as the SD card's test, the port waits.
// It runs at full speed, 12 Mbit/s, though the controller could do 480.
#include "bench.h"

#define USB 0xfe980000u
#define R(at) REG(USB + (at))
#define GOTGCTL 0x000
#define GAHBCFG 0x008 // DMA, and whether it interrupts
#define GUSBCFG 0x00c
#define GRSTCTL 0x010
#define GINTSTS 0x014
#define GINTMSK 0x018
#define GRXSTSP 0x020 // what is next in the receive FIFO; reading takes it out
#define GRXFSIZ 0x024
#define TXFIFO0 0x028
#define GSNPSID 0x040
#define GHWCFG2 0x048
#define TXFIFO(n) (0x100 + 4 * (n)) // from 1
#define DCFG 0x800
#define DCTL 0x804
#define DSTS 0x808
#define DIEPMSK 0x810
#define DOEPMSK 0x814
#define DAINTMSK 0x81c
#define PCGCCTL 0xe00
#define FIFO(n) (0x1000 * ((n) + 1))
// An endpoint's registers: IN is towards the computer, OUT from it.
#define IN(n) (0x900 + 0x20 * (n))
#define OUT(n) (0xb00 + 0x20 * (n))
#define EVENTS 0x08
#define SIZE 0x10

// GINTSTS
#define HOST_MODE 1u
#define RECEIVED (1u << 4)
#define BUS_RESET (1u << 12)
#define SPEED_KNOWN (1u << 13)
// An endpoint's control register
#define ACTIVE (1u << 15)
#define BULK (2u << 18)
#define INTERRUPT (3u << 18)
#define STALL (1u << 21)
#define USES_FIFO(n) ((uint32_t)(n) << 22)
#define CLEAR_NAK (1u << 26)
#define SET_NAK (1u << 27)
#define DATA0 (1u << 28)
#define DISABLE (1u << 30)
#define ENABLE (1u << 31)
// Its events
#define DONE 1u
#define DISABLED 2u
#define NAK_WORKS (1u << 6)
// Its size register
#define ONE_PACKET (1u << 19)
#define SETUPS (3u << 29)

#define PACKET 64u
// Endpoints: 1 has the data, both ways, and 2 would tell of modem lines, which never happens.
#define DATA_EP 1
#define NOTICE_EP 2

static int on;         // the controller runs
static int polling;    // usb_poll() is at work, and what it prints mustn't start it again
static int configured; // the computer has chosen our one configuration
static int open;       // a program there has the port open
static int sending;    // a packet of data is on its way
static int listening;  // the controller may take a packet of keys

static uint32_t setup[2];      // the request
static const uint8_t *reply;   // what is left of the answer to it
static uint32_t reply_left;
static int replying;           // an answer is on its way, after which the computer says that it has it
static int want_line;          // the request's data is to come
static uint8_t answer[PACKET]; // an answer that is made up here
static uint8_t line[7] = {0x00, 0xc2, 0x01, 0x00, 0, 0, 8}; // 115200 8n1, which nothing here heeds

// What was printed and not yet sent. Once it is full the oldest goes, so that a program that opens the
// port sees the last of what was said before.
static uint8_t said[4096];
static uint32_t said_in, said_out;

static uint8_t keys[PACKET];
static uint32_t keys_at, keys_n;

static const uint8_t device[] = {
	18, 1, 0x00, 0x02,       // USB 2.0
	2, 0, 0, PACKET,         // a communications device
	0x09, 0x12, 0x01, 0x00,  // 1209:0001, pid.codes' number for tests at home. Nothing may ship with it.
	0x00, 0x01, 1, 2, 3, 1,  // version 1.0, its three texts, one configuration
};

static const uint8_t configuration[] = {
	9, 2, 67, 0, 2, 1, 0, 0xc0, 0, // 67 octets, two interfaces; what it draws is settled by USB-C, not here
	9, 4, 0, 0, 1, 2, 2, 0, 0,     // interface 0: control, of the kind ACM
	5, 0x24, 0, 0x20, 0x01,        // CDC 1.2
	5, 0x24, 1, 0, 1,              // no call management; the data is on interface 1
	4, 0x24, 2, 0x02,              // it takes the line's settings and state
	5, 0x24, 6, 0, 1,              // interfaces 0 and 1 belong together
	7, 5, 0x80 | NOTICE_EP, 3, 16, 0, 16,
	9, 4, 1, 0, 2, 10, 0, 0, 0,    // interface 1: data
	7, 5, DATA_EP, 2, PACKET, 0, 0,
	7, 5, 0x80 | DATA_EP, 2, PACKET, 0, 0,
};
_Static_assert(sizeof(device) == 18, "the device's description");
_Static_assert(sizeof(configuration) == 67, "the configuration's, whose length is in it too");

static uint64_t now(void) {
	uint64_t t;
	__asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(t));
	return t;
}

static uint64_t ms(uint64_t n) {
	uint64_t f;
	__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
	return f / 1000 * n;
}

// Waits for `bits` of the register at `a` to be `want`. 0 if that takes longer than 100 ms.
static int until(uint32_t a, uint32_t bits, uint32_t want) {
	for (uint64_t t = now(); (REG(a) & bits) != want;)
		if (now() - t > ms(100))
			return 0;
	return 1;
}

static void say(const char *what, uint64_t v) {
	puts_("usb: ");
	puts_(what);
	puts_(" 0x");
	hex(v);
	puts_("\n");
}

// Asks the Pi's firmware something: a "property" with two words, in memory, whose address goes through a
// mailbox. Its answer is the second word, or ~0 if there is none.
uint32_t firmware(uint32_t tag, uint32_t first, uint32_t second) {
	static volatile uint32_t m[8] __attribute__((aligned(16)));
	const uint32_t box = 0xfe00b880u;
	m[0] = sizeof(m);
	m[1] = 0;
	m[2] = tag;
	m[3] = 8;
	m[4] = 0;
	m[5] = first;
	m[6] = second;
	m[7] = 0;
	// Bit 31 full, bit 30 empty. The firmware sees the first GiB of memory from 0xc0000000 on.
	if (!until(box + 0x38, 1u << 31, 0))
		return ~0u;
	__asm__ volatile("dsb sy");
	REG(box + 0x20) = (uint32_t)(uintptr_t)m | 0xc0000000u | 8;
	if (!until(box + 0x18, 1u << 30, 0))
		return ~0u;
	(void)REG(box);
	__asm__ volatile("dsb sy");
	return m[1] == 0x80000000u ? m[6] : ~0u;
}

// The state of the controller's power, or turns it on: USB is device 3. Bit 0 of the answer says on, bit 1 no
// such device.
static uint32_t power(uint32_t tag, uint32_t state) {
	return firmware(tag, 3, state);
}

static int flush(void) {
	R(GRSTCTL) = 1u << 5 | 0x10u << 6; // every transmit FIFO
	if (!until(USB + GRSTCTL, 1u << 5, 0))
		return 0;
	R(GRSTCTL) = 1u << 4; // the receive FIFO
	return until(USB + GRSTCTL, 1u << 4, 0);
}

static void to_fifo(uint32_t ep, const uint8_t *from, uint32_t n) {
	for (uint32_t i = 0; i < n; i += 4) {
		uint32_t w = 0;
		for (uint32_t j = 0; j < 4 && i + j < n; j++)
			w |= (uint32_t)from[i + j] << 8 * j;
		R(FIFO(ep)) = w;
	}
}

// Takes `n` octets out of the receive FIFO, and keeps what `to` has room for.
static uint32_t from_fifo(uint8_t *to, uint32_t room, uint32_t n) {
	uint32_t w = 0;
	for (uint32_t i = 0; i < n; i++) {
		if (i % 4 == 0)
			w = R(FIFO(0));
		if (i < room)
			to[i] = (uint8_t)(w >> 8 * (i % 4));
	}
	return n < room ? n : room;
}

static void send(uint32_t ep, const uint8_t *from, uint32_t n) {
	R(IN(ep) + SIZE) = ONE_PACKET | n;
	R(IN(ep)) |= ENABLE | CLEAR_NAK;
	to_fifo(ep, from, n);
}

static void listen(uint32_t ep) {
	R(OUT(ep) + SIZE) = (ep ? 0 : SETUPS) | ONE_PACKET | PACKET;
	R(OUT(ep)) |= ENABLE | CLEAR_NAK;
}

// The next packet of the answer. None of ours is 64 octets long, which would need an empty one after it.
static void send_reply(void) {
	uint32_t n = reply_left < PACKET ? reply_left : PACKET;
	send(0, reply, n);
	reply += n;
	reply_left -= n;
}

static void answer_with(const uint8_t *from, uint32_t n) {
	uint32_t most = setup[1] >> 16;
	reply = from;
	reply_left = n < most ? n : most;
	replying = 1;
	send_reply();
}

static void accept(void) {
	send(0, answer, 0);
}

static void answer_text(uint32_t which) {
	if (which == 0) { // the languages: American English
		answer[2] = 0x09;
		answer[3] = 0x04;
		answer[0] = 4;
	} else {
		const char *s = which == 1 ? "aspis-pi" : which == 2 ? "bench on a Raspberry Pi" : "aspisbench";
		uint8_t n = 2;
		for (; *s; s++) {
			answer[n++] = (uint8_t)*s;
			answer[n++] = 0;
		}
		answer[0] = n;
	}
	answer[1] = 3;
	answer_with(answer, answer[0]);
}

static void configure(int yes) {
	configured = yes;
	sending = listening = 0;
	keys_at = keys_n = 0;
	R(IN(DATA_EP)) = yes ? PACKET | ACTIVE | BULK | USES_FIFO(DATA_EP) | DATA0 | SET_NAK : SET_NAK;
	R(OUT(DATA_EP)) = yes ? PACKET | ACTIVE | BULK | DATA0 | SET_NAK : SET_NAK;
	R(IN(NOTICE_EP)) = yes ? 16 | ACTIVE | INTERRUPT | USES_FIFO(NOTICE_EP) | DATA0 | SET_NAK : SET_NAK;
	puts_(yes ? "usb: configured\n" : "usb: not configured\n");
}

// Answers the request in `setup`, or refuses it with a stall, which the next request ends.
static void obey(void) {
	uint32_t request = setup[0] & 0xffff, value = setup[0] >> 16, index = setup[1] & 0xffff;
	// A new request ends the last one, whose answer may still wait.
	if (R(IN(0)) & ENABLE) {
		R(IN(0)) |= SET_NAK;
		until(USB + IN(0) + EVENTS, NAK_WORKS, NAK_WORKS);
		R(IN(0)) |= DISABLE;
		until(USB + IN(0) + EVENTS, DISABLED, DISABLED);
		R(GRSTCTL) = 1u << 5; // transmit FIFO 0
		until(USB + GRSTCTL, 1u << 5, 0);
	}
	R(IN(0) + EVENTS) = DONE | DISABLED;
	reply_left = 0;
	replying = want_line = 0;
	switch (request) { // its number, then its kind
	case 0x0680: // GET_DESCRIPTOR
		if (value >> 8 == 1)
			return answer_with(device, sizeof(device));
		if (value >> 8 == 2)
			return answer_with(configuration, sizeof(configuration));
		if (value >> 8 == 3 && (value & 0xff) <= 3)
			return answer_text(value & 0xff);
		break;
	case 0x0500: // SET_ADDRESS, which the controller heeds only after the answer
		R(DCFG) = (R(DCFG) & ~(0x7fu << 4)) | (value & 0x7f) << 4;
		return accept();
	case 0x0900: // SET_CONFIGURATION
		if (value > 1)
			break;
		configure((int)value);
		return accept();
	case 0x0880: // GET_CONFIGURATION
		answer[0] = (uint8_t)configured;
		return answer_with(answer, 1);
	case 0x0080: // GET_STATUS of the device: it has power of its own
	case 0x0081: // of an interface
	case 0x0082: // of an endpoint
		answer[0] = request == 0x0080;
		answer[1] = 0;
		return answer_with(answer, 2);
	case 0x0102: // CLEAR_FEATURE of an endpoint: it begins with DATA0 again
		if ((index & 0x7f) == DATA_EP || index == (0x80 | NOTICE_EP)) {
			uint32_t at = index & 0x80 ? IN(index & 0x7f) : OUT(index);
			R(at) = (R(at) & ~STALL) | DATA0;
		}
		return accept();
	case 0x0a81: // GET_INTERFACE
		answer[0] = 0;
		return answer_with(answer, 1);
	case 0x0b01: // SET_INTERFACE: each has one form alone
		if (value)
			break;
		return accept();
	case 0x2021: // SET_LINE_CODING
		want_line = 1;
		return listen(0);
	case 0x21a1: // GET_LINE_CODING
		return answer_with(line, sizeof(line));
	case 0x2221: // SET_CONTROL_LINE_STATE: bit 0 is DTR, on while a program has the port open
		if (open != (int)(value & 1))
			puts_(value & 1 ? "usb: the port is open\n" : "usb: the port is closed\n");
		open = value & 1;
		return accept();
	}
	// A system asks for more than we have, such as what it would be at high speed.
	say("refused the request", (uint64_t)setup[1] << 32 | setup[0]);
	R(IN(0)) |= STALL;
	R(OUT(0)) |= STALL;
}

// The computer resets the bus before it asks a device anything: all begins anew, at address 0.
static void begin(void) {
	configured = open = sending = listening = replying = want_line = 0;
	reply_left = 0;
	for (uint32_t ep = 0; ep <= NOTICE_EP; ep++) {
		R(OUT(ep)) |= SET_NAK;
		if (R(IN(ep)) & ENABLE)
			R(IN(ep)) |= SET_NAK | DISABLE;
	}
	// The controller's 4080 words of memory: first what is received, then a FIFO for each IN endpoint.
	R(GRXFSIZ) = 256;
	R(TXFIFO0) = 64u << 16 | 256;
	R(TXFIFO(DATA_EP)) = 256u << 16 | 320;
	R(TXFIFO(NOTICE_EP)) = 16u << 16 | 576;
	if (!flush())
		puts_("usb: the FIFOs don't empty\n");
	R(DCFG) &= ~(0x7fu << 4);
	R(OUT(0) + SIZE) = SETUPS;
}

static void received(void) {
	uint32_t s = R(GRXSTSP), ep = s & 15, n = s >> 4 & 0x7ff;
	switch (s >> 17 & 15) {
	case 6: // a request; if more than one comes, the last counts
		setup[0] = R(FIFO(0));
		setup[1] = R(FIFO(0));
		break;
	case 4: // no more of them
		R(OUT(0) + SIZE) |= SETUPS;
		R(OUT(0) + EVENTS) = 1u << 3 | 1u << 15;
		obey();
		break;
	case 2: // data
		if (ep == DATA_EP) {
			keys_n = from_fifo(keys, sizeof(keys), n);
			keys_at = 0;
		} else {
			from_fifo(line, want_line ? sizeof(line) : 0, n);
		}
		break;
	case 3: // the end of a transfer
		R(OUT(ep) + EVENTS) = DONE;
		if (ep == DATA_EP)
			listening = 0;
		else if (want_line) {
			want_line = 0;
			accept();
		}
		break;
	}
}

void usb_poll(void) {
	if (!on || polling)
		return;
	polling = 1;
	uint32_t s = R(GINTSTS);
	if (s & BUS_RESET) {
		R(GINTSTS) = BUS_RESET;
		begin();
	}
	if (s & SPEED_KNOWN) {
		R(GINTSTS) = SPEED_KNOWN;
		say("the computer is there, at speed", R(DSTS) >> 1 & 3); // 1 is full
	}
	while (R(GINTSTS) & RECEIVED)
		received();
	if (R(IN(0) + EVENTS) & DONE) {
		R(IN(0) + EVENTS) = DONE;
		if (reply_left)
			send_reply();
		else if (replying) {
			replying = 0;
			listen(0); // for an empty packet
		}
	}
	if (R(IN(DATA_EP) + EVENTS) & DONE) {
		R(IN(DATA_EP) + EVENTS) = DONE;
		sending = 0;
	}
	if (configured && open && !sending && said_in != said_out) {
		// Never a full packet, as the computer waits for more after one.
		static uint8_t packet[PACKET];
		uint32_t n = 0;
		while (n < PACKET - 1 && said_in != said_out)
			packet[n++] = said[said_out++ % sizeof(said)];
		sending = 1;
		send(DATA_EP, packet, n);
	}
	if (configured && !listening && keys_at == keys_n) {
		listening = 1;
		listen(DATA_EP);
	}
	polling = 0;
}

void usb_put(char c) {
	said[said_in++ % sizeof(said)] = (uint8_t)c;
	if (said_in - said_out > sizeof(said))
		said_out++;
}

int usb_key(void) {
	usb_poll();
	return keys_at < keys_n ? keys[keys_at++] : -1;
}

void usb_start(void) {
	uint32_t state = power(0x00020001, 0);
	say("the firmware says its power is", state);
	if (!(state & 1))
		say("and now, after asking for it,", state = power(0x00028001, 3));
	if ((state & 3) != 1)
		return;
	uint32_t id = R(GSNPSID);
	say("controller", id);
	say("its kind", R(GHWCFG2));
	if (id >> 16 != 0x4f54) { // "OT"
		puts_("usb: that is no DWC2\n");
		return;
	}
	say("as the firmware left it, DMA is bit 5 of", R(GAHBCFG));
	R(DCTL) |= 2; // off the bus
	R(GAHBCFG) = 0;
	R(GINTMSK) = 0;
	R(PCGCCTL) = 0; // its clocks run
	// The PHY for all speeds, inside the chip, 8 bits wide.
	R(GUSBCFG) &= ~(1u << 6 | 1u << 4 | 1u << 3);
	if (!until(USB + GRSTCTL, 1u << 31, 1u << 31)) {
		puts_("usb: it doesn't come to rest\n");
		return;
	}
	R(GRSTCTL) |= 1; // it starts anew
	if (!until(USB + GRSTCTL, 1, 0) || !until(USB + GRSTCTL, 1u << 31, 1u << 31)) {
		puts_("usb: its reset doesn't end\n");
		return;
	}
	R(DCTL) |= 2;
	R(GAHBCFG) = 0; // no DMA, no interrupts
	// A device, whatever the cable says; the PHY's delays, for 8 bits.
	R(GUSBCFG) = (R(GUSBCFG) & ~(1u << 29 | 15u << 10)) | 1u << 30 | 9u << 10 | 7;
	for (uint64_t t = now(); now() - t < ms(50);) // the change takes 25 ms, and the computer sees us go
		;
	if (R(GINTSTS) & HOST_MODE) {
		puts_("usb: it stays a host\n");
		return;
	}
	R(DCFG) = (R(DCFG) & ~3u) | 1u << 2 | 1; // full speed, on this PHY
	R(GOTGCTL) = (R(GOTGCTL) & ~(1u << 4)) | 1u << 7 | 1u << 6; // it takes the cable's power as given
	R(DIEPMSK) = R(DOEPMSK) = R(DAINTMSK) = 0;
	begin();
	R(GINTSTS) = ~0u;
	R(DCTL) &= ~2u; // on the bus
	on = 1;
	say("waits for a computer; DMA is off:", R(GAHBCFG));
}

void usb_stop(void) {
	if (!on)
		return;
	for (uint64_t t = now(); now() - t < ms(100) && open && (sending || said_in != said_out);)
		usb_poll();
	R(DCTL) |= 2;
	on = 0;
}
