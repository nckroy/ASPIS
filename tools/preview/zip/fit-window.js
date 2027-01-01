// SPDX-FileCopyrightText: 2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// Makes QEMU's window on a Mac large enough to read, for `osascript -l JavaScript`.
//
//   fit-window.js may            says "yes" if macOS lets this Terminal resize windows, else "no". It never asks.
//   fit-window.js below PID      waits for the window of PID or of a program that it started, and fits it.
//
// QEMU's window begins with 640x480 points, whatever the guest's screen has, and no option of QEMU's changes that
// (ui/cocoa.m of 11.1.3). Each new size of the guest's screen is fitted into what the window has by then, so it can
// only shrink. So this gives it its size again whenever the picture's shape changes, for the first three minutes.
// As soon as a person pulls at the window, the size is the person's.
ObjC.import('AppKit');
ObjC.import('ApplicationServices');
ObjC.bindFunction('AXUIElementCreateApplication', ['id', ['int']]);
ObjC.bindFunction('AXUIElementCopyAttributeValue', ['int', ['id', 'id', 'id *']]);
ObjC.bindFunction('AXUIElementSetAttributeValue', ['int', ['id', 'id', 'id']]);
ObjC.bindFunction('AXValueCreate', ['id', ['unsigned int', 'void *']]);
ObjC.bindFunction('AXValueGetValue', ['bool', ['id', 'unsigned int', 'void *']]);

const T = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const SHARE = 0.88;            // of the room between the menu bar and the Dock
const POINT = 1, SIZE = 2;     // kAXValueCGPointType and kAXValueCGSizeType
const WAITS = 600, LASTS = 180; // seconds for the window to come, and then for the guest's screen

function pair(a, b) {          // two 64-bit floats, as CGPoint and CGSize are in memory
  const data = $.NSMutableData.dataWithLength(16);
  const view = new DataView(new ArrayBuffer(16));
  view.setFloat64(0, a, true); view.setFloat64(8, b, true);
  const hex = [];
  for (let i = 0; i < 16; i++) hex.push(view.getUint8(i));
  let out = '';
  for (let i = 0; i < 16; i += 3) {
    const n = (hex[i] << 16) | ((hex[i + 1] || 0) << 8) | (hex[i + 2] || 0);
    out += T[n >> 18] + T[(n >> 12) & 63] + (i + 1 < 16 ? T[(n >> 6) & 63] : '=') + (i + 2 < 16 ? T[n & 63] : '=');
  }
  data.setData($.NSData.alloc.initWithBase64EncodedStringOptions(out, 0));
  return data;
}
function numbers(data) {
  const text = ObjC.unwrap(data.base64EncodedStringWithOptions(0));
  const bytes = []; let bits = 0, held = 0;
  for (const c of text) {
    const v = T.indexOf(c); if (v < 0) break;
    held = ((held << 6) | v) & 0xffffff; bits += 6;
    if (bits >= 8) { bits -= 8; bytes.push((held >> bits) & 255); }
  }
  const view = new DataView(new Uint8Array(bytes.slice(0, 16)).buffer);
  return [view.getFloat64(0, true), view.getFloat64(8, true)];
}
function get(element, name) {
  const ref = Ref();
  return $.AXUIElementCopyAttributeValue(element, $(name), ref) === 0 ? ref[0] : null;
}
function getPair(element, name, kind) {
  const value = get(element, name); if (!value) return null;
  const data = $.NSMutableData.dataWithLength(16);
  return $.AXValueGetValue(value, kind, data.mutableBytes) ? numbers(data) : null;
}
function setPair(element, name, kind, a, b) {
  return $.AXUIElementSetAttributeValue(element, $(name), $.AXValueCreate(kind, pair(a, b).mutableBytes)) === 0;
}
function run1(path, args) {
  const task = $.NSTask.alloc.init, pipe = $.NSPipe.pipe;
  task.launchPath = path; task.arguments = args; task.standardOutput = pipe; task.launch;
  const data = pipe.fileHandleForReading.readDataToEndOfFile; task.waitUntilExit;
  return ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, 4)) || '';
}
// QEMU itself, if PID is it or has started it.
function qemu(top) {
  const rows = run1('/bin/ps', ['-axo', 'pid=,ppid=,comm=']).split('\n').map(l => l.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)).filter(Boolean);
  const all = new Set([top]);
  for (let grew = true; grew;) { grew = false; for (const [, p, pp] of rows) if (all.has(+pp) && !all.has(+p)) { all.add(+p); grew = true; } }
  const here = rows.some(([, p]) => +p === top);
  const found = rows.find(([, p, , name]) => all.has(+p) && /qemu-system-aarch64$/.test(name));
  return { here, pid: found ? +found[1] : 0 };
}
function window1(pid) {
  const list = get($.AXUIElementCreateApplication(pid), 'AXWindows');
  return list && list.count > 0 ? list.objectAtIndex(0) : null;
}
// The largest window for a picture of this shape, in the middle of the screen that the window is on.
function place(window, wide, high, title) {
  const at = getPair(window, 'AXPosition', POINT) || [0, 0];
  const screens = $.NSScreen.screens, main = screens.objectAtIndex(0).frame.size.height;
  let best = screens.objectAtIndex(0);
  for (let i = 0; i < screens.count; i++) {
    const f = screens.objectAtIndex(i).frame, top = main - f.origin.y - f.size.height;
    if (at[0] >= f.origin.x && at[0] < f.origin.x + f.size.width && at[1] >= top && at[1] < top + f.size.height) best = screens.objectAtIndex(i);
  }
  const v = best.visibleFrame, scale = Math.min(SHARE * v.size.width / wide, (SHARE * v.size.height - title) / high);
  const w = Math.round(wide * scale), h = Math.round(high * scale) + title;
  return [v.origin.x + (v.size.width - w) / 2, main - v.origin.y - v.size.height + (v.size.height - h) / 2, w, h];
}
const TITLE = 28;
function shape(size) { return size[0] / (size[1] - TITLE); }
function near(a, b, by) { return Math.abs(a - b) <= by; }

function run(argv) {
  if (argv[0] === 'may') return $.AXIsProcessTrusted() ? 'yes' : 'no';
  const top = +argv[1];
  let window = null, pid = 0;
  for (let i = 0; i < WAITS * 2 && !window; i++) {
    const q = qemu(top); if (!q.here) return 'gone';
    pid = q.pid; window = pid ? window1(pid) : null;
    if (!window) delay(0.5);
  }
  if (!window) return 'no window';
  let given = null, last = null;
  for (let i = 0; i < LASTS * 4; i++) {
    const size = getPair(window, 'AXSize', SIZE); if (!size) return 'closed';
    const now = shape(size);
    if (!given || !near(now, last, 0.01)) {          // it has just opened, or the picture has another shape
      const [x, y, w, h] = place(window, now, 1, TITLE);
      setPair(window, 'AXPosition', POINT, x, y); setPair(window, 'AXSize', SIZE, w, h);
      given = getPair(window, 'AXSize', SIZE); last = given ? shape(given) : now;
      const middle = place(window, last, 1, TITLE); setPair(window, 'AXPosition', POINT, middle[0], middle[1]);
    } else if (!near(size[0], given[0], 3)) return 'a person took it over at ' + size;
    delay(0.25);
  }
  return 'left at ' + given;
}
