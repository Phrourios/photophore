// Node tests for the sanitize core. Run: node tests/js/sanitize.test.mjs
import assert from "node:assert";
import { stripJpeg, stripPng, sniff } from "../../static/js/sanitize-core.js";

function seg(marker, payload) {
  const len = payload.length + 2;
  return [0xff, marker, (len >> 8) & 0xff, len & 0xff, ...payload];
}

function hasSeq(u8, seq) {
  outer: for (let i = 0; i + seq.length <= u8.length; i++) {
    for (let k = 0; k < seq.length; k++) if (u8[i + k] !== seq[k]) continue outer;
    return true;
  }
  return false;
}

// --- JPEG ---
const exif = [0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x4d, 0x4d, 0x00, 0x2a, 1, 2, 3, 4, 5];
const jfif = [0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x01, 0x00, 0x48, 0x00, 0x48, 0x00, 0x00];
const com = [0x48, 0x69, 0x20, 0x74, 0x68, 0x65, 0x72, 0x65]; // "Hi there"
const jpeg = [
  0xff, 0xd8,
  ...seg(0xe0, jfif), // APP0 JFIF: keep
  ...seg(0xe1, exif), // APP1 EXIF: drop
  ...seg(0xed, [1, 2, 3]), // APP13 IPTC: drop
  ...seg(0xfe, com), // COM: drop
  ...seg(0xdb, new Array(64).fill(8)), // DQT: keep
  ...seg(0xc4, [0x00]), // DHT: keep
  ...seg(0xc0, [8, 0x00, 0x10, 0x00, 0x10, 1, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]), // SOF0: keep
  ...seg(0xda, [1, 1, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00]), // SOS: keep
  0x12, 0x34, 0xff, 0x00, 0x56, 0x78, // scan data with stuffing
  0xff, 0xd9,
];
const stripped = stripJpeg(new Uint8Array(jpeg));
assert.ok(stripped, "stripJpeg returned null");
assert.strictEqual(stripped[0], 0xff);
assert.strictEqual(stripped[1], 0xd8, "SOI first");
assert.ok(hasSeq(stripped, jfif), "APP0 JFIF payload kept");
assert.ok(!hasSeq(stripped, exif), "EXIF payload dropped");
assert.ok(!hasSeq(stripped, com), "COM payload dropped");
assert.ok(!hasSeq(stripped, [0xff, 0xe1]), "no APP1 marker");
assert.ok(!hasSeq(stripped, [0xff, 0xed]), "no APP13 marker");
assert.ok(!hasSeq(stripped, [0xff, 0xfe]), "no COM marker");
assert.ok(hasSeq(stripped, [0xff, 0xdb]), "DQT kept");
assert.ok(hasSeq(stripped, [0xff, 0xc4]), "DHT kept");
assert.ok(hasSeq(stripped, [0xff, 0xc0]), "SOF kept");
assert.ok(hasSeq(stripped, [0xff, 0xda]), "SOS kept");
assert.strictEqual(stripped[stripped.length - 1], 0xd9, "ends with EOI");
assert.ok(hasSeq(stripped, [0x12, 0x34, 0xff, 0x00, 0x56, 0x78]), "scan data kept byte-for-byte");

// progressive JPEG: two scans, both kept
const prog = [
  0xff, 0xd8,
  ...seg(0xdb, [1]),
  ...seg(0xc2, [8, 0, 1, 0, 1, 3, 1, 0x11, 0, 0x11, 0]), // SOF2 progressive
  ...seg(0xda, [1, 1, 0]),
  0xaa, 0xbb,
  ...seg(0xda, [1, 1, 0]),
  0xcc, 0xdd,
  0xff, 0xd9,
];
const progOut = stripJpeg(new Uint8Array(prog));
assert.ok(progOut, "progressive strip returned null");
assert.ok(hasSeq(progOut, [0xaa, 0xbb]), "first scan kept");
assert.ok(hasSeq(progOut, [0xcc, 0xdd]), "second scan kept");

// not a jpeg
assert.strictEqual(stripJpeg(new Uint8Array([1, 2, 3, 4])), null);

// --- PNG ---
function chunk(type, data) {
  const len = data.length;
  const bytes = [];
  for (let k = 3; k >= 0; k--) bytes.push((len >> (8 * k)) & 0xff);
  const t = [...type].map((c) => c.charCodeAt(0));
  return [...bytes, ...t, ...data, 0, 0, 0, 0]; // CRC placeholder, we do not verify
}
const png = [
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  ...chunk("IHDR", [0, 0, 0x01, 0x00, 0, 0, 0x01, 1, 0]),
  ...chunk("tEXt", [0x53, 0x6f, 0x66, 0x74, 0x77, 0x61, 0x72, 0x65, 0x00, 0x41, 0x64, 0x6f, 0x62, 0x65]),
  ...chunk("eXIf", [0x4d, 0x4d, 0, 0x2a]),
  ...chunk("iTXt", [0x64, 0x65, 0x73, 0x63, 0x00, 0, 0, 0]),
  ...chunk("IDAT", [0x78, 0x9c, 0x63, 0, 0, 2, 0x1d, 0x26]),
  ...chunk("IEND", []),
];
const pngOut = stripPng(new Uint8Array(png));
assert.ok(pngOut, "stripPng returned null");
assert.ok(!hasSeq(pngOut, [0x53, 0x6f, 0x66, 0x74, 0x77, 0x61, 0x72, 0x65]), "tEXt Software dropped");
assert.ok(hasSeq(pngOut, [0x49, 0x44, 0x41, 0x54]), "IDAT kept");
assert.ok(hasSeq(pngOut, [0x49, 0x45, 0x4e, 0x44]), "IEND kept");
// size: sig 8 + IHDR 21 + IDAT 20 + IEND 12 (each chunk is 12 + data)
assert.strictEqual(pngOut.length, 8 + 21 + 20 + 12, "only metadata chunks dropped");

// not a png
assert.strictEqual(stripPng(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9])), null);

// --- sniff ---
assert.strictEqual(sniff(new Uint8Array(jpeg)), "jpeg");
assert.strictEqual(sniff(new Uint8Array(png)), "png");
assert.strictEqual(sniff(new Uint8Array([1, 2, 3])), "other");

console.log("sanitize core: all assertions passed");