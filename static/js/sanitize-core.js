// Photophore sanitize core: pure metadata stripping, no DOM, no network.
// Tested in node: tests/js/sanitize.test.mjs
//
// JPEG rule: keep SOI, APP0 (JFIF), all length-marked tables and frames
// (DQT, DHT, DAC, SOF, DRI), then every SOS with its scan data, then EOI.
// Drop APP1-APP15 (EXIF, XMP, IPTC, thumbnails) and COM comments.
//
// PNG rule: drop eXIf, tEXt, zTXt, iTXt chunks. Everything else is kept
// byte-identical, original CRCs included.

export function stripJpeg(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length < 4 || u8[0] !== 0xff || u8[1] !== 0xd8) return null;

  const out = [0xff, 0xd8]; // SOI
  let i = 2;

  while (i < u8.length) {
    if (u8[i] !== 0xff) {
      i++; // stray filler between segments
      continue;
    }
    const marker = u8[i + 1];
    if (marker === undefined) break;

    if (marker === 0xff) {
      i++; // repeated fill bytes
      continue;
    }
    if (marker === 0xd9) {
      out.push(0xff, 0xd9); // EOI
      return new Uint8Array(out);
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      i += 2; // TEM / RSTn, no payload
      continue;
    }

    if (marker === 0xda) {
      // SOS: keep the segment, then copy scan data until the next marker.
      // Inside scan data, 0xff only appears as stuffing (FF00) or RSTn.
      const len = (u8[i + 2] << 8) | u8[i + 3];
      for (let k = 0; k < len + 2 && i + k < u8.length; k++) out.push(u8[i + k]);
      i += len + 2;
      while (i + 1 < u8.length) {
        if (u8[i] === 0xff) {
          const nxt = u8[i + 1];
          if (nxt === 0x00) {
            out.push(0xff, 0x00);
            i += 2;
            continue;
          }
          if (nxt >= 0xd0 && nxt <= 0xd7) {
            out.push(0xff, nxt);
            i += 2;
            continue;
          }
          break; // next marker: SOS of the next scan, or EOI
        }
        out.push(u8[i]);
        i++;
      }
      continue;
    }

    // Length-marked segment.
    const len = (u8[i + 2] << 8) | u8[i + 3];
    const keep =
      marker === 0xe0 || // APP0: JFIF
      (marker >= 0xc0 && marker <= 0xcf) || // SOF0-15, DHT, DAC
      marker === 0xdb || // DQT
      marker === 0xdd; // DRI
    if (keep) {
      for (let k = 0; k < len + 2 && i + k < u8.length; k++) out.push(u8[i + k]);
    }
    i += len + 2;
  }

  return new Uint8Array(out);
}

export function stripPng(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  for (let k = 0; k < 8; k++) if (u8[k] !== sig[k]) return null;

  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const drop = new Set(["eXIf", "tEXt", "zTXt", "iTXt"]);
  const out = [...sig];
  let i = 8;

  while (i + 8 <= u8.length) {
    const len = view.getUint32(i);
    const type = String.fromCharCode(u8[i + 4], u8[i + 5], u8[i + 6], u8[i + 7]);
    const total = 12 + len;
    if (i + total > u8.length) break; // truncated file: keep what parsed
    if (!drop.has(type)) {
      for (let k = 0; k < total; k++) out.push(u8[i + k]);
    }
    i += total;
    if (type === "IEND") break;
  }

  return new Uint8Array(out);
}

export function sniff(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length >= 3 && u8[0] === 0xff && u8[1] === 0xd8 && u8[2] === 0xff) return "jpeg";
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (u8.length >= 8 && sig.every((b, k) => u8[k] === b)) return "png";
  return "other";
}