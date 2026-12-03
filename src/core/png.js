// PNG helpers: size reading and the iOS "CgBI" crushed PNG format that Xcode writes into app bundles.
// A CgBI file has an extra CgBI chunk, raw deflate IDAT data without the zlib header, and BGRA pixels
// with premultiplied alpha. Converting it back gives a normal PNG any viewer can open.

import { concat, crc32, decodeLatin1, deflateZlib, inflateRaw, inflateZlib, startsWith, view } from './bytes.js';
import { InspectError } from './zip.js';

const SIGNATURE = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);

export function isPng(u8) {
  return startsWith(u8, '\x89PNG\r\n\x1a\n');
}

export function chunks(u8) {
  const v = view(u8);
  const out = [];
  let at = 8;
  while (at + 12 <= u8.length) {
    const len = v.getUint32(at, false);
    const type = decodeLatin1(u8.subarray(at + 4, at + 8));
    if (at + 12 + len > u8.length) break;
    out.push({ type, data: u8.subarray(at + 8, at + 8 + len) });
    at += 12 + len;
    if (type === 'IEND') break;
  }
  return out;
}

export function pngInfo(u8) {
  if (!isPng(u8)) return null;
  const c = chunks(u8);
  const ihdr = c.find((x) => x.type === 'IHDR');
  if (!ihdr) return null;
  const v = view(ihdr.data);
  return {
    width: v.getUint32(0, false),
    height: v.getUint32(4, false),
    bitDepth: ihdr.data[8],
    colorType: ihdr.data[9],
    interlace: ihdr.data[12],
    crushed: c.some((x) => x.type === 'CgBI'),
  };
}

function chunk(type, data) {
  const head = new Uint8Array(8);
  const v = view(head);
  v.setUint32(0, data.length, false);
  for (let k = 0; k < 4; k++) head[4 + k] = type.charCodeAt(k);
  const crc = new Uint8Array(4);
  view(crc).setUint32(0, crc32(concat([head.subarray(4), data])), false);
  return concat([head, data, crc]);
}

function paeth(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

/** Undoes PNG scanline filters in place; returns rows without the filter byte. */
function unfilter(raw, width, height, bpp) {
  const stride = width * bpp;
  const out = new Uint8Array(stride * height);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)];
    const src = y * (stride + 1) + 1;
    const dst = y * stride;
    const prev = dst - stride;
    for (let x = 0; x < stride; x++) {
      const r = raw[src + x];
      const a = x >= bpp ? out[dst + x - bpp] : 0;
      const b = y > 0 ? out[prev + x] : 0;
      const c = x >= bpp && y > 0 ? out[prev + x - bpp] : 0;
      let val;
      switch (f) {
        case 0: val = r; break;
        case 1: val = r + a; break;
        case 2: val = r + b; break;
        case 3: val = r + ((a + b) >> 1); break;
        case 4: val = r + paeth(a, b, c); break;
        default: throw new InspectError(`Unknown PNG filter type ${f}.`);
      }
      out[dst + x] = val & 0xff;
    }
  }
  return out;
}

/**
 * Converts a CgBI crushed PNG to a standard PNG. Returns the input unchanged when it is not crushed.
 * Supports 8-bit RGBA and RGB, non interlaced (what Xcode produces).
 */
export async function uncrushPng(u8) {
  const info = pngInfo(u8);
  if (!info) throw new InspectError('Not a PNG file.');
  if (!info.crushed) return u8;
  if (info.bitDepth !== 8 || (info.colorType !== 6 && info.colorType !== 2) || info.interlace !== 0) {
    throw new InspectError('This crushed PNG uses a pixel layout the converter does not support.');
  }
  const all = chunks(u8);
  const idat = concat(all.filter((c) => c.type === 'IDAT').map((c) => c.data));
  const bpp = info.colorType === 6 ? 4 : 3;
  const raw = await inflateRaw(idat);
  const expected = (info.width * bpp + 1) * info.height;
  if (raw.length < expected) throw new InspectError('The crushed PNG pixel data is cut off.');
  const px = unfilter(raw, info.width, info.height, bpp);
  // BGRA premultiplied to RGBA straight.
  for (let i = 0; i < px.length; i += bpp) {
    const b = px[i];
    px[i] = px[i + 2];
    px[i + 2] = b;
    if (bpp === 4) {
      const a = px[i + 3];
      if (a > 0 && a < 255) {
        px[i] = Math.min(255, Math.round((px[i] * 255) / a));
        px[i + 1] = Math.min(255, Math.round((px[i + 1] * 255) / a));
        px[i + 2] = Math.min(255, Math.round((px[i + 2] * 255) / a));
      }
    }
  }
  const stride = info.width * bpp;
  const filtered = new Uint8Array((stride + 1) * info.height);
  for (let y = 0; y < info.height; y++) filtered.set(px.subarray(y * stride, (y + 1) * stride), y * (stride + 1) + 1);
  const keep = all.filter((c) => !['CgBI', 'IDAT', 'IEND', 'iDOT'].includes(c.type));
  return concat([SIGNATURE, ...keep.map((c) => chunk(c.type, c.data)), chunk('IDAT', await deflateZlib(filtered)), chunk('IEND', new Uint8Array())]);
}

/** Builds a PNG from straight RGBA pixels (used by tests and fixtures). */
export async function encodePng(width, height, rgba) {
  const ihdr = new Uint8Array(13);
  const v = view(ihdr);
  v.setUint32(0, width, false);
  v.setUint32(4, height, false);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const stride = width * 4;
  const raw = new Uint8Array((stride + 1) * height);
  for (let y = 0; y < height; y++) raw.set(rgba.subarray(y * stride, (y + 1) * stride), y * (stride + 1) + 1);
  return concat([SIGNATURE, chunk('IHDR', ihdr), chunk('IDAT', await deflateZlib(raw)), chunk('IEND', new Uint8Array())]);
}

/** Decodes a standard 8-bit RGBA or RGB PNG to RGBA pixels (used to verify uncrushing). */
export async function decodePng(u8) {
  const info = pngInfo(u8);
  if (!info || info.crushed || info.bitDepth !== 8 || info.interlace) throw new InspectError('Unsupported PNG for decoding.');
  const bpp = info.colorType === 6 ? 4 : info.colorType === 2 ? 3 : 0;
  if (!bpp) throw new InspectError('Unsupported PNG color type.');
  const idat = concat(chunks(u8).filter((c) => c.type === 'IDAT').map((c) => c.data));
  const px = unfilter(await inflateZlib(idat), info.width, info.height, bpp);
  if (bpp === 4) return { width: info.width, height: info.height, rgba: px };
  const rgba = new Uint8Array(info.width * info.height * 4);
  for (let i = 0, j = 0; i < px.length; i += 3, j += 4) (rgba[j] = px[i]), (rgba[j + 1] = px[i + 1]), (rgba[j + 2] = px[i + 2]), (rgba[j + 3] = 255);
  return { width: info.width, height: info.height, rgba };
}
