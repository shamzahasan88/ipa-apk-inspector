// Read-only ZIP reader over a random access source. Only the central directory is loaded up front;
// entry data is read and inflated on demand. Supports stored and deflated entries and ZIP64.
//
// A source is any object with `size` (number of bytes) and `read(offset, length) => Promise<Uint8Array>`.

import { decodeLatin1, decodeUtf8, inflateRaw, view } from './bytes.js';

export class InspectError extends Error {}

const EOCD_SIG = 0x06054b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const CDH_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

/** Wraps a Uint8Array as a source (handy for nested archives and tests). */
export function bytesSource(u8) {
  return { size: u8.length, read: async (offset, length) => u8.subarray(offset, offset + length) };
}

export async function openZip(source) {
  const tailLen = Math.min(source.size, 65557);
  const tailStart = source.size - tailLen;
  const tail = await source.read(tailStart, tailLen);
  const tv = view(tail);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tv.getUint32(i, true) === EOCD_SIG) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new InspectError('The file is not a ZIP archive (no end of central directory record).');

  let count = tv.getUint16(eocd + 10, true);
  let cdSize = tv.getUint32(eocd + 12, true);
  let cdOffset = tv.getUint32(eocd + 16, true);

  if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const loc = eocd - 20;
    if (loc >= 0 && tv.getUint32(loc, true) === ZIP64_LOCATOR_SIG) {
      const z64Offset = Number(tv.getBigUint64(loc + 8, true));
      const z = view(await source.read(z64Offset, 56));
      if (z.getUint32(0, true) !== ZIP64_EOCD_SIG) throw new InspectError('The ZIP64 directory record is damaged.');
      count = Number(z.getBigUint64(32, true));
      cdSize = Number(z.getBigUint64(40, true));
      cdOffset = Number(z.getBigUint64(48, true));
    }
  }
  if (cdOffset + cdSize > source.size) throw new InspectError('The ZIP central directory points past the end of the file.');

  const cd = await source.read(cdOffset, cdSize);
  const cv = view(cd);
  const entries = new Map();
  let at = 0;
  for (let i = 0; i < count && at + 46 <= cd.length; i++) {
    if (cv.getUint32(at, true) !== CDH_SIG) throw new InspectError('The ZIP central directory is damaged.');
    const flags = cv.getUint16(at + 8, true);
    const method = cv.getUint16(at + 10, true);
    let compressedSize = cv.getUint32(at + 20, true);
    let size = cv.getUint32(at + 24, true);
    const nameLen = cv.getUint16(at + 28, true);
    const extraLen = cv.getUint16(at + 30, true);
    const commentLen = cv.getUint16(at + 32, true);
    let localOffset = cv.getUint32(at + 42, true);
    const nameBytes = cd.subarray(at + 46, at + 46 + nameLen);
    const name = flags & 0x800 ? decodeUtf8(nameBytes) : decodeLatin1(nameBytes);
    // ZIP64 extended information extra field.
    let e = at + 46 + nameLen;
    const extraEnd = e + extraLen;
    while (e + 4 <= extraEnd) {
      const id = cv.getUint16(e, true);
      const len = cv.getUint16(e + 2, true);
      if (id === 0x0001) {
        let p = e + 4;
        if (size === 0xffffffff) (size = Number(cv.getBigUint64(p, true))), (p += 8);
        if (compressedSize === 0xffffffff) (compressedSize = Number(cv.getBigUint64(p, true))), (p += 8);
        if (localOffset === 0xffffffff) localOffset = Number(cv.getBigUint64(p, true));
      }
      e += 4 + len;
    }
    if (!name.endsWith('/')) entries.set(name, { name, method, compressedSize, size, localOffset, encrypted: !!(flags & 1) });
    at = extraEnd + commentLen;
  }
  return { source, entries, cdOffset, cdSize, eocdOffset: tailStart + eocd };
}

/** Uncompressed bytes of an entry. Refuses entries above `max` bytes so a hostile file cannot exhaust memory. */
export async function readEntry(zip, entryOrName, max = 64 * 1024 * 1024) {
  const entry = typeof entryOrName === 'string' ? zip.entries.get(entryOrName) : entryOrName;
  if (!entry) return null;
  if (entry.size > max) throw new InspectError(`${entry.name} is larger than the ${max} byte read limit.`);
  if (entry.encrypted) throw new InspectError(`${entry.name} is encrypted.`);
  const lh = view(await zip.source.read(entry.localOffset, 30));
  if (lh.getUint32(0, true) !== LFH_SIG) throw new InspectError(`The local header of ${entry.name} is damaged.`);
  const dataStart = entry.localOffset + 30 + lh.getUint16(26, true) + lh.getUint16(28, true);
  const raw = await zip.source.read(dataStart, entry.compressedSize);
  if (entry.method === 0) return raw;
  if (entry.method === 8) {
    const out = await inflateRaw(raw);
    return out.length > max ? out.subarray(0, max) : out;
  }
  throw new InspectError(`${entry.name} uses ZIP compression method ${entry.method}, which is not supported.`);
}

export function entryNames(zip) {
  return [...zip.entries.keys()];
}
