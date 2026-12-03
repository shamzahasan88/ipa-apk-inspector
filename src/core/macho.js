// Mach-O executables: CPU architectures and the entitlements embedded in the code signature.

import { view } from './bytes.js';
import { parsePlist } from './plist.js';

const CPU = {
  7: 'i386',
  0x01000007: 'x86_64',
  12: 'armv7',
  0x0100000c: 'arm64',
  0x0200000c: 'arm64_32',
};

function cpuName(type, subtype) {
  if (type === 0x0100000c && (subtype & 0xff) === 2) return 'arm64e';
  if (type === 12 && subtype === 11) return 'armv7s';
  return CPU[type] ?? `cpu ${type}`;
}

/** Slices of a thin or fat binary: [{ arch, offset, size }]. */
export function machoSlices(u8) {
  if (u8.length < 8) return [];
  const be = view(u8);
  const magicBE = be.getUint32(0, false);
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    const n = be.getUint32(4, false);
    if (n > 32) return []; // also the Java class file magic; a real fat header has few slices
    const wide = magicBE === 0xcafebabf;
    const out = [];
    for (let i = 0; i < n; i++) {
      const at = 8 + i * (wide ? 32 : 20);
      const type = be.getUint32(at, false);
      const sub = be.getUint32(at + 4, false);
      const offset = wide ? Number(be.getBigUint64(at + 8, false)) : be.getUint32(at + 8, false);
      const size = wide ? Number(be.getBigUint64(at + 16, false)) : be.getUint32(at + 12, false);
      out.push({ arch: cpuName(type, sub), offset, size });
    }
    return out;
  }
  const magic = be.getUint32(0, true);
  if (magic === 0xfeedfacf || magic === 0xfeedface) {
    return [{ arch: cpuName(be.getUint32(4, true), be.getUint32(8, true)), offset: 0, size: u8.length }];
  }
  return [];
}

/** Entitlements plist from the code signature of one slice, or null. */
export function machoEntitlements(u8, slice) {
  const s = u8.subarray(slice.offset, slice.offset + slice.size);
  const v = view(s);
  const magic = v.getUint32(0, true);
  const is64 = magic === 0xfeedfacf;
  if (!is64 && magic !== 0xfeedface) return null;
  const ncmds = v.getUint32(16, true);
  let at = is64 ? 32 : 28;
  for (let i = 0; i < ncmds && at + 8 <= s.length; i++) {
    const cmd = v.getUint32(at, true);
    const size = v.getUint32(at + 4, true);
    if (cmd === 0x1d) {
      const dataoff = v.getUint32(at + 8, true);
      const datasize = v.getUint32(at + 12, true);
      return superBlobEntitlements(s.subarray(dataoff, dataoff + datasize));
    }
    if (size < 8) break;
    at += size;
  }
  return null;
}

function superBlobEntitlements(blob) {
  if (blob.length < 12) return null;
  const v = view(blob);
  if (v.getUint32(0, false) !== 0xfade0cc0) return null;
  const count = v.getUint32(8, false);
  for (let i = 0; i < count && 12 + i * 8 + 8 <= blob.length; i++) {
    const off = v.getUint32(12 + i * 8 + 4, false);
    if (off + 8 > blob.length) continue;
    if (v.getUint32(off, false) === 0xfade7171) {
      const len = v.getUint32(off + 4, false);
      try {
        return parsePlist(blob.subarray(off + 8, off + len));
      } catch {
        return null;
      }
    }
  }
  return null;
}
