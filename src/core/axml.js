// Android binary XML (AXML) and resources.arsc, the compiled formats inside an APK.
//
// Both use the same chunk layout: u16 type, u16 header size, u32 total size. Strings live in a string pool.

import { decodeUtf16, decodeUtf8, view } from './bytes.js';
import { InspectError } from './zip.js';
import { ANDROID_ATTR_IDS } from './android-data.js';

const RES_STRING_POOL = 0x0001;
const RES_TABLE = 0x0002;
const RES_XML = 0x0003;
const XML_START_ELEMENT = 0x0102;
const XML_END_ELEMENT = 0x0103;
const XML_CDATA = 0x0104;
const XML_RESOURCE_MAP = 0x0180;
const TABLE_PACKAGE = 0x0200;
const TABLE_TYPE = 0x0201;

export const TYPE_NULL = 0x00;
export const TYPE_REFERENCE = 0x01;
export const TYPE_ATTRIBUTE = 0x02;
export const TYPE_STRING = 0x03;
export const TYPE_FLOAT = 0x04;
export const TYPE_DIMENSION = 0x05;
export const TYPE_INT_DEC = 0x10;
export const TYPE_INT_HEX = 0x11;
export const TYPE_BOOLEAN = 0x12;

/** Reads a ResStringPool chunk at `at` and returns its strings. */
export function readStringPool(u8, at) {
  const v = view(u8);
  const headerSize = v.getUint16(at + 2, true);
  const count = v.getUint32(at + 8, true);
  const flags = v.getUint32(at + 16, true);
  const stringsStart = v.getUint32(at + 20, true);
  const isUtf8 = (flags & 0x100) !== 0;
  const strings = new Array(count);
  for (let i = 0; i < count; i++) {
    const off = v.getUint32(at + headerSize + i * 4, true);
    let p = at + stringsStart + off;
    try {
      if (isUtf8) {
        // UTF-16 length then UTF-8 length, each one or two bytes.
        p += u8[p] & 0x80 ? 2 : 1;
        let len = u8[p];
        if (len & 0x80) {
          len = ((len & 0x7f) << 8) | u8[p + 1];
          p += 2;
        } else p += 1;
        strings[i] = decodeUtf8(u8.subarray(p, p + len));
      } else {
        let len = v.getUint16(p, true);
        if (len & 0x8000) {
          len = ((len & 0x7fff) << 16) | v.getUint16(p + 2, true);
          p += 4;
        } else p += 2;
        strings[i] = decodeUtf16(u8.subarray(p, p + len * 2));
      }
    } catch {
      strings[i] = '';
    }
  }
  return strings;
}

/**
 * Parses an AXML document into a plain tree: { tag, attrs: { name: value }, children }.
 * Attribute values are typed: strings stay strings, booleans become true/false, integers numbers,
 * references `{ ref: 0x7f010000 }`.
 */
export function parseAxml(u8) {
  const v = view(u8);
  if (u8.length < 8 || v.getUint16(0, true) !== RES_XML) throw new InspectError('Not an Android binary XML file.');
  let strings = [];
  let resourceMap = [];
  const root = { tag: '#document', attrs: {}, children: [] };
  const stack = [root];
  let at = v.getUint16(2, true);
  const end = Math.min(u8.length, v.getUint32(4, true));
  while (at + 8 <= end) {
    const type = v.getUint16(at, true);
    const headerSize = v.getUint16(at + 2, true);
    const size = v.getUint32(at + 4, true);
    if (size < 8 || at + size > end) break;
    if (type === RES_STRING_POOL) strings = readStringPool(u8, at);
    else if (type === XML_RESOURCE_MAP) {
      resourceMap = [];
      for (let p = at + headerSize; p + 4 <= at + size; p += 4) resourceMap.push(v.getUint32(p, true));
    } else if (type === XML_START_ELEMENT) {
      const ext = at + headerSize;
      const nameIdx = v.getUint32(ext + 4, true);
      const attrStart = v.getUint16(ext + 8, true);
      const attrSize = v.getUint16(ext + 10, true) || 20;
      const attrCount = v.getUint16(ext + 12, true);
      const node = { tag: strings[nameIdx] ?? '', attrs: {}, children: [] };
      for (let i = 0; i < attrCount; i++) {
        const a = ext + attrStart + i * attrSize;
        const nIdx = v.getUint32(a + 4, true);
        const rawIdx = v.getUint32(a + 8, true);
        const dataType = u8[a + 15];
        const data = v.getUint32(a + 16, true);
        // Obfuscated or stripped builds may blank the name; the resource map still gives the attribute id.
        let name = strings[nIdx] || '';
        const resId = resourceMap[nIdx];
        if (resId && ANDROID_ATTR_IDS[resId] && (!name || !/^[A-Za-z]/.test(name))) name = ANDROID_ATTR_IDS[resId];
        if (!name) continue;
        node.attrs[name] = typedValue(dataType, data, rawIdx !== 0xffffffff ? strings[rawIdx] : undefined, strings);
      }
      stack[stack.length - 1].children.push(node);
      stack.push(node);
    } else if (type === XML_END_ELEMENT) {
      if (stack.length > 1) stack.pop();
    } else if (type === XML_CDATA) {
      const idx = v.getUint32(at + headerSize, true);
      const parent = stack[stack.length - 1];
      parent.text = (parent.text ?? '') + (strings[idx] ?? '').trim();
    }
    at += size;
  }
  return root.children[0] ?? null;
}

export function typedValue(dataType, data, raw, strings) {
  switch (dataType) {
    case TYPE_STRING:
      return raw ?? strings[data] ?? '';
    case TYPE_BOOLEAN:
      return data !== 0;
    case TYPE_INT_DEC:
      return data | 0;
    case TYPE_INT_HEX:
      return data >>> 0;
    case TYPE_REFERENCE:
    case TYPE_ATTRIBUTE:
      return data === 0 ? null : { ref: data >>> 0 };
    case TYPE_NULL:
      return raw ?? null;
    default:
      if (raw !== undefined) return raw;
      return data >>> 0;
  }
}

/**
 * resources.arsc: a map from resource id to its values per configuration.
 * Returns { get(id) => [{ density, language, value }] } where value is a string, number, boolean or { ref }.
 */
export function parseArsc(u8) {
  const v = view(u8);
  if (u8.length < 12 || v.getUint16(0, true) !== RES_TABLE) throw new InspectError('resources.arsc is not a resource table.');
  const values = new Map();
  let globalStrings = [];
  let at = v.getUint16(2, true);
  const end = Math.min(u8.length, v.getUint32(4, true));
  while (at + 8 <= end) {
    const type = v.getUint16(at, true);
    const size = v.getUint32(at + 4, true);
    if (size < 8 || at + size > end) break;
    if (type === RES_STRING_POOL) globalStrings = readStringPool(u8, at);
    else if (type === TABLE_PACKAGE) readPackage(u8, at, size, globalStrings, values);
    at += size;
  }
  return { get: (id) => values.get(id >>> 0) ?? [], size: values.size };
}

function readPackage(u8, start, size, strings, values) {
  const v = view(u8);
  const headerSize = v.getUint16(start + 2, true);
  const pkgId = v.getUint32(start + 8, true);
  let at = start + headerSize;
  const end = start + size;
  while (at + 8 <= end) {
    const type = v.getUint16(at, true);
    const chunkHeader = v.getUint16(at + 2, true);
    const chunkSize = v.getUint32(at + 4, true);
    if (chunkSize < 8 || at + chunkSize > end) break;
    if (type === TABLE_TYPE) {
      const typeId = u8[at + 8];
      const flags = u8[at + 9];
      const entryCount = v.getUint32(at + 12, true);
      const entriesStart = v.getUint32(at + 16, true);
      const cfg = at + 20;
      const language = String.fromCharCode(u8[cfg + 8] || 0x20, u8[cfg + 9] || 0x20).trim();
      const density = v.getUint16(cfg + 14, true);
      const sparse = (flags & 0x01) !== 0;
      const offset16 = (flags & 0x02) !== 0;
      const offsetsAt = at + chunkHeader;
      const readOne = (index, offset) => {
        const e = at + entriesStart + offset;
        if (e + 8 > at + chunkSize) return;
        const eSize = v.getUint16(e, true);
        const eFlags = v.getUint16(e + 2, true);
        let dataType;
        let data;
        if (eFlags & 0x0008) {
          // Compact entry (Android 14+): type in the high byte of flags, data in place of the key.
          dataType = eFlags >> 8;
          data = v.getUint32(e + 4, true);
        } else {
          if (eFlags & 0x0001) return; // map / style entry, not a simple value
          const val = e + eSize;
          if (val + 8 > at + chunkSize) return;
          dataType = u8[val + 3];
          data = v.getUint32(val + 4, true);
        }
        const id = ((pkgId << 24) | (typeId << 16) | index) >>> 0;
        const value = typedValue(dataType, data, undefined, strings);
        if (!values.has(id)) values.set(id, []);
        values.get(id).push({ density, language, value });
      };
      if (sparse) {
        for (let i = 0; i < entryCount; i++) {
          const p = offsetsAt + i * 4;
          readOne(v.getUint16(p, true), v.getUint16(p + 2, true) * 4);
        }
      } else if (offset16) {
        for (let i = 0; i < entryCount; i++) {
          const o = v.getUint16(offsetsAt + i * 2, true);
          if (o !== 0xffff) readOne(i, o * 4);
        }
      } else {
        for (let i = 0; i < entryCount; i++) {
          const o = v.getUint32(offsetsAt + i * 4, true);
          if (o !== 0xffffffff) readOne(i, o);
        }
      }
    }
    at += chunkSize;
  }
}
