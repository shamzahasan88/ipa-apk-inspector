// Property lists: XML (text) and binary (bplist00). Dates become Date, data becomes Uint8Array.

import { decodeUtf16, decodeUtf8, startsWith, view } from './bytes.js';
import { InspectError } from './zip.js';

export function parsePlist(u8) {
  if (startsWith(u8, 'bplist00')) return parseBinaryPlist(u8);
  let text = decodeUtf8(u8);
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  return parseXmlPlist(text);
}

// ----- XML -----

function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, e) => {
    if (e[0] === '#') return String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[e.toLowerCase()];
  });
}

function base64ToBytes(s) {
  const clean = s.replace(/[^A-Za-z0-9+/=]/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function parseXmlPlist(text) {
  // Tokenize into tags and text; comments, doctype and processing instructions are dropped.
  const tokens = [];
  const re = /<!--[\s\S]*?-->|<!\[CDATA\[([\s\S]*?)\]\]>|<![^>]*>|<\?[\s\S]*?\?>|<(\/?)([A-Za-z_][\w.-]*)[^>]*?(\/?)>|([^<]+)/g;
  let m;
  while ((m = re.exec(text))) {
    if (m[1] !== undefined) tokens.push({ text: m[1] });
    else if (m[3]) tokens.push({ tag: m[3], close: m[2] === '/', empty: m[4] === '/' });
    else if (m[5] !== undefined) tokens.push({ text: decodeEntities(m[5]) });
  }
  let i = 0;
  const skipText = () => {
    while (i < tokens.length && tokens[i].text !== undefined) i++;
  };
  const readText = (tag) => {
    let s = '';
    while (i < tokens.length && tokens[i].text !== undefined) s += tokens[i++].text;
    if (tokens[i]?.tag === tag && tokens[i].close) i++;
    return s;
  };
  const value = () => {
    skipText();
    const t = tokens[i++];
    if (!t || t.close) throw new InspectError('The XML property list is malformed.');
    if (t.empty) {
      if (t.tag === 'true') return true;
      if (t.tag === 'false') return false;
      if (t.tag === 'dict') return {};
      if (t.tag === 'array') return [];
      if (t.tag === 'string') return '';
      if (t.tag === 'data') return new Uint8Array();
      return null;
    }
    switch (t.tag) {
      case 'plist': {
        const v = value();
        skipText();
        if (tokens[i]?.tag === 'plist' && tokens[i].close) i++;
        return v;
      }
      case 'dict': {
        const out = {};
        for (;;) {
          skipText();
          const k = tokens[i];
          if (!k) throw new InspectError('The XML property list dictionary is not closed.');
          if (k.tag === 'dict' && k.close) {
            i++;
            return out;
          }
          if (k.tag !== 'key') throw new InspectError('The XML property list dictionary is malformed.');
          i++;
          const key = k.empty ? '' : readText('key');
          out[key] = value();
        }
      }
      case 'array': {
        const out = [];
        for (;;) {
          skipText();
          const k = tokens[i];
          if (!k) throw new InspectError('The XML property list array is not closed.');
          if (k.tag === 'array' && k.close) {
            i++;
            return out;
          }
          out.push(value());
        }
      }
      case 'string':
        return readText('string');
      case 'integer':
        return Number(readText('integer').trim());
      case 'real':
        return Number(readText('real').trim());
      case 'date':
        return new Date(readText('date').trim());
      case 'data':
        return base64ToBytes(readText('data'));
      case 'true':
        readText('true');
        return true;
      case 'false':
        readText('false');
        return false;
      default:
        readText(t.tag);
        return null;
    }
  };
  return value();
}

// ----- binary -----

export function parseBinaryPlist(u8) {
  const v = view(u8);
  if (u8.length < 40) throw new InspectError('The binary property list is too short.');
  const t = u8.length - 32;
  const offsetSize = u8[t + 6];
  const refSize = u8[t + 7];
  const numObjects = Number(v.getBigUint64(t + 8, false));
  const top = Number(v.getBigUint64(t + 16, false));
  const tableOffset = Number(v.getBigUint64(t + 24, false));
  if (tableOffset + numObjects * offsetSize > u8.length) throw new InspectError('The binary property list offset table is damaged.');
  const uint = (at, size) => {
    let n = 0;
    for (let k = 0; k < size; k++) n = n * 256 + u8[at + k];
    return n;
  };
  const offsets = new Array(numObjects);
  for (let k = 0; k < numObjects; k++) offsets[k] = uint(tableOffset + k * offsetSize, offsetSize);
  let depth = 0;

  const read = (ref) => {
    if (ref >= numObjects) throw new InspectError('The binary property list has a bad reference.');
    if (++depth > 256) throw new InspectError('The binary property list is nested too deeply.');
    try {
      return object(offsets[ref]);
    } finally {
      depth--;
    }
  };
  const length = (at, info) => {
    if (info !== 0x0f) return [info, at + 1];
    const marker = u8[at + 1];
    const size = 1 << (marker & 0x0f);
    return [uint(at + 2, size), at + 2 + size];
  };
  const object = (at) => {
    const marker = u8[at];
    const kind = marker >> 4;
    const info = marker & 0x0f;
    switch (kind) {
      case 0x0:
        return info === 0x08 ? false : info === 0x09 ? true : null;
      case 0x1: {
        const size = 1 << info;
        if (size === 8) return Number(v.getBigInt64(at + 1, false));
        if (size === 16) return Number(v.getBigInt64(at + 9, false));
        return uint(at + 1, size);
      }
      case 0x2:
        return info === 2 ? v.getFloat32(at + 1, false) : v.getFloat64(at + 1, false);
      case 0x3:
        return new Date((v.getFloat64(at + 1, false) + 978307200) * 1000);
      case 0x4: {
        const [len, p] = length(at, info);
        return u8.slice(p, p + len);
      }
      case 0x5: {
        const [len, p] = length(at, info);
        let s = '';
        for (let k = 0; k < len; k++) s += String.fromCharCode(u8[p + k]);
        return s;
      }
      case 0x6: {
        const [len, p] = length(at, info);
        return decodeUtf16BE(u8.subarray(p, p + len * 2));
      }
      case 0x8:
        return uint(at + 1, info + 1);
      case 0xa:
      case 0xc: {
        const [len, p] = length(at, info);
        const out = [];
        for (let k = 0; k < len; k++) out.push(read(uint(p + k * refSize, refSize)));
        return out;
      }
      case 0xd: {
        const [len, p] = length(at, info);
        const out = {};
        for (let k = 0; k < len; k++) {
          const key = read(uint(p + k * refSize, refSize));
          out[String(key)] = read(uint(p + (len + k) * refSize, refSize));
        }
        return out;
      }
      default:
        throw new InspectError(`The binary property list has an unknown object type 0x${marker.toString(16)}.`);
    }
  };
  return read(top);
}

function decodeUtf16BE(u8) {
  const swapped = new Uint8Array(u8.length);
  for (let k = 0; k + 1 < u8.length; k += 2) {
    swapped[k] = u8[k + 1];
    swapped[k + 1] = u8[k];
  }
  return decodeUtf16(swapped);
}
