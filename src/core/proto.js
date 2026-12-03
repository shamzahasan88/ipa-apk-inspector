// Protocol buffer formats inside an Android App Bundle: the manifest and other XML files are aapt2
// XmlNode messages, and resources.pb is an aapt2 ResourceTable message. Only the fields the report
// needs are decoded; field numbers follow aapt2's Resources.proto.

import { decodeUtf8, view } from './bytes.js';
import { InspectError } from './zip.js';

/** Splits a message into fields: { no, wire, num?, bytes? }. */
export function fields(u8) {
  const out = [];
  let at = 0;
  const varint = () => {
    let result = 0;
    let mul = 1;
    for (let i = 0; i < 10; i++) {
      if (at >= u8.length) throw new InspectError('A protocol buffer message is cut off.');
      const b = u8[at++];
      result += (b & 0x7f) * mul;
      if (!(b & 0x80)) return result;
      mul *= 128;
    }
    throw new InspectError('A protocol buffer number is malformed.');
  };
  while (at < u8.length) {
    const key = varint();
    const no = Math.floor(key / 8);
    const wire = key & 7;
    if (wire === 0) out.push({ no, wire, num: varint() });
    else if (wire === 2) {
      const len = varint();
      if (at + len > u8.length) throw new InspectError('A protocol buffer field is cut off.');
      out.push({ no, wire, bytes: u8.subarray(at, at + len) });
      at += len;
    } else if (wire === 5) {
      out.push({ no, wire, bytes: u8.subarray(at, at + 4) });
      at += 4;
    } else if (wire === 1) at += 8;
    else throw new InspectError('Unsupported protocol buffer wire type.');
  }
  return out;
}

const one = (f, no) => f.find((x) => x.no === no);
const all = (f, no) => f.filter((x) => x.no === no);
const str = (f, no) => {
  const x = one(f, no);
  return x?.bytes ? decodeUtf8(x.bytes) : null;
};
const num = (f, no) => one(f, no)?.num;

/** aapt2 Item message to the same value shapes the AXML parser returns. */
export function protoItem(u8) {
  const f = fields(u8);
  const ref = one(f, 1);
  if (ref?.bytes) {
    const rf = fields(ref.bytes);
    return { ref: (num(rf, 2) ?? 0) >>> 0, name: str(rf, 3) };
  }
  const s = one(f, 2) ?? one(f, 3) ?? one(f, 4);
  if (s?.bytes) return str(fields(s.bytes), 1) ?? '';
  const file = one(f, 5);
  if (file?.bytes) return { file: str(fields(file.bytes), 1) };
  const prim = one(f, 7);
  if (prim?.bytes) {
    const pf = fields(prim.bytes);
    const b = one(pf, 8);
    if (b) return b.num !== 0;
    const i = one(pf, 6) ?? one(pf, 7);
    if (i) return i.num | 0;
    const fl = one(pf, 3);
    if (fl?.bytes) return view(fl.bytes).getFloat32(0, true);
    const c = pf.find((x) => x.no >= 9 && x.no <= 14 && x.num !== undefined);
    if (c) return c.num >>> 0;
  }
  return null;
}

/** aapt2 XmlNode to { tag, attrs, children } (same shape as parseAxml). */
export function parseProtoXml(u8) {
  const node = fields(u8);
  const el = one(node, 1);
  if (!el?.bytes) throw new InspectError('The protocol buffer XML has no root element.');
  return element(el.bytes);
}

function element(u8) {
  const f = fields(u8);
  const out = { tag: str(f, 3) ?? '', attrs: {}, children: [] };
  for (const a of all(f, 4)) {
    const af = fields(a.bytes);
    const name = str(af, 2);
    if (!name) continue;
    const compiled = one(af, 6);
    let value = compiled?.bytes ? protoItem(compiled.bytes) : null;
    const raw = str(af, 3);
    if (value === null || (typeof value === 'string' && !value && raw)) value = raw;
    // Keep the written text when the compiled form is only a number for a string attribute.
    if (typeof value === 'number' && raw && !/^-?(0x)?[0-9a-f]+$/i.test(raw) && raw !== 'true' && raw !== 'false') value = raw;
    out.attrs[name] = value;
  }
  for (const c of all(f, 5)) {
    const cf = fields(c.bytes);
    const ce = one(cf, 1);
    if (ce?.bytes) out.children.push(element(ce.bytes));
    else if (one(cf, 2)?.bytes) out.text = (out.text ?? '') + str(cf, 2).trim();
  }
  return out;
}

/**
 * aapt2 ResourceTable (resources.pb). Returns { get(id), byName(type/name) } with values per
 * configuration in the same shape as parseArsc: [{ density, language, value }].
 */
export function parseResourceTable(u8) {
  const values = new Map();
  const names = new Map();
  for (const pkg of all(fields(u8), 2)) {
    const pf = fields(pkg.bytes);
    const pkgId = num(fields(one(pf, 1)?.bytes ?? new Uint8Array()), 1) ?? 0x7f;
    for (const type of all(pf, 3)) {
      const tf = fields(type.bytes);
      const typeId = num(fields(one(tf, 1)?.bytes ?? new Uint8Array()), 1) ?? 0;
      const typeName = str(tf, 2);
      for (const entry of all(tf, 3)) {
        const ef = fields(entry.bytes);
        const entryId = num(fields(one(ef, 1)?.bytes ?? new Uint8Array()), 1) ?? 0;
        const id = ((pkgId << 24) | (typeId << 16) | entryId) >>> 0;
        const entryName = str(ef, 2);
        if (typeName && entryName) names.set(`${typeName}/${entryName}`, id);
        const list = [];
        for (const cv of all(ef, 6)) {
          const cvf = fields(cv.bytes);
          const cfg = one(cvf, 1)?.bytes ? fields(one(cvf, 1).bytes) : [];
          const val = one(cvf, 2);
          if (!val?.bytes) continue;
          const item = one(fields(val.bytes), 4);
          if (!item?.bytes) continue;
          list.push({ density: num(cfg, 18) ?? 0, language: (str(cfg, 3) ?? '').split('-')[0], value: protoItem(item.bytes) });
        }
        if (list.length) values.set(id, list);
      }
    }
  }
  return { get: (id) => values.get(id >>> 0) ?? [], byName: (n) => names.get(n), size: values.size };
}
