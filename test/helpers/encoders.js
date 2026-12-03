// Test-only encoders that build tiny but structurally real app files: ZIP, Android binary XML,
// resources.arsc, aapt2 protocol buffers, property lists, X.509 / PKCS#7, Mach-O and crushed PNGs.
// These use Node APIs freely; only the parsers under src/core must stay runtime neutral.

import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { crc32, deflateRawSync, deflateSync } from 'node:zlib';

const u16 = (n) => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n);
  return b;
};
const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};
const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};
const be32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
};
const pad4 = (b) => (b.length % 4 ? Buffer.concat([b, Buffer.alloc(4 - (b.length % 4))]) : b);

// ----- ZIP -----

/** entries: [{ name, data, store? }]; beforeCentralDirectory: bytes placed before the central directory. */
export function zip(entries, { beforeCentralDirectory = null } = {}) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const data = Buffer.from(e.data);
    const name = Buffer.from(e.name, 'utf8');
    const method = e.store ? 0 : 8;
    const body = method ? deflateRawSync(data) : data;
    const crc = crc32(data);
    const local = Buffer.concat([u32(0x04034b50), u16(20), u16(0x800), u16(method), u16(0), u16(0x21), u32(crc), u32(body.length), u32(data.length), u16(name.length), u16(0), name]);
    central.push(Buffer.concat([u32(0x02014b50), u16(20), u16(20), u16(0x800), u16(method), u16(0), u16(0x21), u32(crc), u32(body.length), u32(data.length), u16(name.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(offset), name]));
    locals.push(local, body);
    offset += local.length + body.length;
  }
  const pre = beforeCentralDirectory ? Buffer.from(beforeCentralDirectory) : Buffer.alloc(0);
  const cd = Buffer.concat(central);
  const cdOffset = offset + pre.length;
  const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(entries.length), u16(entries.length), u32(cd.length), u32(cdOffset), u16(0)]);
  return Buffer.concat([...locals, pre, cd, eocd]);
}

// ----- Android string pool, binary XML and resources.arsc -----

function stringPool(strings, { utf8 = false } = {}) {
  const offsets = [];
  const parts = [];
  let at = 0;
  for (const s of strings) {
    offsets.push(at);
    let enc;
    if (utf8) {
      const bytes = Buffer.from(s, 'utf8');
      const len16 = s.length;
      const lenPrefix = (n) => (n > 0x7f ? Buffer.from([0x80 | (n >> 8), n & 0xff]) : Buffer.from([n]));
      enc = Buffer.concat([lenPrefix(len16), lenPrefix(bytes.length), bytes, Buffer.from([0])]);
    } else {
      enc = Buffer.concat([u16(s.length), Buffer.from(s, 'utf16le'), u16(0)]);
    }
    parts.push(enc);
    at += enc.length;
  }
  const data = pad4(Buffer.concat(parts));
  const headerSize = 28;
  const stringsStart = headerSize + strings.length * 4;
  const size = stringsStart + data.length;
  return Buffer.concat([u16(0x0001), u16(headerSize), u32(size), u32(strings.length), u32(0), u32(utf8 ? 0x100 : 0), u32(stringsStart), u32(0), ...offsets.map(u32), data]);
}

export const ATTR_IDS = {
  label: 0x01010001,
  icon: 0x01010002,
  name: 0x01010003,
  permission: 0x01010006,
  protectionLevel: 0x01010009,
  enabled: 0x0101000e,
  debuggable: 0x0101000f,
  exported: 0x01010010,
  minSdkVersion: 0x0101020c,
  versionCode: 0x0101021b,
  versionName: 0x0101021c,
  targetSdkVersion: 0x01010270,
  maxSdkVersion: 0x01010271,
  allowBackup: 0x01010280,
  usesCleartextTraffic: 0x010104ec,
  networkSecurityConfig: 0x01010527,
  roundIcon: 0x0101052c,
  drawable: 0x01010199,
};
const ANDROID_NS = 'http://schemas.android.com/apk/res/android';

/**
 * Element tree to AXML. Nodes: { tag, attrs: { name: value }, children, text }.
 * Values: string, boolean, integer, { ref: id }. Attributes named in ATTR_IDS get the android namespace
 * and a resource map entry. `blankNames` writes empty attribute names, like some obfuscators do.
 */
export function axml(root, { utf8 = true, blankNames = false } = {}) {
  const attrNames = new Set();
  const others = new Set(['android', ANDROID_NS]);
  const walk = (n) => {
    others.add(n.tag);
    for (const k of Object.keys(n.attrs ?? {})) (ATTR_IDS[k] ? attrNames : others).add(k);
    for (const [, v] of Object.entries(n.attrs ?? {})) if (typeof v === 'string') others.add(v);
    if (n.text) others.add(n.text);
    for (const c of n.children ?? []) walk(c);
  };
  walk(root);
  const resNames = [...attrNames];
  const strings = [...resNames.map((n) => (blankNames ? '' : n)), ...[...others].filter((s) => !attrNames.has(s))];
  const idx = (s) => {
    const i = strings.indexOf(s, resNames.length);
    return i >= 0 ? i : strings.indexOf(s);
  };
  const attrIdx = (k) => (ATTR_IDS[k] ? resNames.indexOf(k) : idx(k));
  const nsIdx = idx(ANDROID_NS);
  const chunks = [];
  const node = (type, ext) => {
    const header = Buffer.concat([u16(type), u16(16), u32(16 + ext.length), u32(1), u32(0xffffffff)]);
    return Buffer.concat([header, ext]);
  };
  chunks.push(node(0x0100, Buffer.concat([u32(idx('android')), u32(nsIdx)])));
  const emit = (n) => {
    const entries = Object.entries(n.attrs ?? {});
    const attrs = entries.map(([k, v]) => {
      let raw = 0xffffffff;
      let type;
      let data;
      if (typeof v === 'string') (type = 0x03), (data = idx(v)), (raw = idx(v));
      else if (typeof v === 'boolean') (type = 0x12), (data = v ? 0xffffffff : 0);
      else if (typeof v === 'number') (type = 0x10), (data = v);
      else (type = 0x01), (data = v.ref);
      return Buffer.concat([u32(ATTR_IDS[k] ? nsIdx : 0xffffffff), u32(attrIdx(k)), u32(raw), u16(8), Buffer.from([0, type]), u32(data)]);
    });
    chunks.push(node(0x0102, Buffer.concat([u32(0xffffffff), u32(idx(n.tag)), u16(20), u16(20), u16(attrs.length), u16(0), u16(0), u16(0), ...attrs])));
    if (n.text) chunks.push(node(0x0104, Buffer.concat([u32(idx(n.text)), u16(8), Buffer.from([0, 0]), u32(0)])));
    for (const c of n.children ?? []) emit(c);
    chunks.push(node(0x0103, Buffer.concat([u32(0xffffffff), u32(idx(n.tag))])));
  };
  emit(root);
  chunks.push(node(0x0101, Buffer.concat([u32(idx('android')), u32(nsIdx)])));
  const pool = stringPool(strings, { utf8 });
  const resMap = Buffer.concat([u16(0x0180), u16(8), u32(8 + resNames.length * 4), ...resNames.map((n) => u32(ATTR_IDS[n]))]);
  const body = Buffer.concat([pool, resMap, ...chunks]);
  return Buffer.concat([u16(0x0003), u16(8), u32(8 + body.length), body]);
}

/**
 * resources.arsc with one package (0x7f).
 * types: [{ id, name, entries: [{ name, values: [{ density, language, value }] }] }]
 * value: string (stored in the global pool) or { ref }.
 */
export function arsc(types, { packageName = 'com.example.demo' } = {}) {
  const globals = [];
  const gIdx = (s) => {
    let i = globals.indexOf(s);
    if (i < 0) i = globals.push(s) - 1;
    return i;
  };
  const typeNames = types.map((t) => t.name);
  const keyNames = [];
  for (const t of types) for (const e of t.entries) if (!keyNames.includes(e.name)) keyNames.push(e.name);
  const typeChunks = [];
  for (const t of types) {
    const configs = new Map();
    t.entries.forEach((e, ei) => {
      for (const v of e.values) {
        const key = `${v.density ?? 0}|${v.language ?? ''}`;
        if (!configs.has(key)) configs.set(key, { density: v.density ?? 0, language: v.language ?? '', items: new Map() });
        configs.get(key).items.set(ei, { key: keyNames.indexOf(e.name), value: v.value });
      }
    });
    typeChunks.push(Buffer.concat([u16(0x0202), u16(16), u32(16 + t.entries.length * 4), Buffer.from([t.id, 0, 0, 0]), u32(t.entries.length), ...t.entries.map(() => u32(0))]));
    for (const cfg of configs.values()) {
      const config = Buffer.alloc(64);
      config.writeUInt32LE(64, 0);
      if (cfg.language) config.write(cfg.language.slice(0, 2), 8, 'latin1');
      config.writeUInt16LE(cfg.density, 14);
      const offsets = [];
      const bodies = [];
      let at = 0;
      for (let i = 0; i < t.entries.length; i++) {
        const item = cfg.items.get(i);
        if (!item) {
          offsets.push(0xffffffff);
          continue;
        }
        offsets.push(at);
        const isRef = typeof item.value === 'object';
        const val = Buffer.concat([u16(8), Buffer.from([0, isRef ? 0x01 : 0x03]), u32(isRef ? item.value.ref : gIdx(item.value))]);
        const entry = Buffer.concat([u16(8), u16(0), u32(item.key), val]);
        bodies.push(entry);
        at += entry.length;
      }
      const headerSize = 20 + 64;
      const entriesStart = headerSize + offsets.length * 4;
      const body = Buffer.concat(bodies);
      typeChunks.push(Buffer.concat([u16(0x0201), u16(headerSize), u32(entriesStart + body.length), Buffer.from([t.id, 0, 0, 0]), u32(offsets.length), u32(entriesStart), config, ...offsets.map(u32), body]));
    }
  }
  const typePool = stringPool(typeNames);
  const keyPool = stringPool(keyNames);
  const name = Buffer.alloc(256);
  name.write(packageName, 0, 'utf16le');
  const headerSize = 288;
  const pkgBody = Buffer.concat([typePool, keyPool, ...typeChunks]);
  const pkg = Buffer.concat([u16(0x0200), u16(headerSize), u32(headerSize + pkgBody.length), u32(0x7f), name, u32(headerSize), u32(typeNames.length), u32(headerSize + typePool.length), u32(keyNames.length), u32(0), pkgBody]);
  const pool = stringPool(globals, { utf8: true });
  return Buffer.concat([u16(0x0002), u16(12), u32(12 + pool.length + pkg.length), u32(1), pool, pkg]);
}

// ----- protocol buffers (aapt2 formats) -----

function varint(n) {
  const out = [];
  let v = BigInt(n);
  if (v < 0n) v += 1n << 64n;
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return Buffer.from(out);
}
export const pb = {
  int: (no, n) => Buffer.concat([varint(no * 8), varint(n)]),
  bytes: (no, b) => Buffer.concat([varint(no * 8 + 2), varint(b.length), Buffer.from(b)]),
  str: (no, s) => pb.bytes(no, Buffer.from(s, 'utf8')),
  msg: (no, ...parts) => pb.bytes(no, Buffer.concat(parts)),
};

/** Element tree to an aapt2 XmlNode. Values like axml(); refs may carry a name. */
export function protoXml(root) {
  const element = (n) => {
    const parts = [pb.str(3, n.tag)];
    for (const [k, v] of Object.entries(n.attrs ?? {})) {
      const a = [];
      if (ATTR_IDS[k]) a.push(pb.str(1, ANDROID_NS));
      a.push(pb.str(2, k));
      if (typeof v === 'string') a.push(pb.str(3, v));
      else if (typeof v === 'boolean') a.push(pb.str(3, String(v)), pb.msg(6, pb.msg(7, pb.int(8, v ? 1 : 0))));
      else if (typeof v === 'number') a.push(pb.str(3, String(v)), pb.msg(6, pb.msg(7, pb.int(6, v))));
      else a.push(pb.str(3, v.name ? `@${v.name}` : ''), pb.msg(6, pb.msg(1, pb.int(2, v.ref), ...(v.name ? [pb.str(3, v.name)] : []))));
      if (ATTR_IDS[k]) a.push(pb.int(5, ATTR_IDS[k]));
      parts.push(pb.msg(4, ...a));
    }
    for (const c of n.children ?? []) parts.push(pb.msg(5, pb.msg(1, ...element(c))));
    if (n.text) parts.push(pb.msg(5, pb.str(2, n.text)));
    return parts;
  };
  return pb.msg(1, ...element(root));
}

/** aapt2 ResourceTable. types like arsc(); file values are { file: 'res/...' }. */
export function protoResourceTable(types, { packageName = 'com.example.demo' } = {}) {
  const typeMsgs = types.map((t) =>
    pb.msg(
      3,
      pb.msg(1, pb.int(1, t.id)),
      pb.str(2, t.name),
      ...t.entries.map((e, i) =>
        pb.msg(
          3,
          pb.msg(1, pb.int(1, i)),
          pb.str(2, e.name),
          ...e.values.map((v) => {
            const item = typeof v.value === 'string' ? pb.msg(2, pb.str(1, v.value)) : v.value.file ? pb.msg(5, pb.str(1, v.value.file)) : pb.msg(1, pb.int(2, v.value.ref));
            const cfg = Buffer.concat([...(v.language ? [pb.str(3, v.language)] : []), ...(v.density ? [pb.int(18, v.density)] : [])]);
            return pb.msg(6, pb.bytes(1, cfg), pb.msg(2, pb.bytes(4, item)));
          }),
        ),
      ),
    ),
  );
  return pb.msg(2, pb.msg(1, pb.int(1, 0x7f)), pb.str(2, packageName), ...typeMsgs);
}

// ----- property lists -----

export function xmlPlist(value) {
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const enc = (v, ind) => {
    const pad = '\t'.repeat(ind);
    if (v === true) return `${pad}<true/>`;
    if (v === false) return `${pad}<false/>`;
    if (typeof v === 'number') return Number.isInteger(v) ? `${pad}<integer>${v}</integer>` : `${pad}<real>${v}</real>`;
    if (typeof v === 'string') return `${pad}<string>${esc(v)}</string>`;
    if (v instanceof Date) return `${pad}<date>${v.toISOString().replace(/\.\d{3}Z$/, 'Z')}</date>`;
    if (v instanceof Uint8Array) return `${pad}<data>\n${pad}${Buffer.from(v).toString('base64').replace(/(.{68})/g, `$1\n${pad}`)}\n${pad}</data>`;
    if (Array.isArray(v)) return v.length ? `${pad}<array>\n${v.map((x) => enc(x, ind + 1)).join('\n')}\n${pad}</array>` : `${pad}<array/>`;
    const keys = Object.keys(v);
    if (!keys.length) return `${pad}<dict/>`;
    return `${pad}<dict>\n${keys.map((k) => `${pad}\t<key>${esc(k)}</key>\n${enc(v[k], ind + 1)}`).join('\n')}\n${pad}</dict>`;
  };
  return Buffer.from(`<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n${enc(value, 0)}\n</plist>\n`, 'utf8');
}

export function binaryPlist(value) {
  const objects = [];
  const add = (v) => {
    const i = objects.length;
    objects.push(null);
    let enc;
    const marker = (kind, len) => (len < 15 ? Buffer.from([(kind << 4) | len]) : Buffer.concat([Buffer.from([(kind << 4) | 0xf, 0x12]), be32(len)]));
    if (v === true || v === false) enc = Buffer.from([v ? 0x09 : 0x08]);
    else if (typeof v === 'number' && Number.isInteger(v)) {
      const b = Buffer.alloc(8);
      b.writeBigInt64BE(BigInt(v));
      enc = Buffer.concat([Buffer.from([0x13]), b]);
    } else if (typeof v === 'number') {
      const b = Buffer.alloc(8);
      b.writeDoubleBE(v);
      enc = Buffer.concat([Buffer.from([0x23]), b]);
    } else if (v instanceof Date) {
      const b = Buffer.alloc(8);
      b.writeDoubleBE(v.getTime() / 1000 - 978307200);
      enc = Buffer.concat([Buffer.from([0x33]), b]);
    } else if (v instanceof Uint8Array) enc = Buffer.concat([marker(0x4, v.length), Buffer.from(v)]);
    else if (typeof v === 'string') {
      // eslint-disable-next-line no-control-regex
      if (/^[\x00-\x7f]*$/.test(v)) enc = Buffer.concat([marker(0x5, v.length), Buffer.from(v, 'latin1')]);
      else {
        const le = Buffer.from(v, 'utf16le');
        for (let k = 0; k < le.length; k += 2) [le[k], le[k + 1]] = [le[k + 1], le[k]];
        enc = Buffer.concat([marker(0x6, v.length), le]);
      }
    } else if (Array.isArray(v)) {
      const refs = v.map(add);
      enc = Buffer.concat([marker(0xa, refs.length), ...refs.map((r) => Buffer.from([r >> 8, r & 0xff]))]);
    } else {
      const keys = Object.keys(v);
      const kr = keys.map(add);
      const vr = keys.map((k) => add(v[k]));
      enc = Buffer.concat([marker(0xd, keys.length), ...[...kr, ...vr].map((r) => Buffer.from([r >> 8, r & 0xff]))]);
    }
    objects[i] = enc;
    return i;
  };
  add(value);
  const head = Buffer.from('bplist00', 'latin1');
  const offsets = [];
  let at = head.length;
  for (const o of objects) {
    offsets.push(at);
    at += o.length;
  }
  const table = Buffer.concat(offsets.map(be32));
  const trailer = Buffer.alloc(32);
  trailer[6] = 4;
  trailer[7] = 2;
  trailer.writeBigUInt64BE(BigInt(objects.length), 8);
  trailer.writeBigUInt64BE(0n, 16);
  trailer.writeBigUInt64BE(BigInt(at), 24);
  return Buffer.concat([head, ...objects, table, trailer]);
}

// ----- DER, X.509 and PKCS#7 -----

function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
export const der = {
  tlv: (tag, body) => Buffer.concat([Buffer.from([tag]), derLen(body.length), body]),
  seq: (...xs) => der.tlv(0x30, Buffer.concat(xs)),
  set: (...xs) => der.tlv(0x31, Buffer.concat(xs)),
  int: (n) => der.tlv(0x02, Buffer.from([n])),
  oid: (s) => {
    const p = s.split('.').map(Number);
    const out = [p[0] * 40 + p[1]];
    for (const n of p.slice(2)) {
      const b = [n & 0x7f];
      let v = n >> 7;
      while (v) (b.unshift((v & 0x7f) | 0x80)), (v >>= 7);
      out.push(...b);
    }
    return der.tlv(0x06, Buffer.from(out));
  },
  utf8: (s) => der.tlv(0x0c, Buffer.from(s, 'utf8')),
  // UTCTime before 2050, GeneralizedTime after, as RFC 5280 requires.
  time: (d) => {
    const s = d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
    return d.getUTCFullYear() < 2050 ? der.tlv(0x17, Buffer.from(s.slice(2), 'latin1')) : der.tlv(0x18, Buffer.from(s, 'latin1'));
  },
  octets: (b) => der.tlv(0x04, Buffer.from(b)),
  bits: (b) => der.tlv(0x03, Buffer.concat([Buffer.from([0]), b])),
  ctx: (n, body) => der.tlv(0xa0 | n, body),
};

const NAME_OIDS = { CN: '2.5.4.3', OU: '2.5.4.11', O: '2.5.4.10', C: '2.5.4.6' };
const dn = (parts) => der.seq(...Object.entries(parts).map(([k, v]) => der.set(der.seq(der.oid(NAME_OIDS[k]), der.utf8(v)))));

/** Self-signed ECDSA P-256 certificate. Returns { der, sha256 }. */
export function certificate({ subject, notBefore, notAfter, serial = 7 }) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const alg = der.seq(der.oid('1.2.840.10045.4.3.2'));
  const name = dn(subject);
  const tbs = der.seq(der.ctx(0, der.int(2)), der.int(serial), alg, name, der.seq(der.time(notBefore), der.time(notAfter)), name, publicKey.export({ type: 'spki', format: 'der' }));
  const sig = sign('sha256', tbs, privateKey);
  const cert = der.seq(tbs, alg, der.bits(sig));
  return { der: cert, sha256: createHash('sha256').update(cert).digest('hex') };
}

/** PKCS#7 SignedData with the given certificates and optional encapsulated content (no signer infos). */
export function signedData(certs, content = null) {
  const encap = content ? der.seq(der.oid('1.2.840.113549.1.7.1'), der.ctx(0, der.octets(content))) : der.seq(der.oid('1.2.840.113549.1.7.1'));
  const sd = der.seq(der.int(1), der.set(der.seq(der.oid('2.16.840.1.101.3.4.2.1'))), encap, der.ctx(0, Buffer.concat(certs)), der.set());
  return der.seq(der.oid('1.2.840.113549.1.7.2'), der.ctx(0, sd));
}

// ----- APK Signing Block -----

const lp = (b) => Buffer.concat([u32(b.length), b]);

/** Signing block with v2 and/or v3 entries carrying one certificate each. */
export function apkSigningBlock(certDer, { schemes = ['v2', 'v3'] } = {}) {
  const ids = { v2: 0x7109871a, v3: 0xf05368c0 };
  const signedData = Buffer.concat([lp(Buffer.alloc(0)), lp(lp(certDer)), lp(Buffer.alloc(0))]);
  const signer = Buffer.concat([lp(signedData), lp(Buffer.alloc(0)), lp(Buffer.alloc(0))]);
  const value = lp(lp(signer));
  const pairs = Buffer.concat(schemes.map((s) => Buffer.concat([u64(4 + value.length), u32(ids[s]), value])));
  const size = pairs.length + 8 + 16;
  return Buffer.concat([u64(size), pairs, u64(size), Buffer.from('APK Sig Block 42', 'latin1')]);
}

// ----- Mach-O -----

/** Thin arm64 executable with a code signature that holds the entitlements plist. */
export function machO(entitlementsXml) {
  const entBlob = Buffer.concat([be32(0xfade7171), be32(8 + entitlementsXml.length), entitlementsXml]);
  const superBlob = Buffer.concat([be32(0xfade0cc0), be32(20 + entBlob.length), be32(1), be32(5), be32(20), entBlob]);
  const header = Buffer.concat([u32(0xfeedfacf), u32(0x0100000c), u32(0), u32(2), u32(1), u32(16), u32(0), u32(0)]);
  const dataoff = 32 + 16 + 16;
  const cmd = Buffer.concat([u32(0x1d), u32(16), u32(dataoff), u32(superBlob.length)]);
  return Buffer.concat([header, cmd, Buffer.alloc(16), superBlob]);
}

// ----- PNG -----

function pngChunk(type, data) {
  const t = Buffer.from(type, 'latin1');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])));
  return Buffer.concat([len, t, data, crc]);
}

/** RGBA pixel buffer of a simple pattern with partial transparency. */
export function pattern(w, h) {
  const px = Buffer.alloc(w * h * 4);
  for (let y = 0; y < h; y++)
    for (let x = 0; x < w; x++) {
      const i = (y * w + x) * 4;
      px[i] = (x * 255) / (w - 1);
      px[i + 1] = (y * 255) / (h - 1);
      px[i + 2] = 200;
      px[i + 3] = x < w / 2 ? 255 : 128;
    }
  return px;
}

export function png(w, h, rgba = pattern(w, h), { crushed = false } = {}) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const stride = w * 4;
  const raw = Buffer.alloc((stride + 1) * h);
  for (let y = 0; y < h; y++) {
    const row = Buffer.from(rgba.subarray(y * stride, (y + 1) * stride));
    if (crushed) {
      for (let i = 0; i < row.length; i += 4) {
        const [r, g, b, a] = row.subarray(i, i + 4);
        row[i] = Math.round((b * a) / 255);
        row[i + 1] = Math.round((g * a) / 255);
        row[i + 2] = Math.round((r * a) / 255);
      }
    }
    raw[y * (stride + 1)] = y % 2; // alternate filter None and Sub
    if (y % 2) {
      for (let x = 0; x < stride; x++) raw[y * (stride + 1) + 1 + x] = (row[x] - (x >= 4 ? row[x - 4] : 0)) & 0xff;
    } else row.copy(raw, y * (stride + 1) + 1);
  }
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const parts = [sig];
  if (crushed) parts.push(pngChunk('CgBI', Buffer.from([0x50, 0x00, 0x20, 0x06])));
  parts.push(pngChunk('IHDR', ihdr), pngChunk('IDAT', crushed ? deflateRawSync(raw) : deflateSync(raw)), pngChunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(parts);
}
