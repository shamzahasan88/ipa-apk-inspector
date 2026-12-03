// Minimal ASN.1 DER/BER reader for X.509 certificates and PKCS#7 / CMS SignedData, enough to list the
// certificates in a signature file and to pull the signed content (the plist in a provisioning profile).
// Signatures are not verified: the report describes the build, it does not vouch for it.

import { concat, decodeLatin1, decodeUtf16, decodeUtf8, digestHex } from './bytes.js';
import { InspectError } from './zip.js';

/** One TLV: { tag, cls, constructed, start, headerLen, len, end, bytes }. Indefinite lengths are resolved. */
export function readTlv(u8, at = 0) {
  if (at + 2 > u8.length) throw new InspectError('ASN.1 data is cut off.');
  const first = u8[at];
  let p = at + 1;
  let tag = first & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    while (p < u8.length) {
      const b = u8[p++];
      tag = tag * 128 + (b & 0x7f);
      if (!(b & 0x80)) break;
    }
  }
  const lenByte = u8[p++];
  const constructed = (first & 0x20) !== 0;
  const cls = first >> 6;
  if (lenByte === 0x80) {
    // BER indefinite length: walk children until the end-of-contents marker.
    if (!constructed) throw new InspectError('ASN.1 indefinite length on a primitive value.');
    let q = p;
    for (;;) {
      if (q + 2 > u8.length) throw new InspectError('ASN.1 data is cut off.');
      if (u8[q] === 0 && u8[q + 1] === 0) break;
      q = readTlv(u8, q).end;
    }
    return { tag, cls, constructed, start: at, headerLen: p - at, len: q - p, end: q + 2, bytes: u8.subarray(p, q), indefinite: true };
  }
  let len = lenByte;
  if (lenByte & 0x80) {
    const n = lenByte & 0x7f;
    if (n > 6) throw new InspectError('ASN.1 length is too large.');
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + u8[p++];
  }
  if (p + len > u8.length) throw new InspectError('ASN.1 data is cut off.');
  return { tag, cls, constructed, start: at, headerLen: p - at, len, end: p + len, bytes: u8.subarray(p, p + len) };
}

export function children(tlv) {
  const out = [];
  let at = 0;
  while (at < tlv.bytes.length) {
    const c = readTlv(tlv.bytes, at);
    out.push(c);
    at = c.end;
  }
  return out;
}

export function oid(bytes) {
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let n = 0;
  for (let k = 1; k < bytes.length; k++) {
    n = n * 128 + (bytes[k] & 0x7f);
    if (!(bytes[k] & 0x80)) {
      parts.push(n);
      n = 0;
    }
  }
  return parts.join('.');
}

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const NAME_KEYS = { '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '0.9.2342.19200300.100.1.1': 'UID', '1.2.840.113549.1.9.1': 'emailAddress' };

function asn1String(tlv) {
  if (tlv.tag === 0x1e) {
    const swapped = new Uint8Array(tlv.bytes.length);
    for (let k = 0; k + 1 < tlv.bytes.length; k += 2) (swapped[k] = tlv.bytes[k + 1]), (swapped[k + 1] = tlv.bytes[k]);
    return decodeUtf16(swapped);
  }
  if (tlv.tag === 0x0c) return decodeUtf8(tlv.bytes);
  return decodeLatin1(tlv.bytes);
}

function name(tlv) {
  const parts = [];
  for (const rdn of children(tlv)) {
    for (const atv of children(rdn)) {
      const [type, value] = children(atv);
      if (!type || !value) continue;
      const id = oid(type.bytes);
      parts.push({ key: NAME_KEYS[id] ?? id, value: asn1String(value) });
    }
  }
  return parts;
}

function time(tlv) {
  const s = decodeLatin1(tlv.bytes);
  const m = (tlv.tag === 0x18 ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?/ : /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?/).exec(s);
  if (!m) return null;
  let year = Number(m[1]);
  if (m[1].length === 2) year += year >= 50 ? 1900 : 2000;
  return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)));
}

/** X.509 certificate facts from DER bytes. */
export async function parseCertificate(der) {
  const cert = readTlv(der);
  const tbs = children(cert)[0];
  let parts = children(tbs);
  if (parts[0]?.cls === 2 && parts[0].tag === 0) parts = parts.slice(1); // explicit version
  const [serial, , issuer, validity, subject] = parts;
  const [notBefore, notAfter] = children(validity);
  const subj = name(subject);
  const iss = name(issuer);
  const fmt = (n) => n.map((p) => `${p.key}=${p.value}`).join(', ');
  return {
    subject: fmt(subj),
    issuer: fmt(iss),
    commonName: subj.find((p) => p.key === 'CN')?.value ?? null,
    organizationalUnit: subj.find((p) => p.key === 'OU')?.value ?? null,
    serialNumber: Array.from(serial.bytes, (b) => b.toString(16).padStart(2, '0')).join(''),
    notBefore: time(notBefore)?.toISOString() ?? null,
    notAfter: time(notAfter)?.toISOString() ?? null,
    selfSigned: fmt(subj) === fmt(iss),
    sha256: await digestHex('SHA-256', der.subarray(0, cert.end)),
    sha1: await digestHex('SHA-1', der.subarray(0, cert.end)),
  };
}

/**
 * PKCS#7 / CMS SignedData: { certificates: [DER], content: Uint8Array | null }.
 * Used for META-INF/*.RSA|DSA|EC in APKs and for embedded.mobileprovision.
 */
export function parseSignedData(u8) {
  const ci = readTlv(u8);
  const [type, explicit] = children(ci);
  if (!type || oid(type.bytes) !== OID_SIGNED_DATA || !explicit) throw new InspectError('Not a PKCS#7 SignedData structure.');
  const sd = children(explicit)[0];
  const items = children(sd);
  const encap = items[2];
  let content = null;
  if (encap) {
    const ec = children(encap);
    const wrapped = ec[1];
    if (wrapped) {
      const inner = children(wrapped)[0];
      if (inner) content = inner.constructed ? concat(children(inner).map((c) => c.bytes)) : inner.bytes;
    }
  }
  const certificates = [];
  const certSet = items.find((t) => t.cls === 2 && t.tag === 0);
  if (certSet) {
    for (const c of children(certSet)) if (c.tag === 0x10 && c.cls === 0) certificates.push(certSet.bytes.subarray(c.start, c.end));
  }
  return { certificates, content };
}
