// APK signatures: the v2/v3 APK Signing Block (just before the ZIP central directory) and the
// v1 JAR signature (META-INF/*.RSA, *.DSA, *.EC). Certificates are listed; signatures are not verified.

import { decodeLatin1, view } from './bytes.js';
import { parseCertificate, parseSignedData } from './der.js';
import { readEntry } from './zip.js';

const MAGIC = 'APK Sig Block 42';
const BLOCK_IDS = {
  0x7109871a: 'v2',
  0xf05368c0: 'v3',
  0x1b93ad61: 'v3.1',
};
const SOURCE_STAMP_IDS = new Set([0x6dff800d, 0x2b09189e]);

/** Reads the APK Signing Block: { schemes: ['v2', 'v3'], certificates: [DER], sourceStamp } or null. */
export async function readSigningBlock(zip) {
  const { cdOffset, source } = zip;
  if (cdOffset < 32) return null;
  const footer = await source.read(cdOffset - 24, 24);
  if (decodeLatin1(footer.subarray(8, 24)) !== MAGIC) return null;
  const size = Number(view(footer).getBigUint64(0, true));
  const start = cdOffset - size - 8;
  if (start < 0 || size > 64 * 1024 * 1024) return null;
  const block = await source.read(start, size + 8);
  const v = view(block);
  const schemes = [];
  let certificates = [];
  let sourceStamp = false;
  let at = 8;
  const end = block.length - 24;
  while (at + 12 <= end) {
    const len = Number(v.getBigUint64(at, true));
    if (len < 4 || at + 8 + len > end) break;
    const id = v.getUint32(at + 8, true);
    const value = block.subarray(at + 12, at + 8 + len);
    const scheme = BLOCK_IDS[id];
    if (scheme) {
      schemes.push(scheme);
      if (!certificates.length) {
        try {
          certificates = signerCertificates(value);
        } catch {
          // A damaged scheme block still counts as present; the certificate is just unknown.
        }
      }
    }
    if (SOURCE_STAMP_IDS.has(id)) sourceStamp = true;
    at += 8 + len;
  }
  return { schemes, certificates, sourceStamp };
}

/** Length-prefixed sequence reader used throughout the v2/v3 format. */
function sequence(u8) {
  const v = view(u8);
  const out = [];
  let at = 0;
  while (at + 4 <= u8.length) {
    const len = v.getUint32(at, true);
    if (at + 4 + len > u8.length) break;
    out.push(u8.subarray(at + 4, at + 4 + len));
    at += 4 + len;
  }
  return out;
}

/** Certificates of the first signer: signers > signer > signed data > [digests, certificates, ...]. */
function signerCertificates(value) {
  const signers = sequence(value);
  const signers0 = signers.length ? sequence(signers[0]) : [];
  if (!signers0.length) return [];
  const signer = sequence(signers0[0]);
  const signedData = signer[0];
  if (!signedData) return [];
  const parts = sequence(signedData);
  return parts[1] ? sequence(parts[1]) : [];
}

/** v1 JAR signature files in META-INF. */
export function v1SignatureFiles(zip) {
  return [...zip.entries.keys()].filter((n) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(n));
}

/** Combined signing facts for an APK or AAB. */
export async function androidSigning(zip, { checkBlock = true } = {}) {
  const v1Files = v1SignatureFiles(zip);
  const block = checkBlock ? await readSigningBlock(zip) : null;
  const schemes = [];
  if (v1Files.length) schemes.push('v1');
  if (block) schemes.push(...block.schemes);
  let der = block?.certificates?.[0] ?? null;
  if (!der && v1Files.length) {
    try {
      const sd = parseSignedData(await readEntry(zip, v1Files[0], 1024 * 1024));
      der = sd.certificates[0] ?? null;
    } catch {
      der = null;
    }
  }
  let certificate = null;
  if (der) {
    try {
      certificate = await parseCertificate(der);
    } catch {
      certificate = null;
    }
  }
  return { schemes, signed: schemes.length > 0, sourceStamp: block?.sourceStamp ?? false, certificate };
}
