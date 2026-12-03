// Small byte helpers shared by every parser. Runtime neutral: Uint8Array, DataView, TextDecoder only.

const utf8 = new TextDecoder('utf-8');
const utf16 = new TextDecoder('utf-16le');
const latin1 = new TextDecoder('latin1');

export function view(u8) {
  return new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
}

export function decodeUtf8(u8) {
  return utf8.decode(u8);
}

export function decodeUtf16(u8) {
  return utf16.decode(u8);
}

export function decodeLatin1(u8) {
  return latin1.decode(u8);
}

export function encodeUtf8(s) {
  return new TextEncoder().encode(s);
}

export function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function startsWith(u8, ascii, at = 0) {
  if (u8.length < at + ascii.length) return false;
  for (let i = 0; i < ascii.length; i++) if (u8[at + i] !== ascii.charCodeAt(i)) return false;
  return true;
}

/** Index of an ASCII needle in a byte array, or -1. */
export function indexOfAscii(u8, ascii, from = 0) {
  const first = ascii.charCodeAt(0);
  outer: for (let i = from; i <= u8.length - ascii.length; i++) {
    if (u8[i] !== first) continue;
    for (let j = 1; j < ascii.length; j++) if (u8[i + j] !== ascii.charCodeAt(j)) continue outer;
    return i;
  }
  return -1;
}

export function hex(u8, sep = '') {
  return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join(sep);
}

let crcTable = null;
export function crc32(u8, crc = 0) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  crc = ~crc >>> 0;
  for (let i = 0; i < u8.length; i++) crc = crcTable[(crc ^ u8[i]) & 0xff] ^ (crc >>> 8);
  return ~crc >>> 0;
}

async function streamThrough(u8, stream) {
  const out = new Response(new Blob([u8]).stream().pipeThrough(stream));
  return new Uint8Array(await out.arrayBuffer());
}

/** Raw deflate (no zlib header), as used in ZIP entries and CgBI PNGs. */
export function inflateRaw(u8) {
  return streamThrough(u8, new DecompressionStream('deflate-raw'));
}

/** zlib wrapped deflate, as used in normal PNG IDAT data. */
export function inflateZlib(u8) {
  return streamThrough(u8, new DecompressionStream('deflate'));
}

export function deflateZlib(u8) {
  return streamThrough(u8, new CompressionStream('deflate'));
}

/** SHA-256 / SHA-1 digest as lower case hex, or null when WebCrypto is not available. */
export async function digestHex(alg, u8) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  return hex(new Uint8Array(await subtle.digest(alg, u8)));
}
