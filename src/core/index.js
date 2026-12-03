// Runtime neutral entry point: works in Node and in the browser.
//
//   const report = await inspect(source, { fileName });
//
// `source` is { size, read(offset, length) => Promise<Uint8Array> }. Use `bytesSource(u8)` for a buffer,
// `blobSource(file)` in a browser, or the Node file source in src/node/file-source.js.

import { inspectAndroid } from './android.js';
import { inspectIpa } from './ios.js';
import { InspectError, bytesSource, openZip } from './zip.js';

export { InspectError, bytesSource };
export { humanSize, renderMarkdown, renderText, sections, toJson } from './format.js';

export const VERSION = '0.1.0';

/** A browser File or Blob as a source. */
export function blobSource(blob) {
  return { size: blob.size, read: async (offset, length) => new Uint8Array(await blob.slice(offset, offset + length).arrayBuffer()) };
}

/** Detects the build type from the archive contents (the file extension is only a hint). */
export function detectFormat(zip, fileName = '') {
  const names = zip.entries;
  if (names.has('BundleConfig.pb') && names.has('base/manifest/AndroidManifest.xml')) return 'aab';
  if (names.has('AndroidManifest.xml')) return 'apk';
  for (const n of names.keys()) if (/^Payload\/[^/]+\.app\/Info\.plist$/.test(n)) return 'ipa';
  const ext = /\.(\w+)$/.exec(fileName)?.[1]?.toLowerCase();
  if (ext === 'apks' || ext === 'xapk') throw new InspectError(`.${ext} files are archives of several APKs. Unzip it and inspect base.apk instead.`);
  throw new InspectError('This archive is not an .ipa, .apk or .aab (no Payload/*.app, AndroidManifest.xml or BundleConfig.pb found).');
}

export async function inspect(source, { fileName = '', now = new Date(), icon = true } = {}) {
  const zip = await openZip(source);
  const format = detectFormat(zip, fileName);
  const opts = { format, fileSize: source.size, now, wantIcon: icon };
  const report = format === 'ipa' ? await inspectIpa(zip, opts) : await inspectAndroid(zip, opts);
  const order = { high: 0, medium: 1, low: 2 };
  report.warnings.sort((a, b) => order[a.level] - order[b.level]);
  return { tool: { name: 'ipa-apk-inspector', version: VERSION }, file: { name: fileName || null, size: source.size, format }, inspectedAt: now.toISOString(), ...report };
}
