import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseArsc, parseAxml } from '../src/core/axml.js';
import { parseCertificate, parseSignedData } from '../src/core/der.js';
import { xcodeVersion } from '../src/core/ios.js';
import { machoEntitlements, machoSlices } from '../src/core/macho.js';
import { parseBinaryPlist, parsePlist, parseXmlPlist } from '../src/core/plist.js';
import { decodePng, pngInfo, uncrushPng } from '../src/core/png.js';
import { parseProtoXml, parseResourceTable } from '../src/core/proto.js';
import { bytesSource, openZip, readEntry } from '../src/core/zip.js';
import { arsc, axml, binaryPlist, certificate, machO, pattern, png, protoResourceTable, protoXml, signedData, xmlPlist, zip } from './helpers/encoders.js';

const sample = {
  name: 'Example Demo',
  unicode: 'Café 日本',
  n: 42,
  neg: -7,
  real: 1.5,
  yes: true,
  no: false,
  when: new Date('2026-01-02T03:04:05Z'),
  data: new Uint8Array([1, 2, 3, 250]),
  list: ['a', { nested: ['b'] }],
  empty: {},
};

test('XML property list round trip', () => {
  const p = parseXmlPlist(xmlPlist(sample).toString('utf8'));
  assert.equal(p.name, 'Example Demo');
  assert.equal(p.unicode, sample.unicode);
  assert.equal(p.n, 42);
  assert.equal(p.neg, -7);
  assert.equal(p.real, 1.5);
  assert.equal(p.yes, true);
  assert.equal(p.no, false);
  assert.equal(p.when.toISOString(), '2026-01-02T03:04:05.000Z');
  assert.deepEqual([...p.data], [1, 2, 3, 250]);
  assert.deepEqual(p.list, ['a', { nested: ['b'] }]);
  assert.deepEqual(p.empty, {});
});

test('binary property list round trip', () => {
  const p = parseBinaryPlist(binaryPlist(sample));
  assert.equal(p.name, 'Example Demo');
  assert.equal(p.unicode, sample.unicode);
  assert.equal(p.n, 42);
  assert.equal(p.neg, -7);
  assert.equal(p.yes, true);
  assert.equal(p.when.toISOString(), '2026-01-02T03:04:05.000Z');
  assert.deepEqual([...p.data], [1, 2, 3, 250]);
  assert.deepEqual(p.list, ['a', { nested: ['b'] }]);
});

test('parsePlist detects the format and handles entities and comments', () => {
  const xml = '<?xml version="1.0"?><!-- c --><plist version="1.0"><dict><key>a&amp;b</key><string>x &lt; y</string><key>e</key><string/></dict></plist>';
  assert.deepEqual(parsePlist(new TextEncoder().encode(xml)), { 'a&b': 'x < y', e: '' });
  assert.equal(parsePlist(binaryPlist({ k: 1 })).k, 1);
});

test('AXML with UTF-8 and UTF-16 string pools', () => {
  for (const utf8 of [true, false]) {
    const tree = parseAxml(
      axml(
        { tag: 'manifest', attrs: { package: 'com.example.demo', versionCode: 5 }, children: [{ tag: 'application', attrs: { debuggable: true, label: { ref: 0x7f020000 } }, children: [] }] },
        { utf8 },
      ),
    );
    assert.equal(tree.tag, 'manifest');
    assert.equal(tree.attrs.package, 'com.example.demo');
    assert.equal(tree.attrs.versionCode, 5);
    assert.equal(tree.children[0].attrs.debuggable, true);
    assert.deepEqual(tree.children[0].attrs.label, { ref: 0x7f020000 });
  }
});

test('AXML attribute names come from the resource map when blanked', () => {
  const tree = parseAxml(axml({ tag: 'manifest', attrs: { versionName: '2.0', package: 'com.example.x' }, children: [] }, { blankNames: true }));
  assert.equal(tree.attrs.versionName, '2.0');
  assert.equal(tree.attrs.package, 'com.example.x');
});

test('resources.arsc lookup by id and configuration', () => {
  const t = parseArsc(
    arsc([
      { id: 1, name: 'mipmap', entries: [{ name: 'ic', values: [{ density: 160, value: 'res/a.png' }, { density: 640, value: 'res/b.png' }] }] },
      { id: 2, name: 'string', entries: [{ name: 'x', values: [] }, { name: 'app', values: [{ value: 'Hello' }, { language: 'fr', value: 'Bonjour' }] }] },
    ]),
  );
  assert.deepEqual(
    t.get(0x7f010000).map((v) => [v.density, v.value]),
    [
      [160, 'res/a.png'],
      [640, 'res/b.png'],
    ],
  );
  const app = t.get(0x7f020001);
  assert.equal(app.find((v) => !v.language).value, 'Hello');
  assert.equal(app.find((v) => v.language === 'fr').value, 'Bonjour');
  assert.deepEqual(t.get(0x7f020000), []);
});

test('protocol buffer XML and resource table', () => {
  const tree = parseProtoXml(protoXml({ tag: 'manifest', attrs: { package: 'com.example.demo', versionCode: 9, debuggable: false, icon: { ref: 0x7f010000, name: 'mipmap/ic' } }, children: [{ tag: 'domain', attrs: {}, text: 'example.com' }] }));
  assert.equal(tree.attrs.package, 'com.example.demo');
  assert.equal(tree.attrs.versionCode, 9);
  assert.equal(tree.attrs.debuggable, false);
  assert.equal(tree.attrs.icon.ref, 0x7f010000);
  assert.equal(tree.children[0].text, 'example.com');
  const t = parseResourceTable(protoResourceTable([{ id: 1, name: 'mipmap', entries: [{ name: 'ic', values: [{ density: 480, value: { file: 'res/x.png' } }] }] }]));
  assert.deepEqual(t.get(0x7f010000), [{ density: 480, language: '', value: { file: 'res/x.png' } }]);
  assert.equal(t.byName('mipmap/ic'), 0x7f010000);
});

test('X.509 certificate facts, UTCTime and GeneralizedTime', async () => {
  const c = certificate({ subject: { CN: 'Example Demo', O: 'Example Inc' }, notBefore: new Date('2024-01-01T00:00:00Z'), notAfter: new Date('2060-06-01T12:00:00Z') });
  const f = await parseCertificate(new Uint8Array(c.der));
  assert.equal(f.commonName, 'Example Demo');
  assert.equal(f.subject, 'CN=Example Demo, O=Example Inc');
  assert.equal(f.notBefore, '2024-01-01T00:00:00.000Z');
  assert.equal(f.notAfter, '2060-06-01T12:00:00.000Z');
  assert.equal(f.sha256, c.sha256);
  assert.equal(f.selfSigned, true);
});

test('PKCS#7 SignedData gives certificates and content', () => {
  const c = certificate({ subject: { CN: 'A' }, notBefore: new Date(), notAfter: new Date(Date.now() + 1e9) });
  const sd = parseSignedData(new Uint8Array(signedData([c.der], Buffer.from('<plist/>'))));
  assert.equal(sd.certificates.length, 1);
  assert.equal(new TextDecoder().decode(sd.content), '<plist/>');
  assert.equal(parseSignedData(new Uint8Array(signedData([c.der]))).content, null);
});

test('Mach-O architecture and entitlements', () => {
  const bin = new Uint8Array(machO(xmlPlist({ 'get-task-allow': true, 'aps-environment': 'production' })));
  const slices = machoSlices(bin);
  assert.deepEqual(slices.map((s) => s.arch), ['arm64']);
  assert.deepEqual(machoEntitlements(bin, slices[0]), { 'get-task-allow': true, 'aps-environment': 'production' });
});

test('CgBI crushed PNG converts back to the original pixels', async () => {
  const w = 16;
  const h = 12;
  const px = pattern(w, h);
  const crushed = new Uint8Array(png(w, h, px, { crushed: true }));
  assert.equal(pngInfo(crushed).crushed, true);
  const fixed = await uncrushPng(crushed);
  const info = pngInfo(fixed);
  assert.equal(info.crushed, false);
  assert.equal(info.width, w);
  const decoded = await decodePng(fixed);
  let maxDiff = 0;
  for (let i = 0; i < px.length; i++) maxDiff = Math.max(maxDiff, Math.abs(decoded.rgba[i] - px[i]));
  // Premultiplied alpha loses a little precision at alpha 128; a couple of levels is expected.
  assert.ok(maxDiff <= 2, `max channel difference ${maxDiff}`);
  const plain = new Uint8Array(png(4, 4));
  assert.equal(await uncrushPng(plain), plain);
});

test('ZIP reader: stored and deflated entries, size limit', async () => {
  const z = await openZip(bytesSource(new Uint8Array(zip([{ name: 'a.txt', data: Buffer.from('hello'), store: true }, { name: 'dir/b.txt', data: Buffer.from('x'.repeat(5000)) }]))));
  assert.deepEqual([...z.entries.keys()], ['a.txt', 'dir/b.txt']);
  assert.equal(new TextDecoder().decode(await readEntry(z, 'a.txt')), 'hello');
  assert.equal((await readEntry(z, 'dir/b.txt')).length, 5000);
  await assert.rejects(readEntry(z, 'dir/b.txt', 100), /read limit/);
  assert.equal(await readEntry(z, 'missing'), null);
  await assert.rejects(openZip(bytesSource(new TextEncoder().encode('not a zip'))), /not a ZIP/);
});

test('DTXcode packed number reads as a version', () => {
  assert.equal(xcodeVersion('1640'), '16.4');
  assert.equal(xcodeVersion('1600'), '16.0');
  assert.equal(xcodeVersion('0941'), '9.4.1');
  assert.equal(xcodeVersion('16.4'), '16.4');
  assert.equal(xcodeVersion(null), null);
});
